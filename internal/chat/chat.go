package chat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"vulnera/internal/ai"
	"vulnera/internal/model"
	"vulnera/internal/store"
)

const (
	maxContextBytes = 8 * 1024
	maxMessageBytes = 16 * 1024
)

type Service struct {
	Store  *store.Store
	Router *ai.Router
}

func New(st *store.Store, router *ai.Router) *Service {
	return &Service{Store: st, Router: router}
}

type CreateSessionInput struct {
	Title     string
	Provider  string
	Model     string
	ProjectID string
	FindingID string
	ScanID    string
}

func (s *Service) CreateSession(u *model.User, in CreateSessionInput) (*model.ChatSession, error) {
	if u == nil {
		return nil, errors.New("authentication required")
	}
	if in.ProjectID != "" {
		if _, err := s.Store.GetProject(in.ProjectID); err != nil {
			return nil, fmt.Errorf("project not found")
		}
		if !s.Store.UserCanAccessProject(u, in.ProjectID) {
			return nil, fmt.Errorf("project access denied")
		}
	}
	if in.FindingID != "" {
		f, err := s.Store.GetFinding(in.FindingID)
		if err != nil {
			return nil, fmt.Errorf("finding not found")
		}
		if !s.Store.UserCanAccessProject(u, f.ProjectID) {
			return nil, fmt.Errorf("project access denied")
		}
		if in.ProjectID == "" {
			in.ProjectID = f.ProjectID
		}
	}
	if in.ScanID != "" {
		sc, err := s.Store.GetScan(in.ScanID)
		if err != nil {
			return nil, fmt.Errorf("scan not found")
		}
		if !s.Store.UserCanAccessProject(u, sc.ProjectID) {
			return nil, fmt.Errorf("project access denied")
		}
		if in.ProjectID == "" {
			in.ProjectID = sc.ProjectID
		}
	}
	cs := &model.ChatSession{
		UserID: u.ID, Title: strings.TrimSpace(in.Title), Provider: in.Provider,
		Model: in.Model, ProjectID: in.ProjectID, FindingID: in.FindingID, ScanID: in.ScanID,
	}
	if cs.Title == "" {
		cs.Title = "New chat"
	}
	if err := s.Store.CreateChatSession(cs); err != nil {
		return nil, err
	}
	return cs, nil
}

func (s *Service) ListSessions(u *model.User) ([]model.ChatSession, error) {
	if u == nil {
		return nil, errors.New("authentication required")
	}
	return s.Store.ListChatSessions(u.ID)
}

// GetSession returns a session owned by the user along with its messages.
func (s *Service) GetSession(u *model.User, id string) (*model.ChatSession, []model.ChatMessage, error) {
	cs, err := s.Store.GetChatSession(id)
	if err != nil {
		return nil, nil, err
	}
	if u == nil || (cs.UserID != u.ID && u.Role != "admin") {
		return nil, nil, errors.New("chat session not found")
	}
	msgs, err := s.Store.ListChatMessages(id)
	if err != nil {
		return nil, nil, err
	}
	return cs, msgs, nil
}

func (s *Service) DeleteSession(u *model.User, id string) error {
	cs, err := s.Store.GetChatSession(id)
	if err != nil {
		return err
	}
	if u == nil || (cs.UserID != u.ID && u.Role != "admin") {
		return errors.New("chat session not found")
	}
	return s.Store.DeleteChatSession(id)
}

func (s *Service) UpdateSession(u *model.User, cs *model.ChatSession) error {
	if u == nil || (cs.UserID != u.ID && u.Role != "admin") {
		return errors.New("chat session not found")
	}
	return s.Store.UpdateChatSession(cs)
}

func (s *Service) contextFor(u *model.User, cs *model.ChatSession) string {
	var parts []string
	if cs.FindingID != "" {
		if f, err := s.Store.GetFinding(cs.FindingID); err == nil && s.Store.UserCanAccessProject(u, f.ProjectID) {
			block := findingContext(f)
			if scan, serr := s.Store.GetScan(f.ScanID); serr == nil && scan != nil && scan.Summary != nil {
				block += "\nscan: id=" + scan.ID + fmt.Sprintf(" status=%s total=%d confirmed=%d risk=%.1f engine=%s",
					scan.Status, scan.Summary.Total, scan.Summary.Confirmed, scan.Summary.RiskScore, f.Engine)
			}
			parts = append(parts, "FINDING CONTEXT:\n"+block)
		}
	}
	if cs.ScanID != "" {
		if sc, err := s.Store.GetScan(cs.ScanID); err == nil && s.Store.UserCanAccessProject(u, sc.ProjectID) {
			meta := map[string]any{
				"id": sc.ID, "project_id": sc.ProjectID, "status": sc.Status,
				"types": sc.Types, "target": sc.Target, "trigger": sc.Trigger,
				"created_at": sc.CreatedAt, "error": sc.Error,
			}
			if sc.Summary != nil {
				meta["summary"] = sc.Summary
			}
			b, _ := json.MarshalIndent(meta, "", "  ")
			block := string(b)
			if fs, ferr := s.Store.ScanFindings(sc.ID); ferr == nil && len(fs) > 0 {
				var sb strings.Builder
				sb.WriteString("\nfindings:\n")
				for i, f := range fs {
					if i >= 20 {
						break
					}
					fmt.Fprintf(&sb, "- %s %s %s %s %s:%d\n", f.ID, f.Engine, f.Severity, f.Status, f.Location.File, f.Location.Line)
				}
				block += sb.String()
			}
			red, _ := ai.Redact(block)
			parts = append(parts, "SCAN CONTEXT:\n"+capBytes(red, maxContextBytes))
		}
	}
	if cs.ProjectID != "" {
		if p, err := s.Store.GetProject(cs.ProjectID); err == nil && s.Store.UserCanAccessProject(u, p.ID) {
			meta := map[string]any{
				"id": p.ID, "name": p.Name, "description": p.Description, "path": p.Path,
				"repo_url": p.RepoURL, "findings": p.Findings, "open_findings": p.OpenFindings,
				"critical": p.Critical, "high": p.High, "risk_score": p.RiskScore,
			}
			b, _ := json.MarshalIndent(meta, "", "  ")
			block := string(b)
			if scans, err := s.Store.ListScans(p.ID, 5); err == nil && len(scans) > 0 {
				var sb strings.Builder
				sb.WriteString("\nrecent scans:\n")
				for _, sc := range scans {
					total := 0
					confirmed := 0
					if sc.Summary != nil {
						total = sc.Summary.Total
						confirmed = sc.Summary.Confirmed
					}
					fmt.Fprintf(&sb, "- %s %s status=%s total=%d confirmed=%d types=%s\n", sc.ID, sc.CreatedAt.Format("2006-01-02"), sc.Status, total, confirmed, strings.Join(sc.Types, ","))
				}
				block += sb.String()
			}
			parts = append(parts, "PROJECT CONTEXT:\n"+block)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	ctx := strings.Join(parts, "\n\n")
	red, _ := ai.Redact(ctx)
	return capBytes(red, maxContextBytes)
}

func findingContext(f *model.Finding) string {
	m := map[string]any{
		"id": f.ID, "title": f.Title, "engine": f.Engine, "rule_id": f.RuleID,
		"category": f.Category, "severity": f.Severity, "status": f.Status,
		"confidence": f.Confidence, "file": f.Location.File, "line": f.Location.Line,
		"description": f.Description, "impact": f.Impact, "source": f.Source, "sink": f.Sink,
	}
	if f.Code != "" {
		m["code"] = capBytes(f.Code, 1500)
	}
	if f.Remediation != "" {
		m["remediation"] = capBytes(f.Remediation, 1500)
	}
	if len(f.CWEs) > 0 {
		m["cwes"] = f.CWEs
	}
	if f.Package != nil {
		m["package"] = f.Package
	}
	if len(f.Evidence) > 0 {
		var evs []map[string]string
		for i, ev := range f.Evidence {
			if i >= 6 {
				break
			}
			evs = append(evs, map[string]string{
				"kind": ev.Kind, "label": ev.Label, "content": capBytes(ev.Content, 800),
			})
		}
		m["evidence"] = evs
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return string(b)
}

func capBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 0 {
		return ""
	}
	return s[:max] + "\n[truncated]"
}

func systemPrompt(contextBlock string) string {
	s := "You are Vulnera's application security assistant. Answer using only the supplied context and the conversation. Do not invent findings, files, advisory identifiers, or scan results. If evidence is insufficient, say so and describe what evidence is needed. Sensitive values are redacted before they are sent. Use plain technical English without em dashes or filler."
	if contextBlock != "" {
		s += "\n\n" + contextBlock
	}
	return s
}

func historyMessages(msgs []model.ChatMessage) []ai.Message {
	start := 0
	if len(msgs) > 30 {
		start = len(msgs) - 30
	}
	out := make([]ai.Message, 0, len(msgs)-start+1)
	for _, m := range msgs[start:] {
		out = append(out, ai.Message{Role: m.Role, Content: capBytes(m.Content, maxMessageBytes)})
	}
	return out
}

func (s *Service) prepare(u *model.User, sessionID, content string) (*model.ChatSession, []model.ChatMessage, ai.Request, string, error) {
	if u == nil {
		return nil, nil, ai.Request{}, "", errors.New("authentication required")
	}
	content = strings.TrimSpace(content)
	if content == "" {
		return nil, nil, ai.Request{}, "", errors.New("message content is required")
	}
	if len(content) > maxMessageBytes {
		content = capBytes(content, maxMessageBytes)
	}
	cs, err := s.Store.GetChatSession(sessionID)
	if err != nil {
		return nil, nil, ai.Request{}, "", errors.New("chat session not found")
	}
	if cs.UserID != u.ID && u.Role != "admin" {
		return nil, nil, ai.Request{}, "", errors.New("chat session not found")
	}
	history, err := s.Store.ListChatMessages(cs.ID)
	if err != nil {
		return nil, nil, ai.Request{}, "", err
	}
	contextBlock := s.contextFor(u, cs)
	msgs := historyMessages(history)
	msgs = append(msgs, ai.Message{Role: "user", Content: content})
	req := ai.Request{
		Task: "chat", Provider: cs.Provider, Model: cs.Model,
		System: systemPrompt(contextBlock), Messages: msgs, UserID: u.ID,
	}
	return cs, history, req, content, nil
}

func (s *Service) finalize(cs *model.ChatSession, companion string, assistantContent string, tokens int) (*model.ChatMessage, *model.ChatMessage, error) {
	userMsg := &model.ChatMessage{SessionID: cs.ID, Role: "user", Content: companion}
	if err := s.Store.AddChatMessage(userMsg); err != nil {
		return nil, nil, err
	}
	asst := &model.ChatMessage{SessionID: cs.ID, Role: "assistant", Content: assistantContent, Tokens: tokens}
	if err := s.Store.AddChatMessage(asst); err != nil {
		return userMsg, nil, err
	}
	if cs.Title == "" || cs.Title == "New chat" {
		title := companion
		if len([]rune(title)) > 60 {
			title = string([]rune(title)[:60]) + "..."
		}
		cs.Title = title
		_ = s.Store.UpdateChatSession(cs)
	}
	return userMsg, asst, nil
}

// SendMessage stores the user message and the assistant reply only after the
// provider succeeds. It never returns a fabricated reply.
func (s *Service) SendMessage(ctx context.Context, u *model.User, sessionID, content string) (*model.ChatMessage, *model.ChatMessage, error) {
	if s.Router == nil {
		return nil, nil, ai.ErrNoProvider
	}
	cs, _, req, text, err := s.prepare(u, sessionID, content)
	if err != nil {
		return nil, nil, err
	}
	resp, err := s.Router.Complete(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(resp.Content) == "" {
		return nil, nil, errors.New("AI unavailable: provider returned an empty response")
	}
	userMsg, asst, err := s.finalize(cs, text, resp.Content, resp.TotalTokens)
	if err != nil {
		return nil, nil, err
	}
	return userMsg, asst, nil
}

// StreamMessage streams chunks to out channel without closing it and stores
// both messages when the stream completes.
func (s *Service) StreamMessage(ctx context.Context, u *model.User, sessionID, content string, out chan<- string) (*model.ChatMessage, *model.ChatMessage, error) {
	if s.Router == nil {
		return nil, nil, ai.ErrNoProvider
	}
	cs, _, req, text, err := s.prepare(u, sessionID, content)
	if err != nil {
		return nil, nil, err
	}
	resp, err := s.Router.Stream(ctx, req, out)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(resp.Content) == "" {
		return nil, nil, errors.New("AI unavailable: provider returned an empty response")
	}
	userMsg, asst, err := s.finalize(cs, text, resp.Content, resp.TotalTokens)
	if err != nil {
		return nil, nil, err
	}
	return userMsg, asst, nil
}
