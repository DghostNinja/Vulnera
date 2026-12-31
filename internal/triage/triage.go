// Package triage reduces false positives before findings are reported.
//
// Two layers exist:
//  1. Deterministic duplicate suppression across engines (always on).
//  2. AI-assisted review of low-confidence findings. The AI may only downgrade
//     a finding to rejected when it is clearly a false positive with high
//     confidence. It can never confirm a finding.
package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"vulnera/internal/ai"
	"vulnera/internal/model"
)

type Stats struct {
	Candidates int      `json:"candidates"`
	Reviewed   int      `json:"reviewed"`
	Rejected   int      `json:"rejected"`
	Confirmed  int      `json:"confirmed"` // AI said true positive; recorded only, never confirmed
	Uncertain  int      `json:"uncertain"`
	Errors     []string `json:"errors,omitempty"`
	Suppressed int      `json:"suppressed,omitempty"`
	Provider   string   `json:"provider,omitempty"`
}

type Verdict struct {
	Verdict    string `json:"verdict"` // true_positive, false_positive, uncertain
	Confidence int    `json:"confidence"`
	Reason     string `json:"reason"`
}

// SuppressDuplicates marks duplicate findings from different engines as
// rejected with an explicit note. The same location (file and nearby line) and
// the same vulnerability family are required. Built-in engines win over
// external tool output, and the secrets engine wins over SAST for secret
// findings.
func SuppressDuplicates(findings []model.Finding) ([]model.Finding, int) {
	changed := 0
	rejectedIdx := map[int]bool{}
	for i := range findings {
		if rejectedIdx[i] {
			continue
		}
		fi := &findings[i]
		if fi.Status == model.StatusRejected || fi.Status == model.StatusFixed {
			continue
		}
		famI := family(fi)
		if famI == "" {
			continue
		}
		for j := i + 1; j < len(findings); j++ {
			if rejectedIdx[j] {
				continue
			}
			fj := &findings[j]
			if fj.Status == model.StatusRejected || fj.Status == model.StatusFixed {
				continue
			}
			if fi.Engine == fj.Engine {
				continue
			}
			if !sameLocation(fi, fj) || family(fj) != famI {
				continue
			}
			winner, loser, loserIdx := pickWinner(fi, fj)
			if loserIdx == i {
				loserIdx = i
			} else {
				loserIdx = j
			}
			markDuplicate(winner, loser)
			rejectedIdx[loserIdx] = true
			changed++
		}
	}
	if changed == 0 {
		return findings, 0
	}
	out := make([]model.Finding, 0, len(findings))
	for i := range findings {
		if rejectedIdx[i] {
			// keep rejected duplicates out of the reportable set but they remain
			// visible in rejected tabs when persisted
			out = append(out, findings[i])
			continue
		}
		out = append(out, findings[i])
	}
	return out, changed
}

func markDuplicate(winner, loser *model.Finding) {
	loser.Status = model.StatusRejected
	if winner == nil {
		return
	}
	note := fmt.Sprintf("Duplicate of %s finding %s at %s:%d", winner.Engine, winner.RuleID, winner.Location.File, winner.Location.Line)
	if loser.Verification == nil {
		loser.Verification = &model.Verification{Method: "deterministic", VerifiedAt: time.Now().UTC(), VerifiedBy: "triage"}
	}
	loser.Verification.Notes = strings.TrimSpace(loser.Verification.Notes + " " + note)
	loser.Verification.Checks = append(loser.Verification.Checks, model.VerifyCheck{
		Name: "cross_engine_duplicate", Passed: false, Detail: note,
	})
	if loser.Metadata == nil {
		loser.Metadata = map[string]any{}
	}
	loser.Metadata["duplicate_of"] = winner.ID
	loser.Metadata["duplicate_of_engine"] = winner.Engine
}

func pickWinner(a, b *model.Finding) (winner, loser *model.Finding, winnerIdx int) {
	score := func(f *model.Finding) int {
		s := 0
		if f.Engine == "tool" {
			s -= 10
		}
		if f.Engine == model.EngineSecrets {
			s += 4
		}
		if f.Engine == model.EngineSAST {
			s += 1
		}
		s += model.SeverityRank(f.Severity)
		return s
	}
	sa, sb := score(a), score(b)
	if sa >= sb {
		return a, b, 0
	}
	return b, a, 1
}

func sameLocation(a, b *model.Finding) bool {
	if a.Location.File == "" || b.Location.File == "" {
		return false
	}
	fa := filepath.Base(a.Location.File)
	fb := filepath.Base(b.Location.File)
	if fa != fb && !strings.HasSuffix(a.Location.File, b.Location.File) && !strings.HasSuffix(b.Location.File, a.Location.File) {
		return false
	}
	la, lb := a.Location.Line, b.Location.Line
	if la == 0 || lb == 0 {
		return true
	}
	diff := la - lb
	if diff < 0 {
		diff = -diff
	}
	return diff <= 4
}

func family(f *model.Finding) string {
	hay := strings.ToLower(f.Category + " " + f.RuleID + " " + f.Title)
	switch {
	case containsAny(hay, "sql", "sqli", "nosql", "injection", "inject"):
		if containsAny(hay, "command", "cmd", "os ", "rce") {
			return "command-injection"
		}
		if containsAny(hay, "template", "ssti") {
			return "server-template-injection"
		}
		return "injection"
	case containsAny(hay, "command", "cmd", "rce", "code-injection", "code injection"):
		return "command-injection"
	case containsAny(hay, "xss", "cross-site"):
		return "xss"
	case containsAny(hay, "ssrf"):
		return "ssrf"
	case containsAny(hay, "secret", "hardcoded", "credential", "aws", "api key", "api_key", "private key", "token"):
		return "secret"
	case containsAny(hay, "jwt"):
		return "jwt"
	case containsAny(hay, "path-traversal", "path traversal", "lfi", "rfi", "directory traversal"):
		return "path-traversal"
	case containsAny(hay, "deserialize", "deserialization", "pickle", "unserialize", "yaml"):
		return "deserialization"
	case containsAny(hay, "docker", "kubernetes", "k8s", "terraform", "iam", "compose"):
		return "iac:" + strings.TrimSpace(strings.Split(strings.ToLower(f.Category), "_")[0])
	case containsAny(hay, "idor", "bola", "access control", "authorization", "privilege"):
		return "access-control"
	case containsAny(hay, "csrf"):
		return "csrf"
	case containsAny(hay, "open redirect"):
		return "open-redirect"
	case containsAny(hay, "xxe"):
		return "xxe"
	case containsAny(hay, "mass assignment"):
		return "mass-assignment"
	case containsAny(hay, "crypto", "weak random", "tls", "ssl"):
		return "crypto"
	}
	return ""
}

func containsAny(hay string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(hay, n) {
			return true
		}
	}
	return false
}

const triageSystemPrompt = `You are a senior application security reviewer performing false-positive triage.
Decide whether the supplied finding is a real vulnerability (true_positive), not a vulnerability (false_positive), or cannot be decided from the evidence (uncertain).
Use only the supplied finding details and code excerpt. Do not invent code, files, endpoints or exploit steps.
Be conservative: choose false_positive only when the evidence shows the vulnerable path is absent, sanitized, unreachable, test-only, or otherwise not a real issue at that location, and only when you are highly confident.
Respond with a single JSON object and nothing else, using exactly this shape:
{"verdict":"true_positive|false_positive|uncertain","confidence":0,"reason":"one or two sentences citing the evidence"}
`

// AIReview asks the configured model to triage the most uncertain findings.
// It may downgrade findings to rejected when the model is highly confident a
// finding is a false positive. It never confirms a finding.
func AIReview(ctx context.Context, router *ai.Router, userID string, findings []model.Finding, root string, max int, scanID ...string) ([]model.Finding, Stats, error) {
	sid := ""
	if len(scanID) > 0 {
		sid = scanID[0]
	}
	var stats Stats
	if router == nil || !router.HasUsableProvider() {
		return findings, stats, ai.ErrNoProvider
	}
	if max <= 0 {
		max = 12
	}
	type candidate struct {
		idx   int
		score int
	}
	var cands []candidate
	for i := range findings {
		f := &findings[i]
		if f.Status == model.StatusRejected || f.Status == model.StatusFixed {
			continue
		}
		if !eligible(f) {
			continue
		}
		score := f.Confidence
		if f.Engine == "tool" || f.Engine == model.EngineDAST {
			score -= 25
		}
		if f.Status == model.StatusPotential || f.Status == model.StatusNeedsInvestigation {
			score -= 20
		}
		if f.Status == model.StatusConfirmed {
			score += 25
		}
		cands = append(cands, candidate{idx: i, score: score})
	}
	stats.Candidates = len(cands)
	if len(cands) == 0 {
		return findings, stats, nil
	}
	sort.Slice(cands, func(a, b int) bool {
		if cands[a].score != cands[b].score {
			return cands[a].score < cands[b].score
		}
		return findings[cands[a].idx].ID < findings[cands[b].idx].ID
	})
	if len(cands) > max {
		cands = cands[:max]
	}

	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup
	var mu sync.Mutex
	type result struct {
		idx      int
		verdict  Verdict
		model    string
		provider string
		err      error
	}
	results := make([]result, 0, len(cands))
	for _, c := range cands {
		c := c
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			f := findings[c.idx]
			snippet := snippetFor(root, f, 14)
			if snippet != "" {
				snippet, _ = ai.Redact(snippet)
			}
			prompt := buildTriagePrompt(f, snippet)
			resp, err := router.Complete(ctx, ai.Request{
				Task: "triage", System: triageSystemPrompt, Prompt: prompt, UserID: userID, ScanID: sid,
				MaxTokens: 1500, Temperature: 0,
			})
			r := result{idx: c.idx, err: err}
			if err == nil {
				r.model = resp.Model
				r.provider = resp.Provider
				v, perr := parseVerdict(resp.Content)
				if perr != nil {
					r.err = perr
				} else {
					r.verdict = v
				}
			}
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		}()
	}
	wg.Wait()

	for _, r := range results {
		if r.err != nil {
			stats.Errors = append(stats.Errors, fmt.Sprintf("ai triage finding %s: %v", findings[r.idx].ID, r.err))
			continue
		}
		stats.Reviewed++
		applyVerdict(&findings[r.idx], r.verdict, r.provider, r.model)
		switch r.verdict.Verdict {
		case "false_positive":
			stats.Rejected++
		case "true_positive":
			stats.Confirmed++
		default:
			stats.Uncertain++
		}
		mu.Lock()
		if stats.Provider == "" && r.provider != "" {
			stats.Provider = r.provider
		}
		mu.Unlock()
	}
	return findings, stats, nil
}

func eligible(f *model.Finding) bool {
	if f.Confidence < 90 {
		return true
	}
	if f.Engine == "tool" || f.Engine == model.EngineDAST {
		return true
	}
	if f.Status == model.StatusPotential || f.Status == model.StatusNeedsInvestigation {
		return true
	}
	return false
}

func snippetFor(root string, f model.Finding, radius int) string {
	if root == "" || f.Location.File == "" {
		return ""
	}
	path := filepath.Join(root, filepath.FromSlash(f.Location.File))
	if !strings.HasPrefix(filepath.Clean(path), filepath.Clean(root)) {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 512*1024 {
		return ""
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) == 0 {
		return ""
	}
	line := f.Location.Line
	if line <= 0 {
		line = 1
	}
	start := line - radius
	if start < 1 {
		start = 1
	}
	end := line + radius
	if end > len(lines) {
		end = len(lines)
	}
	if end-start > 90 {
		end = start + 90
	}
	var b strings.Builder
	for i := start; i <= end; i++ {
		marker := "  "
		if i == line {
			marker = "> "
		}
		fmt.Fprintf(&b, "%s%5d | %s\n", marker, i, lines[i-1])
	}
	return b.String()
}

func buildTriagePrompt(f model.Finding, snippet string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Finding ID: %s\nTitle: %s\nEngine: %s\nRule: %s\nCategory: %s\nSeverity: %s\nCurrent status: %s\nConfidence: %d\nLocation: %s:%d\n",
		f.ID, f.Title, f.Engine, f.RuleID, f.Category, f.Severity, f.Status, f.Confidence, f.Location.File, f.Location.Line)
	if f.Source != "" {
		fmt.Fprintf(&b, "Source: %s\n", f.Source)
	}
	if f.Sink != "" {
		fmt.Fprintf(&b, "Sink: %s\n", f.Sink)
	}
	if f.Description != "" {
		fmt.Fprintf(&b, "Description: %s\n", f.Description)
	}
	if f.Code != "" {
		code := f.Code
		if len(code) > 1200 {
			code = code[:1200]
		}
		fmt.Fprintf(&b, "Reported code:\n%s\n", code)
	}
	if snippet != "" {
		fmt.Fprintf(&b, "Redacted code excerpt around line %d:\n%s\n", f.Location.Line, snippet)
	} else {
		b.WriteString("No code excerpt is available. Be conservative and choose uncertain unless the finding itself is clearly invalid.\n")
	}
	b.WriteString("Return the JSON verdict now.")
	return b.String()
}

func parseVerdict(content string) (Verdict, error) {
	var v Verdict
	s := strings.TrimSpace(content)
	start := strings.Index(s, "{")
	end := strings.LastIndex(s, "}")
	if start < 0 || end <= start {
		preview := s
		if len(preview) > 160 {
			preview = preview[:160]
		}
		return v, fmt.Errorf("model did not return JSON (got %q)", preview)
	}
	raw := s[start : end+1]
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return v, fmt.Errorf("invalid verdict JSON: %w", err)
	}
	v.Verdict = strings.ToLower(strings.TrimSpace(v.Verdict))
	switch v.Verdict {
	case "false_positive", "true_positive", "uncertain":
	default:
		v.Verdict = "uncertain"
	}
	if v.Confidence < 0 {
		v.Confidence = 0
	}
	if v.Confidence > 100 {
		v.Confidence = 100
	}
	v.Reason = strings.TrimSpace(v.Reason)
	if len(v.Reason) > 600 {
		v.Reason = v.Reason[:600]
	}
	return v, nil
}

// applyVerdict records the AI verdict as evidence and downgrades only clear
// false positives. It never upgrades a finding's verification status.
func applyVerdict(f *model.Finding, v Verdict, provider, modelName string) {
	if f.Verification == nil {
		f.Verification = &model.Verification{Method: "ai_assisted", VerifiedAt: time.Now().UTC(), VerifiedBy: "ai-triage"}
	}
	if f.Metadata == nil {
		f.Metadata = map[string]any{}
	}
	f.Metadata["ai_triage"] = map[string]any{
		"verdict": v.Verdict, "confidence": v.Confidence, "reason": v.Reason,
		"provider": provider, "model": modelName,
	}
	detail := fmt.Sprintf("%s (confidence %d%%, %s/%s): %s", v.Verdict, v.Confidence, provider, modelName, v.Reason)
	f.Verification.Checks = append(f.Verification.Checks, model.VerifyCheck{
		Name: "ai_false_positive_review", Passed: v.Verdict == "true_positive", Detail: detail,
	})
	if v.Reason != "" {
		f.Evidence = append(f.Evidence, model.Evidence{
			Kind: "reasoning", Label: "AI triage review", Content: detail, Redacted: true,
		})
	}
	if v.Verdict == "false_positive" && v.Confidence >= 75 && f.Status != model.StatusFixed && f.Status != model.StatusRejected {
		if f.Verification.InitialStatus == "" {
			f.Verification.InitialStatus = f.Status
		}
		f.Status = model.StatusRejected
		f.Verification.IndependentStatus = model.StatusRejected
		if f.Verification.Notes != "" {
			f.Verification.Notes += " "
		}
		f.Verification.Notes += fmt.Sprintf("AI triage (%s/%s) judged false positive with %d%% confidence.", provider, modelName, v.Confidence)
		f.UpdatedAt = time.Now().UTC()
	}
}

// ReviewFinding runs AI triage on a single finding (used by the API endpoint).
func ReviewFinding(ctx context.Context, router *ai.Router, userID string, f model.Finding, root string) (model.Finding, Verdict, error) {
	if router == nil || !router.HasUsableProvider() {
		return f, Verdict{}, ai.ErrNoProvider
	}
	snippet := snippetFor(root, f, 14)
	if snippet != "" {
		snippet, _ = ai.Redact(snippet)
	}
	resp, err := router.Complete(ctx, ai.Request{
		Task: "triage", System: triageSystemPrompt, Prompt: buildTriagePrompt(f, snippet), UserID: userID,
		MaxTokens: 1500, Temperature: 0,
	})
	if err != nil {
		return f, Verdict{}, err
	}
	v, err := parseVerdict(resp.Content)
	if err != nil {
		return f, v, err
	}
	applyVerdict(&f, v, resp.Provider, resp.Model)
	return f, v, nil
}
