package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"vulnera/internal/ai"
	"vulnera/internal/aibench"
	"vulnera/internal/chat"
	"vulnera/internal/config"
	"vulnera/internal/keys"
	"vulnera/internal/model"
)

// ---------- AI providers / test ----------

func (s *Server) aiModePayload() model.AIMode {
	cfg := s.config()
	mode := model.AIMode{
		Enabled:             s.router.HasUsableProvider(),
		ExternalEnabled:     cfg.AI.ExternalProvidersEnabled,
		DataSharingApproved: cfg.AI.DataSharingApproved,
		DefaultProvider:     cfg.AI.DefaultProvider,
		Providers:           s.router.UsableProviders(),
		Available:           s.router.HasUsableProvider(),
	}
	if p, ok := cfg.AI.Providers[cfg.AI.DefaultProvider]; ok {
		mode.DefaultModel = p.Model
	}
	if s.store != nil && mode.DefaultProvider != "" && mode.DefaultModel != "" {
		if ev, err := s.store.LatestAIModelEval(mode.DefaultProvider, mode.DefaultModel); err == nil && ev != nil {
			mode.ModelEval = ev
			mode.ModelQualified = ev.Passed
		}
	}
	// "Available" means configured on paper. "Ready" means at least one
	// usable provider is actually reachable: an approved external provider
	// with a key, or a local endpoint that answers on its host/port.
	for _, info := range s.router.ProviderInfos() {
		if !info.Usable {
			continue
		}
		if info.External || localAIReachable(info.BaseURL) {
			mode.Ready = true
			break
		}
	}
	if !mode.Ready {
		if mode.Available {
			mode.Notice = "AI providers are configured but nothing answered on the configured local address. Scans will use only built-in pattern engines until a model is running or a provider key is added."
		} else {
			mode.Notice = "No AI provider is configured. Scans will use only built-in pattern engines until you connect a local model or add a provider API key in Settings."
		}
	}
	return mode
}

// localAIReachable does a quick TCP check of a local provider URL. It never
// sends prompts or data; it only checks whether something is listening.
func localAIReachable(baseURL string) bool {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			host = net.JoinHostPort(u.Hostname(), "443")
		} else {
			host = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	conn, err := net.DialTimeout("tcp", host, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (s *Server) handleAIProviders(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"providers": s.router.ProviderInfos(),
		"ai_mode":   s.aiModePayload(),
	})
}

func (s *Server) handleAITest(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	var req struct {
		Provider string `json:"provider"`
	}
	_ = decodeOptionalJSON(r, &req)
	provider := strings.TrimSpace(req.Provider)
	if provider == "" {
		provider = s.config().AI.DefaultProvider
	}
	if provider == "" {
		writeError(w, http.StatusBadRequest, "provider is required")
		return
	}
	models, err := s.router.TestProvider(r.Context(), provider, u.ID)
	if err != nil {
		s.audit(r, u.Username, "ai.test", provider, "failed")
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "provider": provider, "error": err.Error()})
		return
	}
	s.audit(r, u.Username, "ai.test", provider, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "provider": provider, "models": models})
}

// ---------- chat ----------

func (s *Server) handleListChatSessions(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	sessions, err := s.chat.ListSessions(u)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if sessions == nil {
		sessions = []model.ChatSession{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *Server) handleCreateChatSession(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	var req struct {
		Title     string `json:"title"`
		Provider  string `json:"provider"`
		Model     string `json:"model"`
		ProjectID string `json:"project_id"`
		FindingID string `json:"finding_id"`
		ScanID    string `json:"scan_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Provider != "" {
		found := false
		for _, info := range s.router.ProviderInfos() {
			if info.Name == req.Provider {
				found = true
				if !info.Usable {
					writeError(w, http.StatusBadRequest, "provider is not usable: "+info.BlockedReason)
					return
				}
				break
			}
		}
		if !found {
			writeError(w, http.StatusBadRequest, "unknown provider")
			return
		}
	}
	cs, err := s.chat.CreateSession(u, chat.CreateSessionInput{
		Title: req.Title, Provider: req.Provider, Model: req.Model,
		ProjectID: req.ProjectID, FindingID: req.FindingID, ScanID: req.ScanID,
	})
	if err != nil {
		if strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "denied") {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "chat.session.create", cs.ID, "")
	writeJSON(w, http.StatusCreated, cs)
}

func (s *Server) handleGetChatSession(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	cs, msgs, err := s.chat.GetSession(u, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "chat session not found")
		return
	}
	if msgs == nil {
		msgs = []model.ChatMessage{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": cs, "messages": msgs})
}

func (s *Server) handleDeleteChatSession(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	if err := s.chat.DeleteSession(u, r.PathValue("id")); err != nil {
		writeError(w, http.StatusNotFound, "chat session not found")
		return
	}
	s.audit(r, u.Username, "chat.session.delete", r.PathValue("id"), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func writeSSE(w http.ResponseWriter, event string, payload any) {
	b, _ := json.Marshal(payload)
	fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) handleChatMessage(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	sessionID := r.PathValue("id")
	var req struct {
		Content string `json:"content"`
		Stream  bool   `json:"stream"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeError(w, http.StatusBadRequest, "message content is required")
		return
	}
	if req.Stream {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		type streamResult struct {
			user *model.ChatMessage
			asst *model.ChatMessage
			err  error
		}
		chunks := make(chan string, 32)
		done := make(chan streamResult, 1)
		go func() {
			um, am, err := s.chat.StreamMessage(r.Context(), u, sessionID, req.Content, chunks)
			done <- streamResult{user: um, asst: am, err: err}
		}()
		for {
			select {
			case chunk := <-chunks:
				writeSSE(w, "chunk", map[string]any{"content": chunk})
			case res := <-done:
				for len(chunks) > 0 {
					writeSSE(w, "chunk", map[string]any{"content": <-chunks})
				}
				if res.err != nil {
					writeSSE(w, "error", map[string]any{"error": res.err.Error()})
					return
				}
				s.audit(r, u.Username, "chat.message", sessionID, "stream")
				writeSSE(w, "done", map[string]any{"message": res.asst, "user_message": res.user, "session_id": sessionID})
				return
			}
		}
	}
	session, _, err := s.chat.GetSession(u, sessionID)
	if err != nil {
		writeError(w, http.StatusNotFound, "chat session not found")
		return
	}
	userMsg, asstMsg, err := s.chat.SendMessage(r.Context(), u, session.ID, req.Content)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ai.ErrNoProvider) || strings.Contains(strings.ToLower(err.Error()), "ai unavailable") {
			status = http.StatusServiceUnavailable
		}
		if strings.Contains(err.Error(), "chat session not found") {
			status = http.StatusNotFound
		}
		if strings.Contains(err.Error(), "content is required") {
			status = http.StatusBadRequest
		}
		writeError(w, status, err.Error())
		return
	}
	s.audit(r, u.Username, "chat.message", sessionID, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"user_message": userMsg, "message": asstMsg, "session_id": sessionID,
	})
}

// ---------- keys ----------

func (s *Server) handleListKeys(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	owner := r.URL.Query().Get("owner")
	s.audit(r, u.Username, "key.list", "keys", "owner="+owner)
	list, err := s.keys.List(owner)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []model.APIKey{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": list})
}

func (s *Server) handleAddKey(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	var req struct {
		Owner    string `json:"owner"`
		Provider string `json:"provider"`
		Label    string `json:"label"`
		Key      string `json:"key"`
		Value    string `json:"value"`
		APIKey   string `json:"api_key"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	secret := req.Key
	if secret == "" {
		secret = req.Value
	}
	if secret == "" {
		secret = req.APIKey
	}
	if strings.TrimSpace(req.Provider) == "" || secret == "" {
		writeError(w, http.StatusBadRequest, "provider and key are required")
		return
	}
	owner := strings.TrimSpace(req.Owner)
	if owner == "" {
		owner = "workspace"
	}
	k, err := s.keys.Add(u.Username, owner, strings.ToLower(strings.TrimSpace(req.Provider)), req.Label, secret)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, k)
}

func (s *Server) handleDeleteKey(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, err := s.keys.Get(id); err != nil {
		writeError(w, http.StatusNotFound, "key not found")
		return
	}
	if err := s.keys.Remove(u.Username, id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRotateKey(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	var req struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	secret := req.Key
	if secret == "" {
		secret = req.Value
	}
	if secret == "" {
		writeError(w, http.StatusBadRequest, "key is required")
		return
	}
	k, err := s.keys.Rotate(u.Username, r.PathValue("id"), secret)
	if err != nil {
		if strings.Contains(err.Error(), "no rows") {
			writeError(w, http.StatusNotFound, "key not found")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, k)
}

func (s *Server) providerConfigFor(name string) (config.AIProviderConfig, bool) {
	cfg := s.config()
	if p, ok := cfg.AI.Providers[name]; ok {
		return p, true
	}
	lower := strings.ToLower(name)
	for n, p := range cfg.AI.Providers {
		t := strings.ToLower(p.Type)
		if strings.Contains(lower, "anthropic") && (t == "external_anthropic" || t == "anthropic") {
			return p, true
		}
		if strings.Contains(lower, "ollama") && t == "ollama" {
			return p, true
		}
		if (strings.Contains(lower, "openai") || strings.Contains(lower, "local")) && (t == "openai_compatible" || t == "external_openai" || t == "openai") {
			return p, true
		}
		_ = n
	}
	return config.AIProviderConfig{}, false
}

func (s *Server) handleTestKey(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	k, err := s.keys.Get(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "key not found")
		return
	}
	plain, err := s.keys.DecryptKey(u.Username, k)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not decrypt key")
		return
	}
	pcfg, ok := s.providerConfigFor(k.Provider)
	if !ok {
		writeError(w, http.StatusBadRequest, "provider is not configured: "+k.Provider)
		return
	}
	cfg := s.config()
	external := pcfg.External || strings.HasPrefix(strings.ToLower(pcfg.Type), "external")
	if external && !(cfg.AI.ExternalProvidersEnabled && cfg.AI.DataSharingApproved) {
		writeError(w, http.StatusForbidden, "external provider disabled: enable external providers and approve data sharing first")
		return
	}
	provider, err := ai.BuildProvider(k.Provider, pcfg, plain, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	timeout := pcfg.TimeoutSec
	if timeout <= 0 {
		timeout = cfg.AI.TimeoutSec
	}
	if timeout <= 0 {
		timeout = 30
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeout)*time.Second)
	defer cancel()
	if err := provider.Ping(ctx); err != nil {
		s.audit(r, u.Username, "key.test", k.ID, "failed")
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "provider": k.Provider, "error": err.Error()})
		return
	}
	models, _ := provider.Models(ctx)
	s.audit(r, u.Username, "key.test", k.ID, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "provider": k.Provider, "last4": k.Last4, "models": models})
}

// ---------- personal access tokens ----------

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	list, err := s.store.ListAPITokens(u.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []model.APIToken{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": list})
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	var req struct {
		Name          string `json:"name"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	_ = decodeOptionalJSON(r, &req)
	token, hash, prefix, err := keys.NewPersonalToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not generate token")
		return
	}
	t := &model.APIToken{UserID: u.ID, Name: req.Name, Prefix: prefix, TokenHash: hash, Token: token}
	if req.ExpiresInDays > 0 {
		exp := model.Now().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
		t.ExpiresAt = &exp
	}
	if err := s.store.CreateAPIToken(t); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "token.create", t.ID, "prefix="+prefix)
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	t, err := s.store.GetAPIToken(id)
	if err != nil || (t.UserID != u.ID && u.Role != "admin") {
		writeError(w, http.StatusNotFound, "token not found")
		return
	}
	if err := s.store.DeleteAPIToken(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "token.delete", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---------- settings ----------

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.config().Redacted())
}

type aiProviderPatch struct {
	Type            *string            `json:"type"`
	BaseURL         *string            `json:"base_url"`
	Model           *string            `json:"model"`
	FastModel       *string            `json:"fast_model"`
	APIKeyEnv       *string            `json:"api_key_env"`
	External        *bool              `json:"external"`
	MaxContext      *int               `json:"max_context"`
	TimeoutSec      *int               `json:"timeout_sec"`
	InputCostPer1M  *float64           `json:"input_cost_per_1m"`
	OutputCostPer1M *float64           `json:"output_cost_per_1m"`
	Headers         *map[string]string `json:"headers"`
}

func applyProviderPatch(old config.AIProviderConfig, patch aiProviderPatch) config.AIProviderConfig {
	if patch.Type != nil {
		old.Type = *patch.Type
	}
	if patch.BaseURL != nil {
		old.BaseURL = *patch.BaseURL
	}
	if patch.Model != nil {
		old.Model = *patch.Model
	}
	if patch.FastModel != nil {
		old.FastModel = *patch.FastModel
	}
	if patch.APIKeyEnv != nil {
		old.APIKeyEnv = *patch.APIKeyEnv
	}
	if patch.External != nil {
		old.External = *patch.External
	}
	if patch.MaxContext != nil {
		old.MaxContext = *patch.MaxContext
	}
	if patch.TimeoutSec != nil {
		old.TimeoutSec = *patch.TimeoutSec
	}
	if patch.InputCostPer1M != nil {
		old.InputCostPer1M = *patch.InputCostPer1M
	}
	if patch.OutputCostPer1M != nil {
		old.OutputCostPer1M = *patch.OutputCostPer1M
	}
	if patch.Headers != nil {
		old.Headers = *patch.Headers
	}
	return old
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	var raw map[string]json.RawMessage
	if err := decodeJSON(r, &raw); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cur := s.config()
	// Deep copy maps so in-memory config is not partially mutated on failure.
	next := *cur
	next.AI.Providers = map[string]config.AIProviderConfig{}
	for k, v := range cur.AI.Providers {
		next.AI.Providers[k] = v
	}
	next.AI.Routing = map[string]string{}
	for k, v := range cur.AI.Routing {
		next.AI.Routing[k] = v
	}
	next.Branding = map[string]string{}
	for k, v := range cur.Branding {
		next.Branding[k] = v
	}

	if body, exists := raw["ai"]; exists {
		var patch map[string]json.RawMessage
		if err := json.Unmarshal(body, &patch); err != nil {
			writeError(w, http.StatusBadRequest, "invalid ai settings")
			return
		}
		if v, ok := patch["external_providers_enabled"]; ok {
			_ = json.Unmarshal(v, &next.AI.ExternalProvidersEnabled)
		}
		if v, ok := patch["data_sharing_approved"]; ok {
			_ = json.Unmarshal(v, &next.AI.DataSharingApproved)
		}
		if v, ok := patch["default_provider"]; ok {
			_ = json.Unmarshal(v, &next.AI.DefaultProvider)
		}
		if v, ok := patch["max_tokens"]; ok {
			_ = json.Unmarshal(v, &next.AI.MaxTokens)
		}
		if v, ok := patch["timeout_sec"]; ok {
			_ = json.Unmarshal(v, &next.AI.TimeoutSec)
		}
		if v, ok := patch["audit_enabled"]; ok {
			_ = json.Unmarshal(v, &next.AI.AuditEnabled)
		}
		if v, ok := patch["monthly_budget_usd"]; ok {
			_ = json.Unmarshal(v, &next.AI.MonthlyBudgetUSD)
		}
		if v, ok := patch["routing"]; ok {
			var routing map[string]string
			if err := json.Unmarshal(v, &routing); err == nil {
				if next.AI.Routing == nil {
					next.AI.Routing = map[string]string{}
				}
				for k, val := range routing {
					next.AI.Routing[k] = val
				}
			}
		}
		if v, ok := patch["providers"]; ok {
			var providers map[string]json.RawMessage
			if err := json.Unmarshal(v, &providers); err != nil {
				writeError(w, http.StatusBadRequest, "invalid ai providers")
				return
			}
			for name, pbody := range providers {
				var pp aiProviderPatch
				if err := json.Unmarshal(pbody, &pp); err != nil {
					writeError(w, http.StatusBadRequest, "invalid provider "+name)
					return
				}
				next.AI.Providers[name] = applyProviderPatch(next.AI.Providers[name], pp)
			}
		}
	}
	if body, exists := raw["scan"]; exists {
		var patch struct {
			Concurrency  *int           `json:"concurrency"`
			MaxFileBytes *int64         `json:"max_file_bytes"`
			Excludes     []string       `json:"excludes"`
			Intensity    *string        `json:"intensity"`
			MaxRequests  *int           `json:"max_requests"`
			TimeoutSec   *int           `json:"timeout_sec"`
			FailOn       *string        `json:"fail_on"`
			UseTools     *bool          `json:"use_tools"`
			SLADays      map[string]int `json:"sla_days"`
		}
		if err := json.Unmarshal(body, &patch); err != nil {
			writeError(w, http.StatusBadRequest, "invalid scan settings")
			return
		}
		if patch.Concurrency != nil {
			next.Scan.Concurrency = *patch.Concurrency
		}
		if patch.MaxFileBytes != nil {
			next.Scan.MaxFileBytes = *patch.MaxFileBytes
		}
		if patch.Excludes != nil {
			next.Scan.Excludes = patch.Excludes
		}
		if patch.Intensity != nil {
			next.Scan.Intensity = *patch.Intensity
		}
		if patch.MaxRequests != nil {
			next.Scan.MaxRequests = *patch.MaxRequests
		}
		if patch.TimeoutSec != nil {
			next.Scan.TimeoutSec = *patch.TimeoutSec
		}
		if patch.FailOn != nil {
			next.Scan.FailOn = *patch.FailOn
		}
		if patch.UseTools != nil {
			next.Scan.UseTools = *patch.UseTools
		}
		if patch.SLADays != nil {
			next.Scan.SLADays = patch.SLADays
		}
	}
	if body, exists := raw["branding"]; exists {
		var branding map[string]string
		if err := json.Unmarshal(body, &branding); err != nil {
			writeError(w, http.StatusBadRequest, "invalid branding settings")
			return
		}
		for k, v := range branding {
			next.Branding[k] = v
		}
	}
	if body, exists := raw["server"]; exists {
		var patch struct {
			SessionTTLHours *int `json:"session_ttl_hours"`
			RateLimitPerMin *int `json:"rate_limit_per_min"`
		}
		if err := json.Unmarshal(body, &patch); err != nil {
			writeError(w, http.StatusBadRequest, "invalid server settings")
			return
		}
		if patch.SessionTTLHours != nil {
			next.Server.SessionTTLHours = *patch.SessionTTLHours
		}
		if patch.RateLimitPerMin != nil {
			next.Server.RateLimitPerMin = *patch.RateLimitPerMin
			s.limiter = NewRateLimiter(next.Server.RateLimitPerMin)
		}
	}
	if err := next.Save(""); err != nil {
		// Fall back to writing under data_dir when config had no file path.
		path := next.LoadedFrom
		if path == "" {
			path = next.Server.DataDir + string(os.PathSeparator) + "config.yaml"
		}
		if err2 := next.Save(path); err2 != nil {
			writeError(w, http.StatusInternalServerError, "could not save settings: "+err2.Error())
			return
		}
	}
	s.updateConfig(&next)
	if org, ok := next.Branding["org"]; ok {
		_ = s.store.SetSetting("branding.org", org)
	}
	if color, ok := next.Branding["color"]; ok {
		_ = s.store.SetSetting("branding.color", color)
	}
	s.audit(r, u.Username, "settings.update", "settings", "")
	writeJSON(w, http.StatusOK, next.Redacted())
}

// ---------- model benchmark / quality gate ----------

func (s *Server) handleListAIBenchmarks(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	limit := 30
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}
	evals, err := s.store.ListAIModelEvals(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"evaluations": evals})
}

func (s *Server) handleRunAIBenchmark(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	var req struct {
		Provider string `json:"provider"`
		Model    string `json:"model"`
	}
	_ = decodeOptionalJSON(r, &req)
	cfg := s.config()
	provider := strings.TrimSpace(req.Provider)
	if provider == "" {
		provider = cfg.AI.DefaultProvider
	}
	if provider == "" {
		writeError(w, http.StatusBadRequest, "no AI provider configured")
		return
	}
	modelName := strings.TrimSpace(req.Model)
	if modelName == "" {
		if pcfg, ok := cfg.AI.Providers[provider]; ok {
			modelName = pcfg.Model
		}
	}
	if modelName == "" {
		writeError(w, http.StatusBadRequest, "model is required")
		return
	}
	ev, warnings, err := aibench.Run(r.Context(), aibench.DefaultDir(), s.router, provider, modelName, u.ID)
	if err != nil {
		s.audit(r, u.Username, "ai.benchmark", provider+"/"+modelName, "failed")
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if ev.ID == "" {
		ev.ID = model.NewID("aie")
	}
	if err := s.store.SaveAIModelEval(ev); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "ai.benchmark", provider+"/"+modelName, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"evaluation": ev, "warnings": warnings})
}
