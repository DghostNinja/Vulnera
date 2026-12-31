package ai

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"vulnera/internal/config"
	"vulnera/internal/keys"
	"vulnera/internal/model"
	"vulnera/internal/store"
)

type ProviderInfo struct {
	Name             string `json:"name"`
	Type             string `json:"type"`
	BaseURL          string `json:"base_url,omitempty"`
	Model            string `json:"model,omitempty"`
	FastModel        string `json:"fast_model,omitempty"`
	External         bool   `json:"external"`
	Usable           bool   `json:"usable"`
	BlockedReason    string `json:"blocked_reason,omitempty"`
	EnvKeyConfigured bool   `json:"env_key_configured"`
}

type Router struct {
	mu     sync.RWMutex
	cfg    *config.Config
	keys   *keys.Manager
	store  *store.Store
	client *http.Client
}

func NewRouter(cfg *config.Config, km *keys.Manager, st *store.Store) *Router {
	r := &Router{cfg: cfg, keys: km, store: st, client: defaultHTTP()}
	return r
}

// SetHTTPClient overrides the HTTP client used by providers (tests).
func (r *Router) SetHTTPClient(c *http.Client) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c != nil {
		r.client = c
	}
}

func (r *Router) SetConfig(cfg *config.Config) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cfg = cfg
}

func (r *Router) Config() *config.Config {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg
}

func (r *Router) isExternal(p config.AIProviderConfig) bool {
	t := strings.ToLower(strings.TrimSpace(p.Type))
	return p.External || strings.HasPrefix(t, "external")
}

func (r *Router) providerUsable(cfg *config.Config, p config.AIProviderConfig) (bool, string) {
	if r.isExternal(p) {
		if !cfg.AI.ExternalProvidersEnabled {
			return false, "external providers are disabled"
		}
		if !cfg.AI.DataSharingApproved {
			return false, "data sharing is not approved"
		}
	}
	return true, ""
}

func (r *Router) ProviderInfos() []ProviderInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.cfg.AI.Providers))
	for name := range r.cfg.AI.Providers {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]ProviderInfo, 0, len(names))
	for _, name := range names {
		p := r.cfg.AI.Providers[name]
		usable, reason := r.providerUsable(r.cfg, p)
		envSet := p.APIKeyEnv != "" && os.Getenv(p.APIKeyEnv) != ""
		out = append(out, ProviderInfo{
			Name: name, Type: p.Type, BaseURL: p.BaseURL, Model: p.Model, FastModel: p.FastModel,
			External: r.isExternal(p), Usable: usable, BlockedReason: reason, EnvKeyConfigured: envSet,
		})
	}
	return out
}

func (r *Router) UsableProviders() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []string
	for name, p := range r.cfg.AI.Providers {
		if ok, _ := r.providerUsable(r.cfg, p); ok {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func (r *Router) HasUsableProvider() bool {
	return len(r.UsableProviders()) > 0
}

func (r *Router) chooseCandidates(cfg *config.Config, req Request) ([]string, error) {
	usable := map[string]bool{}
	var all []string
	for name, p := range cfg.AI.Providers {
		if ok, _ := r.providerUsable(cfg, p); ok {
			usable[name] = true
			all = append(all, name)
		}
	}
	sort.Strings(all)
	pick := func(name string) ([]string, error) {
		if name == "" {
			return nil, nil
		}
		p, ok := cfg.AI.Providers[name]
		if !ok {
			return nil, fmt.Errorf("AI unavailable: provider %q is not configured", name)
		}
		if okUse, reason := r.providerUsable(cfg, p); !okUse {
			if r.isExternal(p) {
				return nil, fmt.Errorf("%w: provider %q: %s", ErrExternalBlocked, name, reason)
			}
			return nil, fmt.Errorf("AI unavailable: provider %q is disabled: %s", name, reason)
		}
		return []string{name}, nil
	}
	if strings.TrimSpace(req.Provider) != "" {
		first, err := pick(strings.TrimSpace(req.Provider))
		if err != nil {
			return nil, err
		}
		var list []string
		list = append(list, first...)
		for _, n := range all {
			if n != first[0] {
				list = append(list, n)
			}
		}
		return list, nil
	}
	task := req.Task
	if task == "" {
		task = "chat"
	}
	routed := ""
	if cfg.AI.Routing != nil {
		routed = cfg.AI.Routing[task]
	}
	if routed == "" {
		routed = cfg.AI.DefaultProvider
	}
	if routed != "" {
		if p, ok := cfg.AI.Providers[routed]; ok {
			if okUse, reason := r.providerUsable(cfg, p); okUse {
				list := []string{routed}
				for _, n := range all {
					if n != routed {
						list = append(list, n)
					}
				}
				return list, nil
			} else if r.isExternal(p) && len(all) == 0 {
				return nil, fmt.Errorf("%w: provider %q: %s", ErrExternalBlocked, routed, reason)
			}
		}
	}
	if len(all) == 0 {
		return nil, ErrNoProvider
	}
	// Prefer the configured default provider name among usable ones.
	if cfg.AI.DefaultProvider != "" && usable[cfg.AI.DefaultProvider] {
		list := []string{cfg.AI.DefaultProvider}
		for _, n := range all {
			if n != cfg.AI.DefaultProvider {
				list = append(list, n)
			}
		}
		return list, nil
	}
	return all, nil
}

func capUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 0 {
		return ""
	}
	b := []byte(s)
	b = b[:max]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b) + "\n[truncated]"
}

func capPrompt(system string, msgs []Message) (string, []Message) {
	total := func() int {
		n := len(system)
		for _, m := range msgs {
			n += len(m.Content)
		}
		return n
	}
	for total() > MaxPromptBytes && len(msgs) > 1 {
		msgs = msgs[1:]
	}
	if total() <= MaxPromptBytes {
		return system, msgs
	}
	if len(msgs) == 1 {
		over := total() - MaxPromptBytes
		if len(msgs[0].Content) > over {
			msgs[0].Content = capUTF8(msgs[0].Content, len(msgs[0].Content)-over-20)
		}
	}
	if total() > MaxPromptBytes {
		over := total() - MaxPromptBytes
		if len(system) > over {
			system = capUTF8(system, len(system)-over-20)
		}
	}
	if total() > MaxPromptBytes && len(msgs) == 1 {
		msgs[0].Content = capUTF8(msgs[0].Content, MaxPromptBytes-20)
	}
	if total() > MaxPromptBytes {
		system = capUTF8(system, MaxPromptBytes/2)
		if len(msgs) == 1 {
			msgs[0].Content = capUTF8(msgs[0].Content, MaxPromptBytes/2)
		}
	}
	return system, msgs
}

func prepareRequest(req Request) (Request, int, error) {
	redactions := 0
	system, n := Redact(req.System)
	redactions += n
	var msgs []Message
	for _, m := range req.Messages {
		content, n := Redact(m.Content)
		redactions += n
		role := strings.ToLower(strings.TrimSpace(m.Role))
		if role == "" {
			role = "user"
		}
		msgs = append(msgs, Message{Role: role, Content: content})
	}
	if strings.TrimSpace(req.Prompt) != "" {
		content, n := Redact(req.Prompt)
		redactions += n
		msgs = append(msgs, Message{Role: "user", Content: content})
	}
	system, msgs = capPrompt(system, msgs)
	system, n2 := Redact(system)
	redactions += n2
	for i := range msgs {
		c, rn := Redact(msgs[i].Content)
		redactions += rn
		msgs[i].Content = c
	}
	if err := PostRedactionScan(joinMessagesForScan(system, msgs)); err != nil {
		return Request{}, redactions, err
	}
	req.System = system
	req.Messages = msgs
	req.Prompt = ""
	return req, redactions, nil
}

func (r *Router) resolveKey(name string, pcfg config.AIProviderConfig, userID string) (string, string, string, error) {
	if r.keys == nil {
		if pcfg.APIKeyEnv != "" {
			if v := os.Getenv(pcfg.APIKeyEnv); v != "" {
				return v, "env:" + pcfg.APIKeyEnv, "", nil
			}
		}
		return "", "", "", nil
	}
	return r.keys.Resolve(name, userID, pcfg.APIKeyEnv)
}

func (r *Router) providerForAttempt(cfg *config.Config, name string, userID string) (Provider, config.AIProviderConfig, string, error) {
	pcfg, ok := cfg.AI.Providers[name]
	if !ok {
		return nil, pcfg, "", fmt.Errorf("provider %q is not configured", name)
	}
	if usable, reason := r.providerUsable(cfg, pcfg); !usable {
		if r.isExternal(pcfg) {
			return nil, pcfg, "", fmt.Errorf("%w: %s", ErrExternalBlocked, reason)
		}
		return nil, pcfg, "", fmt.Errorf("provider %q is disabled: %s", name, reason)
	}
	apiKey, source, _, err := r.resolveKey(name, pcfg, userID)
	if err != nil {
		return nil, pcfg, source, err
	}
	if r.isExternal(pcfg) && apiKey == "" {
		return nil, pcfg, source, fmt.Errorf("no API key configured for provider %q", name)
	}
	// Resolve again with a context-aware manager? keys.Manager.Resolve is sync.
	r.mu.RLock()
	client := r.client
	r.mu.RUnlock()
	p, err := BuildProvider(name, pcfg, apiKey, client)
	if err != nil {
		return nil, pcfg, source, err
	}
	return p, pcfg, source, nil
}

func (r *Router) timeoutFor(cfg *config.Config, pcfg config.AIProviderConfig) time.Duration {
	sec := pcfg.TimeoutSec
	if sec <= 0 {
		sec = cfg.AI.TimeoutSec
	}
	if sec <= 0 {
		sec = 120
	}
	return time.Duration(sec) * time.Second
}

func costFor(pcfg config.AIProviderConfig, promptTokens, completionTokens int) float64 {
	return float64(promptTokens)/1e6*pcfg.InputCostPer1M + float64(completionTokens)/1e6*pcfg.OutputCostPer1M
}

func (r *Router) recordAudit(e model.AIAuditEntry) {
	if r.store != nil {
		_ = r.store.InsertAIAudit(&e)
	}
}

func modelFor(cfg *config.Config, pcfg config.AIProviderConfig, task, requested string) string {
	if requested != "" {
		return requested
	}
	if strings.EqualFold(task, "classify") && pcfg.FastModel != "" {
		return pcfg.FastModel
	}
	if pcfg.Model != "" {
		return pcfg.Model
	}
	if cfg.AI.Providers != nil {
		if def, ok := cfg.AI.Providers[cfg.AI.DefaultProvider]; ok && def.Model != "" {
			return def.Model
		}
	}
	return ""
}

func requestText(req Request) string {
	return joinMessagesForScan(req.System, NormalizeMessages(Request{Messages: req.Messages}))
}

// Complete routes a completion request through the configured provider with
// redaction, post-redaction scanning, timeouts, fallbacks, cost accounting and
// audit logging.
func (r *Router) Complete(ctx context.Context, req Request) (Response, error) {
	if req.Task == "" {
		req.Task = "chat"
	}
	r.mu.RLock()
	cfg := r.cfg
	r.mu.RUnlock()
	if cfg == nil {
		return Response{}, ErrNoProvider
	}
	candidates, err := r.chooseCandidates(cfg, req)
	if err != nil {
		if r.store != nil {
			r.recordAudit(model.AIAuditEntry{Provider: req.Provider, Model: req.Model, Task: req.Task, ScanID: req.ScanID, Error: err.Error()})
		}
		return Response{}, err
	}
	prepared, redactions, perr := prepareRequest(req)
	if perr != nil {
		prov := candidates[0]
		pcfg := cfg.AI.Providers[prov]
		modelName := modelFor(cfg, pcfg, req.Task, req.Model)
		r.recordAudit(model.AIAuditEntry{
			Provider: prov, Model: modelName, Task: req.Task, ScanID: req.ScanID, Redactions: redactions,
			Error: perr.Error(), External: r.isExternal(pcfg),
		})
		return Response{}, perr
	}
	promptTokensEst := estimateTokens(requestText(prepared))
	var lastErr error
	for _, name := range candidates {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		p, pcfg, _, ferr := r.providerForAttempt(cfg, name, req.UserID)
		if ferr != nil {
			lastErr = ferr
			r.recordAudit(model.AIAuditEntry{
				Provider: name, Model: modelFor(cfg, pcfg, req.Task, req.Model), Task: req.Task, ScanID: req.ScanID,
				Redactions: redactions, Error: ferr.Error(), External: r.isExternal(pcfg),
			})
			continue
		}
		if r.isExternal(pcfg) && cfg.AI.MonthlyBudgetUSD > 0 && r.store != nil {
			spent := r.store.AISpendThisMonth()
			if spent >= cfg.AI.MonthlyBudgetUSD {
				lastErr = fmt.Errorf("monthly AI budget exceeded: spent $%.2f of $%.2f limit; local providers still allowed", spent, cfg.AI.MonthlyBudgetUSD)
				r.recordAudit(model.AIAuditEntry{
					Provider: name, Model: modelFor(cfg, pcfg, req.Task, req.Model), Task: req.Task, ScanID: req.ScanID,
					Redactions: redactions, Error: lastErr.Error(), External: true,
				})
				continue
			}
		}
		modelName := modelFor(cfg, pcfg, req.Task, req.Model)
		attempt := prepared
		attempt.Model = modelName
		if attempt.MaxTokens <= 0 {
			attempt.MaxTokens = cfg.AI.MaxTokens
		}
		timeout := r.timeoutFor(cfg, pcfg)
		actx, cancel := context.WithTimeout(ctx, timeout)
		start := time.Now()
		resp, cerr := p.Complete(actx, attempt)
		cancel()
		dur := time.Since(start).Milliseconds()
		external := r.isExternal(pcfg)
		if cerr != nil {
			lastErr = cerr
			r.recordAudit(model.AIAuditEntry{
				Provider: name, Model: modelName, Task: req.Task, ScanID: req.ScanID, Redactions: redactions,
				DurationMS: dur, Error: cerr.Error(), External: external,
			})
			if ctx.Err() != nil {
				break
			}
			continue
		}
		promptTokens := resp.PromptTokens
		if promptTokens <= 0 {
			promptTokens = promptTokensEst
		}
		completionTokens := resp.CompletionTokens
		if completionTokens <= 0 {
			completionTokens = estimateTokens(resp.Content)
		}
		cost := costFor(pcfg, promptTokens, completionTokens)
		resp.Provider = name
		resp.PromptTokens = promptTokens
		resp.CompletionTokens = completionTokens
		resp.TotalTokens = promptTokens + completionTokens
		resp.CostUSD = cost
		resp.Redactions = redactions
		resp.External = external
		if resp.Model == "" {
			resp.Model = modelName
		}
		r.recordAudit(model.AIAuditEntry{
			Provider: name, Model: resp.Model, Task: req.Task, ScanID: req.ScanID,
			PromptTokens: promptTokens, CompletionTokens: completionTokens,
			CostUSD: cost, Redactions: redactions, DurationMS: dur, External: external,
		})
		return resp, nil
	}
	if lastErr == nil {
		lastErr = ErrNoProvider
	}
	if errors.Is(lastErr, ErrNoProvider) || errors.Is(lastErr, ErrExternalBlocked) || errors.Is(lastErr, ErrSecretSurvived) {
		return Response{}, lastErr
	}
	return Response{}, unavailable("%v", lastErr)
}

// Stream routes a streaming chat completion through the same redaction,
// gating, timeout, fallback, accounting and audit path as Complete.
func (r *Router) Stream(ctx context.Context, req Request, out chan<- string) (Response, error) {
	if req.Task == "" {
		req.Task = "chat"
	}
	r.mu.RLock()
	cfg := r.cfg
	r.mu.RUnlock()
	if cfg == nil {
		return Response{}, ErrNoProvider
	}
	candidates, err := r.chooseCandidates(cfg, req)
	if err != nil {
		r.recordAudit(model.AIAuditEntry{Provider: req.Provider, Model: req.Model, Task: req.Task, ScanID: req.ScanID, Error: err.Error()})
		return Response{}, err
	}
	prepared, redactions, perr := prepareRequest(req)
	if perr != nil {
		prov := candidates[0]
		pcfg := cfg.AI.Providers[prov]
		r.recordAudit(model.AIAuditEntry{
			Provider: prov, Model: modelFor(cfg, pcfg, req.Task, req.Model), Task: req.Task, ScanID: req.ScanID,
			Redactions: redactions, Error: perr.Error(), External: r.isExternal(pcfg),
		})
		return Response{}, perr
	}
	promptTokensEst := estimateTokens(requestText(prepared))
	var lastErr error
	for _, name := range candidates {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		p, pcfg, _, ferr := r.providerForAttempt(cfg, name, req.UserID)
		if ferr != nil {
			lastErr = ferr
			r.recordAudit(model.AIAuditEntry{
				Provider: name, Model: modelFor(cfg, pcfg, req.Task, req.Model), Task: req.Task, ScanID: req.ScanID,
				Redactions: redactions, Error: ferr.Error(), External: r.isExternal(pcfg),
			})
			continue
		}
		if r.isExternal(pcfg) && cfg.AI.MonthlyBudgetUSD > 0 && r.store != nil {
			spent := r.store.AISpendThisMonth()
			if spent >= cfg.AI.MonthlyBudgetUSD {
				lastErr = fmt.Errorf("monthly AI budget exceeded: spent $%.2f of $%.2f limit; local providers still allowed", spent, cfg.AI.MonthlyBudgetUSD)
				r.recordAudit(model.AIAuditEntry{
					Provider: name, Model: modelFor(cfg, pcfg, req.Task, req.Model), Task: req.Task, ScanID: req.ScanID,
					Redactions: redactions, Error: lastErr.Error(), External: true,
				})
				continue
			}
		}
		modelName := modelFor(cfg, pcfg, req.Task, req.Model)
		attempt := prepared
		attempt.Model = modelName
		if attempt.MaxTokens <= 0 {
			attempt.MaxTokens = cfg.AI.MaxTokens
		}
		timeout := r.timeoutFor(cfg, pcfg)
		actx, cancel := context.WithTimeout(ctx, timeout)
		start := time.Now()
		chunks := make(chan string, 16)
		errCh := make(chan error, 1)
		go func() {
			errCh <- p.Stream(actx, attempt, chunks)
			close(chunks)
		}()
		var content strings.Builder
		for chunk := range chunks {
			content.WriteString(chunk)
			select {
			case out <- chunk:
			case <-actx.Done():
			}
		}
		streamErr := <-errCh
		cancel()
		dur := time.Since(start).Milliseconds()
		external := r.isExternal(pcfg)
		if streamErr != nil {
			lastErr = streamErr
			r.recordAudit(model.AIAuditEntry{
				Provider: name, Model: modelName, Task: req.Task, ScanID: req.ScanID, Redactions: redactions,
				DurationMS: dur, Error: streamErr.Error(), External: external,
			})
			if ctx.Err() != nil {
				break
			}
			continue
		}
		text := content.String()
		if text == "" && ctx.Err() == nil {
			lastErr = fmt.Errorf("provider %q returned an empty response", name)
			r.recordAudit(model.AIAuditEntry{
				Provider: name, Model: modelName, Task: req.Task, ScanID: req.ScanID, Redactions: redactions,
				DurationMS: dur, Error: lastErr.Error(), External: external,
			})
			continue
		}
		promptTokens := promptTokensEst
		completionTokens := estimateTokens(text)
		cost := costFor(pcfg, promptTokens, completionTokens)
		resp := Response{
			Content: text, Model: modelName, Provider: name,
			PromptTokens: promptTokens, CompletionTokens: completionTokens,
			TotalTokens: promptTokens + completionTokens, CostUSD: cost,
			Redactions: redactions, External: external,
		}
		r.recordAudit(model.AIAuditEntry{
			Provider: name, Model: modelName, Task: req.Task, ScanID: req.ScanID,
			PromptTokens: promptTokens, CompletionTokens: completionTokens,
			CostUSD: cost, Redactions: redactions, DurationMS: dur, External: external,
		})
		return resp, nil
	}
	if lastErr == nil {
		lastErr = ErrNoProvider
	}
	if errors.Is(lastErr, ErrNoProvider) || errors.Is(lastErr, ErrExternalBlocked) || errors.Is(lastErr, ErrSecretSurvived) {
		return Response{}, lastErr
	}
	return Response{}, unavailable("%v", lastErr)
}

// TestProvider pings a named provider using the key resolution order for the
// given actor and returns its advertised model list.
func (r *Router) TestProvider(ctx context.Context, name, userID string) ([]string, error) {
	r.mu.RLock()
	cfg := r.cfg
	r.mu.RUnlock()
	if cfg == nil {
		return nil, ErrNoProvider
	}
	p, pcfg, _, err := r.providerForAttempt(cfg, name, userID)
	if err != nil {
		return nil, err
	}
	timeout := r.timeoutFor(cfg, pcfg)
	actx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	models, err := p.Models(actx)
	if err != nil {
		// Some endpoints only implement ping; retry with Ping before failing.
		if perr := p.Ping(actx); perr != nil {
			return nil, err
		}
	}
	return models, nil
}

// DefaultModelIdentity returns the configured default provider and model.
func (r *Router) DefaultModelIdentity() (provider, model string) {
	if r == nil {
		return "", ""
	}
	cfg := r.Config()
	if cfg == nil {
		return "", ""
	}
	provider = cfg.AI.DefaultProvider
	if p, ok := cfg.AI.Providers[provider]; ok {
		model = p.Model
	}
	return provider, model
}
