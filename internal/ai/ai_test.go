package ai

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"vulnera/internal/config"
	"vulnera/internal/keys"
	"vulnera/internal/model"
	"vulnera/internal/store"
)

func TestRedactionAndPostScan(t *testing.T) {
	raw := "AWS_KEY=AKIAABCDEFGHIJKLMNOP\ncontact alice@example.com\nAuthorization: Bearer abcdef1234567890\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
	out, count := Redact(raw)
	if count == 0 {
		t.Fatal("expected redactions")
	}
	for _, leak := range []string{"AKIAABCDEFGHIJKLMNOP", "alice@example.com", "abcdef1234567890", "MIIEowIBAAKCAQEA"} {
		if strings.Contains(out, leak) {
			t.Fatalf("redacted output leaked %q:\n%s", leak, out)
		}
	}
	if err := PostRedactionScan(out); err != nil {
		t.Fatalf("post scan on redacted text: %v", err)
	}
	if err := PostRedactionScan("value AKIAABCDEFGHIJKLMNOP"); !errors.Is(err, ErrSecretSurvived) {
		t.Fatalf("post scan raw secret err=%v, want ErrSecretSurvived", err)
	}
}

func newAIEnv(t *testing.T, mutate func(*config.Config)) (*Router, *store.Store, *keys.Manager, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := config.Default()
	cfg.AI.Providers = map[string]config.AIProviderConfig{}
	cfg.AI.Routing = map[string]string{}
	if mutate != nil {
		mutate(cfg)
	}
	km, err := keys.New(st, dir)
	if err != nil {
		t.Fatal(err)
	}
	return NewRouter(cfg, km, st), st, km, cfg
}

func TestExternalProviderGatingRequiresBothFlagsAndCostAudit(t *testing.T) {
	var mu sync.Mutex
	var gotAuth string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/models":
			io.WriteString(w, `{"data":[{"id":"ext-model"}]}`)
		case "/chat/completions":
			io.WriteString(w, `{"model":"ext-model","choices":[{"message":{"content":"external reply"}}],"usage":{"prompt_tokens":1000,"completion_tokens":500}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()

	pcfg := config.AIProviderConfig{
		Type: "external_openai", BaseURL: fake.URL, Model: "ext-model",
		External: true, InputCostPer1M: 2.0, OutputCostPer1M: 4.0, TimeoutSec: 5,
	}
	router, st, km, cfg := newAIEnv(t, func(c *config.Config) {
		c.AI.Providers["ext"] = pcfg
		c.AI.DefaultProvider = "ext"
	})
	if _, err := km.Add("admin", "workspace", "ext", "test", "sk-ext-secret-1234567890"); err != nil {
		t.Fatal(err)
	}
	req := Request{Task: "chat", Prompt: "hello"}
	_, err := router.Complete(context.Background(), req)
	if !errors.Is(err, ErrExternalBlocked) {
		t.Fatalf("external without flags err=%v, want ErrExternalBlocked", err)
	}
	// Only one flag is not enough.
	cfg.AI.ExternalProvidersEnabled = true
	router.SetConfig(cfg)
	if _, err := router.Complete(context.Background(), req); !errors.Is(err, ErrExternalBlocked) {
		t.Fatalf("external with one flag err=%v, want blocked", err)
	}
	cfg.AI.DataSharingApproved = true
	router.SetConfig(cfg)
	resp, err := router.Complete(context.Background(), req)
	if err != nil {
		t.Fatalf("external with both flags: %v", err)
	}
	if resp.Content != "external reply" || !resp.External || resp.Provider != "ext" {
		t.Fatalf("external response = %+v", resp)
	}
	if resp.CostUSD != 0.004 {
		t.Fatalf("cost = %v, want 0.004", resp.CostUSD)
	}
	mu.Lock()
	auth := gotAuth
	mu.Unlock()
	if auth != "Bearer sk-ext-secret-1234567890" {
		t.Fatalf("external auth header = %q", auth)
	}
	audits, err := st.ListAIAudits(20)
	if err != nil || len(audits) == 0 {
		t.Fatalf("ai audits = %v err=%v", audits, err)
	}
	foundSuccess := false
	for _, a := range audits {
		if a.Provider == "ext" && a.Error == "" && a.External && a.PromptTokens == 1000 && a.CompletionTokens == 500 {
			foundSuccess = true
		}
	}
	if !foundSuccess {
		t.Fatalf("missing external success audit: %+v", audits)
	}
}

func TestRouterFastModelRedactionAdvisoryAndInvestigationHooks(t *testing.T) {
	var mu sync.Mutex
	var prompts []string
	var modelNames []string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		var body struct {
			Model    string `json:"model"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(data, &body)
		mu.Lock()
		modelNames = append(modelNames, body.Model)
		for _, m := range body.Messages {
			prompts = append(prompts, m.Content)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		last := ""
		if len(body.Messages) > 0 {
			last = body.Messages[len(body.Messages)-1].Content
		}
		switch {
		case strings.Contains(last, "List known security advisories"):
			io.WriteString(w, `{"model":"fake-fast","choices":[{"message":{"content":"[{\"id\":\"CVE-2099-0001\",\"summary\":\"demo advisory\",\"severity\":\"high\",\"aliases\":[\"GHSA-test\"]}]"}}],"usage":{"prompt_tokens":20,"completion_tokens":10}}`)
		default:
			io.WriteString(w, `{"model":"fake-fast","choices":[{"message":{"content":"- check sanitizer between source and sink\n- verify auth middleware"}}],"usage":{"prompt_tokens":30,"completion_tokens":12}}`)
		}
	}))
	defer fake.Close()

	router, st, _, cfg := newAIEnv(t, func(c *config.Config) {
		c.AI.Providers["local"] = config.AIProviderConfig{
			Type: "openai_compatible", BaseURL: fake.URL, Model: "fake-main",
			FastModel: "fake-fast", TimeoutSec: 5,
		}
		c.AI.DefaultProvider = "local"
		c.AI.Routing = map[string]string{"classify": "local", "intel": "local", "reasoning": "local", "chat": "local"}
	})
	secret := "AKIAABCDEFGHIJKLMNOP"
	resp, err := router.Complete(context.Background(), Request{
		Task: "classify", Prompt: "Classify this snippet with key " + secret + " and email bob@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Content == "" {
		t.Fatal("empty response")
	}
	mu.Lock()
	if len(modelNames) == 0 || modelNames[0] != "fake-fast" {
		t.Fatalf("classify did not use fast model: %v", modelNames)
	}
	if strings.Contains(prompts[0], secret) || strings.Contains(prompts[0], "bob@example.com") {
		t.Fatalf("prompt not redacted: %s", prompts[0])
	}
	mu.Unlock()

	// Advisory researcher output parsing + audit task intel.
	adv := &AdvisoryResearcher{Router: router, UserID: "usr_1"}
	list, err := adv.ResearchAdvisories(context.Background(), "PyPI", "demo", "1.0.0")
	if err != nil || len(list) != 1 || list[0].ID != "CVE-2099-0001" || list[0].Provider != "local" {
		t.Fatalf("advisories = %+v err=%v", list, err)
	}
	// Investigation reviewer sends redacted content and audits task reasoning.
	rev := &InvestigationReviewer{Router: router, UserID: "usr_1"}
	finding := model.Finding{ID: "fnd_1", Title: "SQL injection", RuleID: "SAST-SQLI", Category: "sql_injection", Severity: "high", Status: "potential", Location: model.Location{File: "app.py", Line: 4}}
	out, err := rev.ReviewFinding(context.Background(), finding, "cursor.execute(f'SELECT {user_id}') // key "+secret)
	if err != nil || !strings.Contains(out, "sanitizer") {
		t.Fatalf("review = %q err=%v", out, err)
	}
	mu.Lock()
	lastPrompt := prompts[len(prompts)-1]
	mu.Unlock()
	if strings.Contains(lastPrompt, secret) {
		t.Fatalf("investigation prompt leaked secret: %s", lastPrompt)
	}
	audits, _ := st.ListAIAudits(50)
	tasks := map[string]bool{}
	for _, a := range audits {
		tasks[a.Task] = true
	}
	if !tasks["classify"] || !tasks["intel"] || !tasks["reasoning"] {
		t.Fatalf("missing audit tasks: %v", tasks)
	}
	_ = cfg
}
