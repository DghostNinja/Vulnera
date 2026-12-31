package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vulnera/internal/config"
	"vulnera/internal/model"
)

type testEnv struct {
	srv      *Server
	ts       *httptest.Server
	dataDir  string
	stderr   bytes.Buffer
	password string
}

func newTestEnv(t *testing.T, mutate func(*config.Config)) *testEnv {
	t.Helper()
	t.Setenv("VULNERA_MASTER_KEY", "")
	t.Setenv("VULNERA_ADMIN_PASSWORD", "admin-password-123")
	cfg := config.Default()
	cfg.Server.DataDir = t.TempDir()
	cfg.Server.RateLimitPerMin = 10000
	if mutate != nil {
		mutate(cfg)
	}
	env := &testEnv{dataDir: cfg.Server.DataDir, password: os.Getenv("VULNERA_ADMIN_PASSWORD")}
	srv, err := New(Options{Config: cfg, DataDir: env.dataDir, Stderr: &env.stderr, Workers: 2})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	env.srv = srv
	env.ts = httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		env.ts.Close()
		srv.Close()
	})
	return env
}

func newClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar, Timeout: 10 * time.Second}
}

func doReq(t *testing.T, client *http.Client, method, rawURL string, body any, csrf bool, bearer string) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, rawURL, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf {
		req.Header.Set(csrfHeader, "1")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func decodeMap(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, string(data))
	}
	return m
}

func login(t *testing.T, client *http.Client, baseURL, username, password string) {
	t.Helper()
	status, body := doReq(t, client, http.MethodPost, baseURL+"/api/auth/login", map[string]string{
		"username": username, "password": password,
	}, true, "")
	if status != http.StatusOK {
		t.Fatalf("login %s status=%d body=%s", username, status, body)
	}
}

func TestAuthRBACIsolationTokensAndRateLimit(t *testing.T) {
	env := newTestEnv(t, nil)
	base := env.ts.URL
	admin := newClient(t)
	login(t, admin, base, "admin", env.password)

	status, body := doReq(t, admin, http.MethodGet, base+"/api/auth/me", nil, false, "")
	if status != 200 || !strings.Contains(string(body), `"username":"admin"`) {
		t.Fatalf("me status=%d body=%s", status, body)
	}

	// Create viewer and analyst users.
	status, body = doReq(t, admin, http.MethodPost, base+"/api/users", map[string]string{
		"username": "viewer1", "password": "viewer-password-1", "role": "viewer",
	}, true, "")
	if status != 201 {
		t.Fatalf("create viewer: %d %s", status, body)
	}
	viewerID := decodeMap(t, body)["id"].(string)
	status, body = doReq(t, admin, http.MethodPost, base+"/api/users", map[string]string{
		"username": "analyst1", "password": "analyst-password-1", "role": "analyst",
	}, true, "")
	if status != 201 {
		t.Fatalf("create analyst: %d %s", status, body)
	}

	viewer := newClient(t)
	login(t, viewer, base, "viewer1", "viewer-password-1")
	analyst := newClient(t)
	login(t, analyst, base, "analyst1", "analyst-password-1")

	// Viewer is read-only.
	status, _ = doReq(t, viewer, http.MethodGet, base+"/api/projects", nil, false, "")
	if status != 200 {
		t.Fatalf("viewer list projects = %d", status)
	}
	status, _ = doReq(t, viewer, http.MethodPost, base+"/api/projects", map[string]string{"name": "viewer-proj"}, true, "")
	if status != 403 {
		t.Fatalf("viewer create project = %d, want 403", status)
	}

	// Analyst creates a project and is automatically a member.
	status, body = doReq(t, analyst, http.MethodPost, base+"/api/projects", map[string]string{
		"name": "analyst-proj", "path": t.TempDir(),
	}, true, "")
	if status != 201 {
		t.Fatalf("analyst create project: %d %s", status, body)
	}
	p1 := decodeMap(t, body)["id"].(string)
	// Admin creates a second project.
	status, body = doReq(t, admin, http.MethodPost, base+"/api/projects", map[string]string{
		"name": "admin-proj", "path": t.TempDir(),
	}, true, "")
	if status != 201 {
		t.Fatalf("admin create project: %d %s", status, body)
	}
	p2 := decodeMap(t, body)["id"].(string)

	// Viewer only sees projects they are a member of.
	status, body = doReq(t, admin, http.MethodPost, fmt.Sprintf("%s/api/projects/%s/members", base, p1), map[string]string{
		"user_id": viewerID,
	}, true, "")
	if status != 200 {
		t.Fatalf("add member: %d %s", status, body)
	}
	status, body = doReq(t, viewer, http.MethodGet, base+"/api/projects", nil, false, "")
	if status != 200 {
		t.Fatalf("viewer list projects = %d", status)
	}
	var projectList struct {
		Projects []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"projects"`
	}
	_ = json.Unmarshal(body, &projectList)
	if len(projectList.Projects) != 1 || projectList.Projects[0].ID != p1 {
		t.Fatalf("viewer projects = %+v", projectList.Projects)
	}
	status, _ = doReq(t, viewer, http.MethodGet, base+"/api/projects/"+p2, nil, false, "")
	if status != 403 {
		t.Fatalf("viewer access to secret project = %d, want 403", status)
	}
	status, _ = doReq(t, viewer, http.MethodGet, base+"/api/findings?project_id="+p2, nil, false, "")
	if status != 403 {
		t.Fatalf("viewer findings on secret project = %d, want 403", status)
	}

	// CSRF header required for mutations.
	status, _ = doReq(t, admin, http.MethodPost, base+"/api/projects", map[string]string{"name": "no-csrf"}, false, "")
	if status != 403 {
		t.Fatalf("mutation without CSRF header = %d, want 403", status)
	}

	// Personal access token auth, shown once and hashed at rest.
	status, body = doReq(t, admin, http.MethodPost, base+"/api/tokens", map[string]any{"name": "ci"}, true, "")
	if status != 201 {
		t.Fatalf("create token: %d %s", status, body)
	}
	var tokResp struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	_ = json.Unmarshal(body, &tokResp)
	if len(tokResp.Token) != 64 {
		t.Fatalf("token plaintext len = %d", len(tokResp.Token))
	}
	tokClient := newClient(t)
	status, body = doReq(t, tokClient, http.MethodGet, base+"/api/auth/me", nil, false, tokResp.Token)
	if status != 200 || !strings.Contains(string(body), `"username":"admin"`) {
		t.Fatalf("PAT auth me = %d %s", status, body)
	}
	status, body = doReq(t, admin, http.MethodGet, base+"/api/tokens", nil, false, "")
	if strings.Contains(string(body), tokResp.Token) || strings.Contains(string(body), "token_hash") {
		t.Fatalf("token list leaked secret: %s", body)
	}
	status, _ = doReq(t, admin, http.MethodDelete, base+"/api/tokens/"+tokResp.ID, nil, true, "")
	if status != 200 {
		t.Fatalf("delete token = %d", status)
	}
	status, _ = doReq(t, tokClient, http.MethodGet, base+"/api/auth/me", nil, false, tokResp.Token)
	if status != 401 {
		t.Fatalf("deleted PAT status = %d, want 401", status)
	}

	// Rate limit test on an isolated server (3 requests per minute burst).
	limited := newTestEnv(t, func(cfg *config.Config) { cfg.Server.RateLimitPerMin = 3 })
	rlClient := newClient(t)
	okCount, limitedCount := 0, 0
	for i := 0; i < 6; i++ {
		status, _ := doReq(t, rlClient, http.MethodGet, limited.ts.URL+"/api/version", nil, false, "")
		switch status {
		case 200:
			okCount++
		case 429:
			limitedCount++
		}
	}
	if okCount != 3 || limitedCount != 3 {
		t.Fatalf("rate limit ok=%d limited=%d, want 3/3", okCount, limitedCount)
	}
}

func TestKeysChatSettingsWithFakeOpenAIAndErrorPath(t *testing.T) {
	var mu sync.Mutex
	var chatRequests []string
	var modelsAuth []string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/models":
			modelsAuth = append(modelsAuth, r.Header.Get("Authorization"))
			fmt.Fprint(w, `{"data":[{"id":"fake-model"},{"id":"fake-fast"}]}`)
		case "/chat/completions":
			data, _ := io.ReadAll(r.Body)
			chatRequests = append(chatRequests, string(data))
			fmt.Fprint(w, `{"model":"fake-model","choices":[{"message":{"content":"Test reply from fake provider"}}],"usage":{"prompt_tokens":12,"completion_tokens":5}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()

	env := newTestEnv(t, func(cfg *config.Config) {
		cfg.AI.DefaultProvider = "local-openai"
		p := cfg.AI.Providers["local-openai"]
		p.BaseURL = fake.URL
		p.Model = "fake-model"
		p.FastModel = "fake-fast"
		p.TimeoutSec = 5
		p.APIKeyEnv = "FAKE_AI_KEY_ENV"
		cfg.AI.Providers["local-openai"] = p
		cfg.AI.Providers = map[string]config.AIProviderConfig{"local-openai": p}
		cfg.AI.Routing["chat"] = "local-openai"
		cfg.AI.MaxTokens = 256
	})
	base := env.ts.URL
	admin := newClient(t)
	login(t, admin, base, "admin", env.password)

	// Settings are redacted and do not expose the env var name/value.
	status, body := doReq(t, admin, http.MethodGet, base+"/api/settings", nil, false, "")
	if status != 200 || strings.Contains(string(body), "FAKE_AI_KEY_ENV") {
		t.Fatalf("settings GET status=%d body=%s", status, body)
	}
	status, body = doReq(t, admin, http.MethodPut, base+"/api/settings", map[string]any{
		"ai": map[string]any{"external_providers_enabled": true, "data_sharing_approved": true},
	}, true, "")
	if status != 200 || !strings.Contains(string(body), `"external_providers_enabled":true`) {
		t.Fatalf("settings PUT status=%d body=%s", status, body)
	}

	// Keys: write-only add, metadata-only list, test with decrypted key.
	plaintext := "sk-test-secret-1234567890abcdef"
	status, body = doReq(t, admin, http.MethodPost, base+"/api/keys", map[string]string{
		"provider": "local-openai", "label": "fake", "key": plaintext,
	}, true, "")
	if status != 201 {
		t.Fatalf("add key: %d %s", status, body)
	}
	if strings.Contains(string(body), plaintext) || strings.Contains(string(body), "v1:") {
		t.Fatalf("key create leaked secret/ciphertext: %s", body)
	}
	keyResp := decodeMap(t, body)
	keyID := keyResp["id"].(string)
	if keyResp["last4"] != "cdef" {
		t.Fatalf("last4 = %v", keyResp["last4"])
	}
	status, body = doReq(t, admin, http.MethodGet, base+"/api/keys", nil, false, "")
	if status != 200 || strings.Contains(string(body), plaintext) || strings.Contains(string(body), "ciphertext") {
		t.Fatalf("keys list status=%d body=%s", status, body)
	}
	status, body = doReq(t, admin, http.MethodPost, base+"/api/keys/"+keyID+"/test", nil, true, "")
	if status != 200 || !strings.Contains(string(body), `"ok":true`) || !strings.Contains(string(body), "fake-model") {
		t.Fatalf("key test status=%d body=%s", status, body)
	}
	mu.Lock()
	authSeen := append([]string{}, modelsAuth...)
	mu.Unlock()
	if len(authSeen) == 0 || authSeen[0] != "Bearer "+plaintext {
		t.Fatalf("key test did not use decrypted key; authorization=%v", authSeen)
	}

	// Chat through the local fake OpenAI-compatible server.
	status, body = doReq(t, admin, http.MethodPost, base+"/api/ai/chat/sessions", map[string]string{"title": "Check"}, true, "")
	if status != 201 {
		t.Fatalf("create chat session: %d %s", status, body)
	}
	sessionID := decodeMap(t, body)["id"].(string)
	status, body = doReq(t, admin, http.MethodPost, base+"/api/ai/chat/sessions/"+sessionID+"/messages", map[string]string{
		"content": "We found AWS key AKIAABCDEFGHIJKLMNOP and contact user@example.com in app.py. What next?",
	}, true, "")
	if status != 200 {
		t.Fatalf("chat message: %d %s", status, body)
	}
	var chatResp struct {
		Message struct {
			Role    string `json:"role"`
			Content string `json:"content"`
			Tokens  int    `json:"tokens"`
		} `json:"message"`
	}
	_ = json.Unmarshal(body, &chatResp)
	if chatResp.Message.Content != "Test reply from fake provider" || chatResp.Message.Role != "assistant" || chatResp.Message.Tokens != 17 {
		t.Fatalf("chat reply = %+v", chatResp.Message)
	}
	mu.Lock()
	captured := append([]string{}, chatRequests...)
	mu.Unlock()
	if len(captured) != 1 {
		t.Fatalf("fake provider requests = %d", len(captured))
	}
	if strings.Contains(captured[0], "AKIAABCDEFGHIJKLMNOP") || strings.Contains(captured[0], "user@example.com") {
		t.Fatalf("prompt sent to provider was not redacted: %s", captured[0])
	}
	if !strings.Contains(captured[0], "[email]") || !strings.Contains(captured[0], "AKIA****OP") {
		t.Fatalf("expected redaction markers in prompt: %s", captured[0])
	}

	// Session history persisted both messages and AI audit recorded the call.
	status, body = doReq(t, admin, http.MethodGet, base+"/api/ai/chat/sessions/"+sessionID, nil, false, "")
	if status != 200 || !strings.Contains(string(body), "Test reply from fake provider") {
		t.Fatalf("session get: %d %s", status, body)
	}
	var sess struct {
		Messages []map[string]any `json:"messages"`
	}
	_ = json.Unmarshal(body, &sess)
	if len(sess.Messages) != 2 {
		t.Fatalf("session messages = %d, want 2", len(sess.Messages))
	}
	status, body = doReq(t, admin, http.MethodGet, base+"/api/ai/audits", nil, false, "")
	if status != 200 || !strings.Contains(string(body), `"task":"chat"`) || !strings.Contains(string(body), `"provider":"local-openai"`) {
		t.Fatalf("ai audits: %d %s", status, body)
	}
	// Audit log includes key actions and never plaintext.
	status, body = doReq(t, admin, http.MethodGet, base+"/api/audit", nil, false, "")
	if status != 200 || !strings.Contains(string(body), "key.add") || !strings.Contains(string(body), "key.test") || !strings.Contains(string(body), "key.use") {
		t.Fatalf("audit entries missing key actions: %s", body)
	}
	if strings.Contains(string(body), plaintext) {
		t.Fatalf("audit log leaked key plaintext")
	}

	// Provider test endpoint works through router.
	status, body = doReq(t, admin, http.MethodPost, base+"/api/ai/test", map[string]string{"provider": "local-openai"}, true, "")
	if status != 200 || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("ai test status=%d body=%s", status, body)
	}

	// Chat error path when no provider is configured: clear error, no fake reply.
	emptyEnv := newTestEnv(t, func(cfg *config.Config) {
		cfg.AI.Providers = map[string]config.AIProviderConfig{}
		cfg.AI.Routing = map[string]string{}
		cfg.AI.DefaultProvider = ""
	})
	base2 := emptyEnv.ts.URL
	admin2 := newClient(t)
	login(t, admin2, base2, "admin", emptyEnv.password)
	status, body = doReq(t, admin2, http.MethodPost, base2+"/api/ai/chat/sessions", map[string]string{"title": "no provider"}, true, "")
	if status != 201 {
		t.Fatalf("create session without provider: %d %s", status, body)
	}
	sid2 := decodeMap(t, body)["id"].(string)
	status, body = doReq(t, admin2, http.MethodPost, base2+"/api/ai/chat/sessions/"+sid2+"/messages", map[string]string{"content": "hello"}, true, "")
	if status != 503 || !strings.Contains(string(body), "AI unavailable") {
		t.Fatalf("no provider chat status=%d body=%s", status, body)
	}
	status, body = doReq(t, admin2, http.MethodGet, base2+"/api/ai/chat/sessions/"+sid2, nil, false, "")
	if status != 200 {
		t.Fatalf("get empty session: %d", status)
	}
	var emptySess struct {
		Messages []map[string]any `json:"messages"`
	}
	_ = json.Unmarshal(body, &emptySess)
	if len(emptySess.Messages) != 0 {
		t.Fatalf("failed chat stored fake messages: %+v", emptySess.Messages)
	}
}

func TestEndToEndScanJobOverServer(t *testing.T) {
	env := newTestEnv(t, nil)
	base := env.ts.URL
	admin := newClient(t)
	login(t, admin, base, "admin", env.password)

	repo := t.TempDir()
	src := "from flask import request\n\ndef handler():\n    q = request.args.get('q')\n    cursor.execute('SELECT * FROM items WHERE name = ' + q)\n\nAWS_KEY = 'AKIAABCDEFGHIJKLMNOP'\n"
	if err := os.WriteFile(filepath.Join(repo, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	status, body := doReq(t, admin, http.MethodPost, base+"/api/projects", map[string]string{
		"name": "e2e-demo", "path": repo,
	}, true, "")
	if status != 201 {
		t.Fatalf("create project: %d %s", status, body)
	}
	projectID := decodeMap(t, body)["id"].(string)

	status, body = doReq(t, admin, http.MethodGet, base+"/api/projects/"+projectID+"/app-run", nil, false, "")
	if status != 200 || !strings.Contains(string(body), `"dockerfile":false`) {
		t.Fatalf("app-run detection for project without Dockerfile: %d %s", status, body)
	}
	status, body = doReq(t, admin, http.MethodPost, base+"/api/scans", map[string]any{
		"project_id": projectID, "types": []string{"sast"}, "path": repo, "run_app": true,
	}, true, "")
	if status != 400 || !strings.Contains(string(body), "cannot start the app automatically") {
		t.Fatalf("run_app without Dockerfile: %d %s", status, body)
	}

	status, body = doReq(t, admin, http.MethodPost, base+"/api/scans", map[string]any{
		"project_id": projectID, "types": []string{"sast", "secrets"}, "path": repo,
		"config": map[string]any{"max_file_bytes": 2 * 1024 * 1024},
	}, true, "")
	if status != 201 {
		t.Fatalf("create scan: %d %s", status, body)
	}
	scanID := decodeMap(t, body)["id"].(string)

	var final map[string]any
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		status, body = doReq(t, admin, http.MethodGet, base+"/api/scans/"+scanID, nil, false, "")
		if status != 200 {
			t.Fatalf("get scan: %d %s", status, body)
		}
		final = decodeMap(t, body)
		st, _ := final["status"].(string)
		if st == "completed" || st == "failed" || st == "cancelled" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if final["status"] != "completed" {
		t.Fatalf("scan did not complete: %+v", final)
	}
	summary, _ := final["summary"].(map[string]any)
	if summary == nil || summary["total"].(float64) < 2 {
		t.Fatalf("scan summary = %+v", summary)
	}
	if final["progress"].(float64) != 1 {
		t.Fatalf("scan progress = %v", final["progress"])
	}
	status, body = doReq(t, admin, http.MethodGet, base+"/api/scans/"+scanID+"/findings", nil, false, "")
	if status != 200 || !strings.Contains(string(body), `"findings"`) || !strings.Contains(string(body), "SAST-SQLI") {
		t.Fatalf("scan findings: %d %s", status, body)
	}
	status, body = doReq(t, admin, http.MethodGet, base+"/api/findings?project_id="+projectID, nil, false, "")
	if status != 200 {
		t.Fatalf("list findings: %d %s", status, body)
	}
	var fl struct {
		Total    int `json:"total"`
		Findings []struct {
			ID string `json:"id"`
		} `json:"findings"`
	}
	_ = json.Unmarshal(body, &fl)
	if fl.Total < 2 || len(fl.Findings) < 2 {
		t.Fatalf("findings response = %+v", fl)
	}
	findingID := fl.Findings[0].ID
	status, body = doReq(t, admin, http.MethodGet, base+"/api/findings/"+findingID, nil, false, "")
	if status != 200 || !strings.Contains(string(body), `"id"`) {
		t.Fatalf("get finding: %d %s", status, body)
	}

	status, body = doReq(t, admin, http.MethodGet, base+"/api/dashboard", nil, false, "")
	if status != 200 {
		t.Fatalf("dashboard: %d %s", status, body)
	}
	var dash map[string]any
	_ = json.Unmarshal(body, &dash)
	totals := dash["totals"].(map[string]any)
	if totals["projects"].(float64) < 1 || totals["scans"].(float64) < 1 || totals["findings"].(float64) < 2 {
		t.Fatalf("dashboard totals = %+v", totals)
	}
	if len(dash["trend"].([]any)) != 14 {
		t.Fatalf("dashboard trend points = %d", len(dash["trend"].([]any)))
	}

	status, body = doReq(t, admin, http.MethodGet, base+"/api/investigations/"+scanID, nil, false, "")
	if status != 200 {
		t.Fatalf("investigation endpoint: %d %s", status, body)
	}

	// Report creation and download.
	status, body = doReq(t, admin, http.MethodPost, base+"/api/reports", map[string]string{
		"scan_id": scanID, "kind": "technical", "format": "sarif",
	}, true, "")
	if status != 201 {
		t.Fatalf("create report: %d %s", status, body)
	}
	reportID := decodeMap(t, body)["id"].(string)
	status, body = doReq(t, admin, http.MethodGet, base+"/api/reports/"+reportID+"/download", nil, false, "")
	if status != 200 || !strings.Contains(string(body), "$schema") || !strings.Contains(string(body), "runs") {
		t.Fatalf("download report: %d %s", status, body[:min(len(body), 300)])
	}
	status, body = doReq(t, admin, http.MethodGet, base+"/api/reports", nil, false, "")
	if status != 200 || !strings.Contains(string(body), reportID) {
		t.Fatalf("list reports: %d %s", status, body)
	}
	if !strings.Contains(string(body), `"project_name"`) || !strings.Contains(string(body), `"scan_types"`) {
		t.Fatalf("list reports missing codebase identity: %s", body)
	}
	status, body = doReq(t, admin, http.MethodDelete, base+"/api/reports/"+reportID, nil, true, "")
	if status != 200 || !strings.Contains(string(body), `"deleted":true`) {
		t.Fatalf("delete report: %d %s", status, body)
	}
	status, body = doReq(t, admin, http.MethodGet, base+"/api/reports/"+reportID+"/download", nil, false, "")
	if status != 404 {
		t.Fatalf("deleted report still downloadable: %d %s", status, body)
	}
	status, body = doReq(t, admin, http.MethodGet, base+"/api/reports", nil, false, "")
	if status != 200 || strings.Contains(string(body), reportID) {
		t.Fatalf("deleted report still listed: %d %s", status, body)
	}

	// Settings, integrations, intel status, benchmark list, audit endpoints.
	status, body = doReq(t, admin, http.MethodGet, base+"/api/integrations", nil, false, "")
	if status != 200 || !strings.Contains(string(body), `"tools"`) {
		t.Fatalf("integrations: %d %s", status, body)
	}
	status, body = doReq(t, admin, http.MethodGet, base+"/api/intel/status", nil, false, "")
	if status != 200 || !strings.Contains(string(body), `"advisories"`) {
		t.Fatalf("intel status: %d %s", status, body)
	}
	status, body = doReq(t, admin, http.MethodGet, base+"/api/benchmarks", nil, false, "")
	if status != 200 || !strings.Contains(string(body), `"benchmarks"`) {
		t.Fatalf("benchmarks list: %d %s", status, body)
	}
	status, body = doReq(t, admin, http.MethodGet, base+"/api/audit", nil, false, "")
	if status != 200 || !strings.Contains(string(body), "scan.create") || !strings.Contains(string(body), "report.create") {
		t.Fatalf("audit: %d %s", status, body)
	}
}

func TestFindingsBulkTabsAndAudit(t *testing.T) {
	env := newTestEnv(t, nil)
	base := env.ts.URL
	admin := newClient(t)
	login(t, admin, base, "admin", env.password)

	status, body := doReq(t, admin, http.MethodPost, base+"/api/users", map[string]string{
		"username": "analyst1", "password": "analyst-password-1", "role": "analyst",
	}, true, "")
	if status != 201 {
		t.Fatalf("create analyst: %d %s", status, body)
	}
	status, body = doReq(t, admin, http.MethodPost, base+"/api/users", map[string]string{
		"username": "viewer1", "password": "viewer-password-1", "role": "viewer",
	}, true, "")
	if status != 201 {
		t.Fatalf("create viewer: %d %s", status, body)
	}
	analyst := newClient(t)
	login(t, analyst, base, "analyst1", "analyst-password-1")
	viewer := newClient(t)
	login(t, viewer, base, "viewer1", "viewer-password-1")

	status, body = doReq(t, analyst, http.MethodPost, base+"/api/projects", map[string]string{
		"name": "bulk-project",
	}, true, "")
	if status != 201 {
		t.Fatalf("create project: %d %s", status, body)
	}
	projectID := decodeMap(t, body)["id"].(string)
	// Analyst created the project and is a member; add viewer as member.
	status, body = doReq(t, admin, http.MethodGet, base+"/api/users", nil, false, "")
	if status != 200 {
		t.Fatalf("list users: %d %s", status, body)
	}
	var users struct {
		Users []struct {
			ID       string `json:"id"`
			Username string `json:"username"`
		} `json:"users"`
	}
	_ = json.Unmarshal(body, &users)
	var viewerID string
	for _, u := range users.Users {
		if u.Username == "viewer1" {
			viewerID = u.ID
		}
	}
	if viewerID == "" {
		t.Fatal("viewer id not found")
	}
	status, _ = doReq(t, admin, http.MethodPost, base+"/api/projects/"+projectID+"/members", map[string]string{
		"user_id": viewerID,
	}, true, "")
	if status != 200 {
		t.Fatalf("add viewer member: %d", status)
	}

	deltas, err := env.srv.Store().UpsertFindings(projectID, "scan_bulk_test", []model.Finding{
		{Engine: model.EngineSAST, RuleID: "R1", Category: "sqli", Title: "First", Severity: model.SeverityHigh, Status: model.StatusPotential, Location: model.Location{File: "a.py", Line: 1}},
		{Engine: model.EngineSAST, RuleID: "R2", Category: "xss", Title: "Second", Severity: model.SeverityMedium, Status: model.StatusPotential, Location: model.Location{File: "b.py", Line: 2}},
	})
	if err != nil || len(deltas) != 2 {
		t.Fatalf("seed findings: %v deltas=%d", err, len(deltas))
	}
	id1, id2 := deltas[0].FindingID, deltas[1].FindingID

	status, body = doReq(t, analyst, http.MethodPost, base+"/api/findings/bulk", map[string]any{
		"ids": []string{id1, id2}, "action": "status", "value": "confirmed",
	}, true, "")
	if status != 200 || !strings.Contains(string(body), `"updated":2`) {
		t.Fatalf("bulk status: %d %s", status, body)
	}
	status, body = doReq(t, analyst, http.MethodPost, base+"/api/findings/bulk", map[string]any{
		"ids": []string{id1}, "action": "assign", "value": "analyst1",
	}, true, "")
	if status != 200 {
		t.Fatalf("bulk assign: %d %s", status, body)
	}
	// Viewer is denied by RBAC.
	status, _ = doReq(t, viewer, http.MethodPost, base+"/api/findings/bulk", map[string]any{
		"ids": []string{id1}, "action": "status", "value": "rejected",
	}, true, "")
	if status != 403 {
		t.Fatalf("viewer bulk status = %d, want 403", status)
	}
	// Invalid action/value and missing ids are rejected.
	status, _ = doReq(t, analyst, http.MethodPost, base+"/api/findings/bulk", map[string]any{
		"ids": []string{id1}, "action": "delete", "value": "x",
	}, true, "")
	if status != 400 {
		t.Fatalf("invalid bulk action = %d, want 400", status)
	}
	status, _ = doReq(t, analyst, http.MethodPost, base+"/api/findings/bulk", map[string]any{
		"ids": []string{id1}, "action": "status", "value": "bogus",
	}, true, "")
	if status != 400 {
		t.Fatalf("invalid bulk value = %d, want 400", status)
	}
	status, _ = doReq(t, analyst, http.MethodPost, base+"/api/findings/bulk", map[string]any{
		"ids": []string{}, "action": "status", "value": "confirmed",
	}, true, "")
	if status != 400 {
		t.Fatalf("empty bulk ids = %d, want 400", status)
	}

	// Each changed finding has events; the audit log records bulk changes.
	status, body = doReq(t, analyst, http.MethodGet, base+"/api/findings/"+id1+"/events", nil, false, "")
	if status != 200 || !strings.Contains(string(body), `"action":"status:potential-`) || !strings.Contains(string(body), `"action":"assigned"`) {
		t.Fatalf("bulk events: %d %s", status, body)
	}
	status, body = doReq(t, analyst, http.MethodGet, base+"/api/findings/"+id2+"/events", nil, false, "")
	if status != 200 || !strings.Contains(string(body), `"action":"status:potential-`) {
		t.Fatalf("second finding events: %d %s", status, body)
	}
	status, body = doReq(t, admin, http.MethodGet, base+"/api/audit", nil, false, "")
	if status != 200 || !strings.Contains(string(body), "finding.bulk.status") || !strings.Contains(string(body), "finding.bulk.assign") {
		t.Fatalf("bulk audit entries: %d %s", status, body)
	}
	// Counts and delta filters are real.
	status, body = doReq(t, analyst, http.MethodGet, base+"/api/findings?project_id="+projectID, nil, false, "")
	if status != 200 {
		t.Fatalf("list findings: %d %s", status, body)
	}
	var listResp struct {
		Total  int            `json:"total"`
		Counts map[string]int `json:"counts"`
	}
	_ = json.Unmarshal(body, &listResp)
	if listResp.Counts["all"] != 2 || listResp.Counts["confirmed"] != 2 || listResp.Counts["new"] != 2 {
		t.Fatalf("tab counts = %+v", listResp.Counts)
	}
	status, body = doReq(t, analyst, http.MethodGet, base+"/api/findings?project_id="+projectID+"&status=confirmed", nil, false, "")
	if status != 200 || !strings.Contains(string(body), `"total":2`) {
		t.Fatalf("confirmed filter: %d %s", status, body)
	}
	status, body = doReq(t, analyst, http.MethodGet, base+"/api/findings?project_id="+projectID+"&delta=new", nil, false, "")
	if status != 200 || !strings.Contains(string(body), `"total":2`) {
		t.Fatalf("delta filter: %d %s", status, body)
	}
	// Reopen maps to potential.
	status, body = doReq(t, analyst, http.MethodPost, base+"/api/findings/bulk", map[string]any{
		"ids": []string{id1, id2}, "action": "status", "value": "reopen",
	}, true, "")
	if status != 200 || !strings.Contains(string(body), `"status":"potential"`) {
		t.Fatalf("bulk reopen: %d %s", status, body)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
