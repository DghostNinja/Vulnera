package dast

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"vulnera/internal/model"
)

func TestDASTProbesScopeRedactionAndAuthDifferential(t *testing.T) {
	var outOfScopeHits int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&outOfScopeHits, 1)
		fmt.Fprintln(w, "out of scope")
	}))
	defer evil.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><body>
<a href="/echo?name=x">echo</a>
<a href="/redirect?next=/home">redirect</a>
<a href="/file?name=readme.txt">file</a>
<a href="/search?q=term">search</a>
<a href="%s/out">external</a>
</body></html>`, evil.URL)
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<h1>Hello %s</h1>", r.URL.Query().Get("name"))
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
	})
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if strings.Contains(name, "etc/passwd") {
			fmt.Fprintln(w, "root:x:0:0:root:/root:/bin/bash")
			return
		}
		fmt.Fprintln(w, "readme")
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "'") {
			http.Error(w, "sqlite3 syntax error near '"+q+"'", http.StatusInternalServerError)
			return
		}
		fmt.Fprintln(w, "no results")
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "APP_ENV=demo")
		fmt.Fprintln(w, "DATABASE_URL=sqlite://demo.db")
	})
	mux.HandleFunc("/api/leak", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"data":"protected-record","owner":"user-1"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	token := "very-secret-bearer-token-123456"
	findings, warnings := Scan(context.Background(), Options{
		Target: srv.URL,
		Config: model.ScanConfig{
			Depth: 2, MaxRequests: 300, RatePerSec: 500, Concurrency: 4, TimeoutSec: 5,
			Auth:           &model.DASTAuth{Type: "bearer", Token: token},
			ProtectedPaths: []string{"/api/leak"},
		},
	})
	_ = warnings
	if atomic.LoadInt32(&outOfScopeHits) != 0 {
		t.Fatalf("crawler fetched out-of-scope host %d times", outOfScopeHits)
	}
	byRule := map[string]model.Finding{}
	for _, f := range findings {
		byRule[f.RuleID] = f
	}
	for _, rule := range []string{"DAST-XSS-REFLECTED", "DAST-SQLI-ERROR", "DAST-OPEN-REDIRECT", "DAST-PATH-TRAVERSAL", "DAST-EXPOSED-FILE", "DAST-AUTH-DIFF"} {
		f, ok := byRule[rule]
		if !ok {
			t.Errorf("missing finding %s; got rules %v", rule, keysOf(byRule))
			continue
		}
		if f.Status != model.StatusConfirmed {
			t.Errorf("%s status = %s, want confirmed", rule, f.Status)
		}
		if len(f.Evidence) < 2 {
			t.Errorf("%s missing evidence", rule)
		}
	}
	if f, ok := byRule["DAST-XSS-REFLECTED"]; ok {
		if f.Location.File != "/echo" || f.Category != "xss" || f.Severity != model.SeverityHigh {
			t.Errorf("xss finding metadata = %+v", f)
		}
	}
	if f, ok := byRule["DAST-AUTH-DIFF"]; ok {
		for _, ev := range f.Evidence {
			if strings.Contains(ev.Content, token) {
				t.Fatalf("auth differential evidence leaked bearer token: %s", ev.Content)
			}
		}
		if !strings.Contains(f.Evidence[0].Content, "Authorization: ****") {
			t.Errorf("expected redacted Authorization header, got %q", f.Evidence[0].Content)
		}
	}
	if f, ok := byRule["DAST-EXPOSED-FILE"]; ok && f.Location.File != "/.env" {
		t.Errorf("exposed file path = %s", f.Location.File)
	}
	// Security header and cookie checks should exist as non-confirmed observations.
	for _, f := range findings {
		if f.Category == "security_headers" && f.Status == model.StatusConfirmed {
			t.Errorf("security header observation should not be confirmed without deterministic marker")
		}
	}
}

func keysOf(m map[string]model.Finding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestExposedFileIgnoresHTMLCatchAll(t *testing.T) {
	const page = `<!DOCTYPE html><html><head><title>API docs</title><style>body{}</style></head>
<body><h1>GraphQL Bookstore API</h1><pre>DATABASE_URL=postgresql://bookstore_user:pass@localhost:5432/bookstore_db
JWT_SECRET=CHANGE_ME_IN_PRODUCTION_real_jwt_secret_key_2024</pre></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, page)
	}))
	defer srv.Close()
	findings, _ := Scan(context.Background(), Options{
		Target: srv.URL,
		Config: model.ScanConfig{Depth: 1, MaxRequests: 30, RatePerSec: 500, Concurrency: 2, TimeoutSec: 5, Intensity: "light"},
	})
	for _, f := range findings {
		if f.RuleID == "DAST-EXPOSED-FILE" {
			t.Fatalf("HTML catch-all page flagged as exposed file: %+v", f)
		}
	}
}

func TestLooksLikeEnvFile(t *testing.T) {
	if _, ok := looksLikeEnvFile(200, "APP_ENV=demo\nDATABASE_URL=sqlite://demo.db\n"); !ok {
		t.Fatalf("real .env content was not detected")
	}
	if _, ok := looksLikeEnvFile(200, "FOO=bar\nBAZ=qux\n"); ok {
		t.Fatalf("non-sensitive assignments should not be reported as exposed .env")
	}
	if _, ok := looksLikeEnvFile(200, "<html><body><pre>SECRET_KEY=abc</pre></body></html>"); ok {
		t.Fatalf("HTML document should not match exposed .env")
	}
	if _, ok := looksLikeEnvFile(404, "DATABASE_URL=x"); ok {
		t.Fatalf("404 should not match exposed .env")
	}
}
