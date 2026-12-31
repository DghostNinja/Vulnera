package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDetectGracefulWhenMissing(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	stats := Detect()
	if len(stats) != len(DefaultAdapters()) {
		t.Fatalf("status count = %d, want %d", len(stats), len(DefaultAdapters()))
	}
	for _, st := range stats {
		if st.Installed {
			t.Errorf("tool %s should not be installed with empty PATH", st.Name)
		}
	}
	findings, warnings := Run(context.Background(), "semgrep", dir, Options{})
	if len(findings) != 0 || len(warnings) == 0 {
		t.Fatalf("expected warning and no findings for missing tool, got findings=%d warnings=%v", len(findings), warnings)
	}
}

func writeFakeTool(t *testing.T, dir, name, script string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestFakeSemgrepAdapterNormalizes(t *testing.T) {
	bin := t.TempDir()
	target := t.TempDir()
	app := filepath.Join(target, "app.py")
	if err := os.WriteFile(app, []byte("q = request.args.get('q')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
cat <<'EOF'
{"results":[{"check_id":"python.lang.security.audit.sqli","path":"` + app + `","start":{"line":1,"col":1},"end":{"line":1},"extra":{"message":"SQL injection","severity":"ERROR","lines":"q = request.args.get('q')","metadata":{"category":"security"}}}]}
EOF
`
	writeFakeTool(t, bin, "semgrep", script)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	findings, warnings := Run(context.Background(), "semgrep", target, Options{Timeout: 2 * time.Second})
	if len(warnings) > 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	f := findings[0]
	if f.Engine != "tool" || f.Metadata["tool"] != "semgrep" {
		t.Errorf("engine/metadata not normalized: engine=%s meta=%v", f.Engine, f.Metadata)
	}
	if f.Category != "sql_injection" || f.Severity != "high" || f.Location.File != "app.py" {
		t.Errorf("unexpected normalized finding: %+v", f)
	}
}

func TestFakeGitleaksRedaction(t *testing.T) {
	bin := t.TempDir()
	target := t.TempDir()
	raw := "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456"
	script := `#!/bin/sh
cat <<'EOF'
[{"RuleID":"github-pat","Description":"GitHub token","File":"config.js","StartLine":1,"EndLine":1,"Secret":"` + raw + `","Match":"const t = \"` + raw + `\""}]
EOF
`
	writeFakeTool(t, bin, "gitleaks", script)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	findings, _ := Run(context.Background(), "gitleaks", target, Options{Timeout: 2 * time.Second})
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	b, _ := json.Marshal(findings[0])
	if strings.Contains(string(b), raw) {
		t.Fatalf("tool finding leaked raw secret: %s", string(b))
	}
	if findings[0].Category != "hardcoded_secret" {
		t.Errorf("category = %s, want hardcoded_secret", findings[0].Category)
	}
}
