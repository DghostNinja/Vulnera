package remediate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vulnera/internal/model"
)

func TestGenerateGuidanceAndPatch(t *testing.T) {
	dir := t.TempDir()
	src := "def get_user(cursor, user_id):\n    cursor.execute(\"SELECT * FROM users WHERE id = \" + user_id)\n"
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	f := model.Finding{
		Engine: model.EngineSAST, RuleID: "SAST-SQLI", Category: "sql_injection",
		Title: "SQL injection", Severity: model.SeverityCritical, Status: model.StatusConfirmed,
		Location: model.Location{File: "app.py", Line: 2},
	}
	Generate(&f, dir)
	for _, want := range []string{"What is wrong", "Why it matters", "Exact fix", "Verification steps"} {
		if !strings.Contains(f.Remediation, want) {
			t.Errorf("remediation missing %q:\n%s", want, f.Remediation)
		}
	}
	if f.FixExample == "" {
		t.Errorf("expected language-aware fix example")
	}
	if f.Patch == nil || !f.Patch.Available || f.Patch.Diff == "" {
		t.Fatalf("expected deterministic SQL patch, got %+v", f.Patch)
	}
	if !strings.Contains(f.Patch.Diff, "--- a/app.py") || !strings.Contains(f.Patch.Diff, "+++ b/app.py") {
		t.Errorf("patch diff missing file headers:\n%s", f.Patch.Diff)
	}
	if strings.Contains(f.Remediation, "\u2014") || strings.Contains(f.Remediation, "\u2013") {
		t.Errorf("remediation contains em/en dash")
	}
}
