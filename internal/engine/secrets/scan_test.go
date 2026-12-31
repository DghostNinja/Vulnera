package secrets

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vulnera/internal/model"
)

func TestDetectLineAndRedaction(t *testing.T) {
	aws := "AKIA7Q2M9X4R8T1V5W3Z"
	line := `AWS_ACCESS_KEY_ID = "` + aws + `"`
	matches := DetectLine(line)
	if len(matches) == 0 {
		t.Fatalf("expected AWS key detection")
	}
	if matches[0].Value != aws {
		t.Fatalf("raw match value = %q, want %q", matches[0].Value, aws)
	}
	if matches[0].Redacted == aws || strings.Contains(matches[0].Redacted, aws) {
		t.Fatalf("redacted value leaked raw secret: %q", matches[0].Redacted)
	}
	if !strings.Contains(matches[0].Redacted, "****") {
		t.Fatalf("redacted value missing mask: %q", matches[0].Redacted)
	}
	redLine := RedactLine(line)
	if strings.Contains(redLine, aws) {
		t.Fatalf("RedactLine leaked raw secret: %q", redLine)
	}
}

func TestPlaceholderAllowlistAndEntropy(t *testing.T) {
	for _, v := range []string{"changeme_changeme", "example_value_123", "your_api_key_here", "placeholder_value"} {
		if !Allowlisted(v) {
			t.Errorf("expected %q to be allowlisted", v)
		}
	}
	if Allowlisted("Xk9Qm2Lp7Rt4Vz8Wn3Bc6Yh1") {
		t.Errorf("high entropy random value should not be allowlisted")
	}
	if Entropy("aaaaaaaaaaaa") != 0 {
		t.Errorf("constant string entropy should be zero")
	}
	if Entropy("Xk9Qm2Lp7Rt4Vz8Wn3Bc6Yh1") < 4.2 {
		t.Errorf("expected high entropy for random string")
	}
}

func TestScanRedactsEveryStoredField(t *testing.T) {
	dir := t.TempDir()
	gh := "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456"
	aws := "AKIA7Q2M9X4R8T1V5W3Z"
	content := "GITHUB_TOKEN = \"" + gh + "\"\nAWS_ACCESS_KEY_ID = \"" + aws + "\"\npassword = \"changeme_changeme\"\n"
	if err := os.WriteFile(filepath.Join(dir, "config.py"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	findings, stats, warnings := Scan(context.Background(), dir, Options{})
	if len(warnings) > 0 {
		t.Logf("warnings: %v", warnings)
	}
	if stats.FilesScanned != 1 {
		t.Fatalf("files scanned = %d, want 1", stats.FilesScanned)
	}
	if len(findings) < 2 {
		t.Fatalf("expected at least 2 secret findings, got %d", len(findings))
	}
	seen := map[string]bool{}
	for _, f := range findings {
		seen[f.RuleID] = true
		if f.Status != model.StatusConfirmed {
			t.Errorf("strong secret %s status = %s, want confirmed", f.RuleID, f.Status)
		}
		b, _ := json.Marshal(f)
		if strings.Contains(string(b), gh) || strings.Contains(string(b), aws) {
			t.Fatalf("finding %s leaked raw secret: %s", f.RuleID, string(b))
		}
		if len(f.Evidence) == 0 || !f.Evidence[0].Redacted {
			t.Errorf("finding %s evidence must be marked redacted", f.RuleID)
		}
	}
	if !seen["SEC-GITHUB-TOKEN"] || !seen["SEC-AWS-AK"] {
		t.Fatalf("missing expected secret rules, got %v", seen)
	}
	for _, f := range findings {
		if f.Location.File == "config.py" && f.Location.Line == 3 {
			t.Fatalf("placeholder assignment should not be reported: %+v", f)
		}
	}
}
