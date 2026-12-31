package verify

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vulnera/internal/engine/iac"
	"vulnera/internal/engine/sast"
	"vulnera/internal/engine/secrets"
	"vulnera/internal/model"
)

func TestVerifySecretsDedupeAndRedaction(t *testing.T) {
	dir := t.TempDir()
	raw := "AKIA7Q2M9X4R8T1V5W3Z"
	if err := os.WriteFile(filepath.Join(dir, "config.py"), []byte("KEY = \""+raw+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings, _, _ := secrets.Scan(context.Background(), dir, secrets.Options{})
	if len(findings) == 0 {
		t.Fatal("expected secret finding")
	}
	// Duplicate the same finding to verify fingerprint dedupe.
	in := append(append([]model.Finding{}, findings...), findings...)
	out := VerifyFindings(in, Options{Root: dir})
	if len(out) != 1 {
		t.Fatalf("deduped findings = %d, want 1", len(out))
	}
	f := out[0]
	if f.Status != model.StatusConfirmed {
		t.Fatalf("status = %s, want confirmed", f.Status)
	}
	if f.Verification == nil || len(f.Verification.Checks) == 0 {
		t.Fatalf("verification checks missing")
	}
	b, _ := json.Marshal(f)
	if strings.Contains(string(b), raw) {
		t.Fatalf("verified finding leaked raw secret: %s", string(b))
	}
	for _, ch := range f.Verification.Checks {
		if ch.Name == "secret_redacted_in_finding" && !ch.Passed {
			t.Fatalf("redaction check failed: %+v", ch)
		}
	}
}

func TestVerifySastCorrelationAndBaseline(t *testing.T) {
	dir := t.TempDir()
	src := `from flask import request

def handler():
    q = request.args.get("q")
    cursor.execute("SELECT * FROM items WHERE name = '" + q + "'")
`
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	findings, _, _ := sast.Scan(context.Background(), dir, sast.Options{})
	if len(findings) == 0 {
		t.Fatal("expected sast finding")
	}
	out := VerifyFindings(findings, Options{Root: dir})
	if len(out) != 1 || out[0].Status != model.StatusConfirmed {
		t.Fatalf("verified sast findings = %+v", out)
	}
	// Correlation: add another finding at the same file/line.
	dupLine := out[0]
	dupLine.RuleID = "SAST-OTHER"
	dupLine.Fingerprint = ""
	dupLine.Engine = model.EngineIaC
	dupLine.Status = model.StatusPotential
	corr := VerifyFindings([]model.Finding{out[0], dupLine}, Options{Root: dir})
	if len(corr) != 2 {
		t.Fatalf("expected 2 distinct correlated findings, got %d", len(corr))
	}
	foundCorr := false
	for _, f := range corr {
		if ids, ok := f.Metadata["correlated_ids"]; ok && ids != nil {
			foundCorr = true
		}
	}
	if !foundCorr {
		t.Fatalf("expected correlated_ids metadata")
	}

	current, fixed, newCount, existingCount := CompareBaseline([]model.Finding{
		{Fingerprint: "new-fp", Status: model.StatusConfirmed},
	}, []model.Finding{
		{Fingerprint: "old-fp", Status: model.StatusConfirmed},
	})
	if len(current) != 1 || current[0].BaselineDelta != "new" || newCount != 1 || existingCount != 0 {
		t.Fatalf("baseline current marking wrong: %+v new=%d existing=%d", current, newCount, existingCount)
	}
	if len(fixed) != 1 || fixed[0].Fingerprint != "old-fp" || fixed[0].BaselineDelta != "fixed" {
		t.Fatalf("baseline fixed list wrong: %+v", fixed)
	}
}

func TestVerifyIaCRechecksFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM python:latest\nCMD [\"app\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings, _, _ := iac.Scan(context.Background(), dir, iac.Options{})
	if len(findings) == 0 {
		t.Fatal("expected iac findings")
	}
	out := VerifyFindings(findings, Options{Root: dir})
	for _, f := range out {
		if f.Status != model.StatusConfirmed {
			t.Errorf("iac rule %s status = %s, want confirmed", f.RuleID, f.Status)
		}
	}
}
