package triage

import (
	"testing"

	"vulnera/internal/model"
)

func TestSuppressDuplicatesAcrossEngines(t *testing.T) {
	fs := []model.Finding{
		{ID: "a", Engine: model.EngineSAST, RuleID: "sast-sql-injection", Title: "SQL injection", Category: "injection", Severity: model.SeverityHigh,
			Location: model.Location{File: "app.py", Line: 20}, Status: model.StatusPotential},
		{ID: "b", Engine: "tool", RuleID: "semgrep.python.django.sqli", Title: "SQL injection in query", Category: "injection", Severity: model.SeverityHigh,
			Location: model.Location{File: "app.py", Line: 21}, Status: model.StatusConfirmed},
		{ID: "c", Engine: model.EngineSAST, RuleID: "sast-eval", Title: "Code injection", Category: "injection", Severity: model.SeverityHigh,
			Location: model.Location{File: "app.py", Line: 60}, Status: model.StatusPotential},
	}
	out, suppressed := SuppressDuplicates(fs)
	if suppressed != 1 {
		t.Fatalf("expected 1 suppressed duplicate, got %d", suppressed)
	}
	if out[1].Status != model.StatusRejected {
		t.Fatalf("external tool duplicate should be rejected, got %s", out[1].Status)
	}
	if out[0].Status != model.StatusPotential {
		t.Fatalf("built-in finding should win, got %s", out[0].Status)
	}
	if out[2].Status != model.StatusPotential {
		t.Fatalf("unrelated finding must not change, got %s", out[2].Status)
	}
	if out[1].Verification == nil || out[1].Metadata["duplicate_of"] != "a" {
		t.Fatalf("duplicate note not recorded: %+v", out[1])
	}
}

func TestSecretsEngineWinsOverSAST(t *testing.T) {
	fs := []model.Finding{
		{ID: "s", Engine: model.EngineSAST, RuleID: "hardcoded-aws-key", Title: "Hardcoded AWS key", Category: "secrets", Severity: model.SeverityHigh,
			Location: model.Location{File: "config.py", Line: 3}, Status: model.StatusHighConfidence},
		{ID: "k", Engine: model.EngineSecrets, RuleID: "aws-access-key", Title: "AWS access key", Category: "secrets", Severity: model.SeverityHigh,
			Location: model.Location{File: "config.py", Line: 3}, Status: model.StatusConfirmed},
	}
	out, suppressed := SuppressDuplicates(fs)
	if suppressed != 1 || out[0].Status != model.StatusRejected || out[1].Status != model.StatusConfirmed {
		t.Fatalf("secrets engine should win: suppressed=%d statuses=%s,%s", suppressed, out[0].Status, out[1].Status)
	}
}

func TestParseVerdict(t *testing.T) {
	cases := []struct {
		in   string
		want string
		conf int
	}{
		{"{\"verdict\":\"false_positive\",\"confidence\":85,\"reason\":\"sanitized\"}", "false_positive", 85},
		{"Here is the result:\n```json\n{\"verdict\":\"true_positive\",\"confidence\":200,\"reason\":\"real\"}\n```", "true_positive", 100},
		{"{\"verdict\":\"maybe\",\"confidence\":-5,\"reason\":\"?\"}", "uncertain", 0},
	}
	for _, c := range cases {
		v, err := parseVerdict(c.in)
		if err != nil {
			t.Fatalf("parse failed: %v", err)
		}
		if v.Verdict != c.want || v.Confidence != c.conf {
			t.Fatalf("got %+v want verdict=%s conf=%d", v, c.want, c.conf)
		}
	}
	if _, err := parseVerdict("no json here"); err == nil {
		t.Fatal("expected error for non-JSON content")
	}
}

func TestApplyVerdictOnlyDowngrades(t *testing.T) {
	// high confidence false positive -> rejected
	f := model.Finding{ID: "x", Status: model.StatusPotential}
	applyVerdict(&f, Verdict{Verdict: "false_positive", Confidence: 80, Reason: "not reachable"}, "p", "m")
	if f.Status != model.StatusRejected {
		t.Fatalf("expected rejected, got %s", f.Status)
	}
	if f.Metadata["ai_triage"] == nil {
		t.Fatal("ai_triage metadata missing")
	}
	// low confidence false positive -> unchanged
	g := model.Finding{ID: "y", Status: model.StatusPotential}
	applyVerdict(&g, Verdict{Verdict: "false_positive", Confidence: 40, Reason: "unsure"}, "p", "m")
	if g.Status != model.StatusPotential {
		t.Fatalf("low-confidence verdict must not change status, got %s", g.Status)
	}
	// true positive never confirms a potential finding
	h := model.Finding{ID: "z", Status: model.StatusPotential}
	applyVerdict(&h, Verdict{Verdict: "true_positive", Confidence: 99, Reason: "looks real"}, "p", "m")
	if h.Status != model.StatusPotential {
		t.Fatalf("AI must never confirm, got %s", h.Status)
	}
}
