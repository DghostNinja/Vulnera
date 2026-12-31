package prscan

import (
	"testing"
	"time"

	"vulnera/internal/model"
)

func TestParseDiffAndFilter(t *testing.T) {
	diff := "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -10,2 +10,4 @@\n context\n+new line 11\n+new line 12\n context\n@@ -30,0 +40,2 @@\n+added 40\n+added 41\n"
	sc := ParseUnifiedDiff(diff)
	if len(sc.Files) != 1 {
		t.Fatalf("files = %v", sc.Files)
	}
	if !sc.Includes("app.py", 11) || !sc.Includes("app.py", 41) {
		t.Fatalf("expected changed lines in scope: %v", sc.Files["app.py"])
	}
	if sc.Includes("app.py", 20) || sc.Includes("other.py", 11) {
		t.Fatalf("unchanged lines should be out of scope")
	}
	fs := []model.Finding{
		{ID: "in", Location: model.Location{File: "app.py", Line: 12}, Severity: model.SeverityHigh, Status: model.StatusConfirmed},
		{ID: "out", Location: model.Location{File: "app.py", Line: 20}, Severity: model.SeverityHigh, Status: model.StatusConfirmed},
		{ID: "repo", Location: model.Location{}, Severity: model.SeverityLow, Status: model.StatusPotential},
	}
	in, out := Filter(fs, sc)
	if len(in) != 2 || len(out) != 1 {
		t.Fatalf("in=%d out=%d", len(in), len(out))
	}
	if in[0].Metadata == nil || in[0].Metadata["pr_scoped"] != true {
		t.Fatalf("pr_scoped metadata missing with reorder-safe check: %+v", in)
	}
}

func TestGateRespectsWaiverAndStatus(t *testing.T) {
	now := time.Now()
	future := now.Add(48 * time.Hour)
	fs := []model.Finding{
		{ID: "open", Severity: model.SeverityCritical, Status: model.StatusConfirmed},
		{ID: "waived", Severity: model.SeverityCritical, Status: model.StatusConfirmed, Waiver: &model.Waiver{Reason: "accepted", Until: future}},
		{ID: "rejected", Severity: model.SeverityHigh, Status: model.StatusRejected},
		{ID: "low", Severity: model.SeverityLow, Status: model.StatusPotential},
	}
	hits := Gate(fs, "high", now)
	if len(hits) != 1 || hits[0].ID != "open" {
		t.Fatalf("gate hits = %+v", hits)
	}
	if !fs[1].ActiveWaiver(now) || fs[1].ActiveWaiver(future.Add(time.Hour)) {
		t.Fatalf("waiver active window wrong")
	}
}

func TestParsePRRefAndComments(t *testing.T) {
	ref, err := ParsePRRef("DghostNinja/Vulnera#42")
	if err != nil || ref.Owner != "DghostNinja" || ref.Repo != "Vulnera" || ref.Number != 42 {
		t.Fatalf("ref = %+v err=%v", ref, err)
	}
	if _, err := ParsePRRef("bad"); err == nil {
		t.Fatal("expected error for bad ref")
	}
	fs := []model.Finding{{Severity: model.SeverityHigh, Title: "SQL injection", RuleID: "R1", Engine: "sast", Status: model.StatusConfirmed, Location: model.Location{File: "a.py", Line: 3}, Description: "desc", Remediation: "fix: bind params"}}
	cs := Comments(fs, 5)
	if len(cs) != 1 || cs[0].Path != "a.py" || cs[0].Line != 3 || cs[0].Body == "" {
		t.Fatalf("comments = %+v", cs)
	}
}
