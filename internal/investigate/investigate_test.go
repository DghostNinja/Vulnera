package investigate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vulnera/internal/engine/sast"
	"vulnera/internal/model"
	"vulnera/internal/store"
)

func sastFindingForTest(t *testing.T) (string, model.Finding) {
	t.Helper()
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
	f := findings[0]
	f.Status = model.StatusPotential
	return dir, f
}

func TestDeterministicPlannerPersistsAndResumes(t *testing.T) {
	dir, finding := sastFindingForTest(t)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scanID := "scan_inv_test"
	findings := []model.Finding{finding}
	updated, inv, err := Run(context.Background(), findings, Options{
		ScanID: scanID, ProjectID: "prj_test", Root: dir, Store: st, Budget: 20, Workers: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(updated) != 1 {
		t.Fatalf("updated findings = %d, want 1", len(updated))
	}
	if inv == nil || len(inv.Hypotheses) == 0 || len(inv.Tasks) == 0 {
		t.Fatalf("expected hypotheses and tasks, got %+v", inv)
	}
	kinds := map[string]bool{}
	for _, task := range inv.Tasks {
		kinds[task.Kind] = true
		if task.Status != "done" {
			t.Errorf("task %s status = %s, want done", task.Kind, task.Status)
		}
		if task.Result == "" {
			t.Errorf("task %s has no result", task.Kind)
		}
	}
	for _, want := range []string{"collect_context", "check_auth", "trace_flow", "verify"} {
		if !kinds[want] {
			t.Errorf("missing planned task kind %s (got %v)", want, kinds)
		}
	}
	if inv.Status != "complete" {
		t.Fatalf("investigation status = %s, want complete", inv.Status)
	}
	if len(inv.Hypotheses[0].Evidence) == 0 {
		t.Fatalf("hypothesis has no evidence")
	}
	persisted, err := st.GetInvestigationByScan(scanID)
	if err != nil {
		t.Fatal(err)
	}
	if len(persisted.Tasks) != len(inv.Tasks) || persisted.Status != "complete" {
		t.Fatalf("persisted investigation mismatch: %+v", persisted)
	}
	// Resume with the same scan should not duplicate tasks.
	finding2 := finding
	_, inv2, err := Run(context.Background(), []model.Finding{finding2}, Options{
		ScanID: scanID, ProjectID: "prj_test", Root: dir, Store: st, Budget: 20, Workers: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(inv2.Tasks) != len(inv.Tasks) {
		t.Fatalf("resume duplicated tasks: %d -> %d", len(inv.Tasks), len(inv2.Tasks))
	}
}

func TestBudgetAndMissingEvidenceQuestion(t *testing.T) {
	dir, finding := sastFindingForTest(t)
	// Point at a missing file to trigger an unresolved missing evidence question.
	finding.Location.File = "missing.py"
	_, inv, err := Run(context.Background(), []model.Finding{finding}, Options{
		ScanID: "scan_budget", Root: dir, Budget: 1, Workers: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if inv.Status != "budget_exhausted" {
		t.Fatalf("status = %s, want budget_exhausted", inv.Status)
	}
	if len(inv.Tasks) > 1 {
		t.Fatalf("budget exceeded: %d tasks", len(inv.Tasks))
	}
	if len(inv.Questions) == 0 {
		t.Fatalf("expected unresolved question for missing evidence")
	}
}

type fakeReviewer struct {
	called  int
	excerpt string
}

func (f *fakeReviewer) Name() string { return "fake" }
func (f *fakeReviewer) ReviewFinding(ctx context.Context, finding model.Finding, excerpt string) (string, error) {
	f.called++
	f.excerpt = excerpt
	return "- check whether input is parameterized\n- verify middleware coverage", nil
}

func TestAIReviewAddsReasoningWithoutConfirming(t *testing.T) {
	dir, finding := sastFindingForTest(t)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Baseline deterministic investigation without AI.
	stBase, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer stBase.Close()
	baseUpdated, _, err := Run(context.Background(), []model.Finding{finding}, Options{
		ScanID: "scan_ai_base", ProjectID: "prj_ai", Root: dir, Store: stBase, Budget: 50, Workers: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	baselineStatus := baseUpdated[0].Status
	reviewer := &fakeReviewer{}
	updated, inv, err := Run(context.Background(), []model.Finding{finding}, Options{
		ScanID: "scan_ai_inv", ProjectID: "prj_ai", Root: dir, Store: st, Budget: 50, Workers: 2, AI: reviewer,
	})
	if err != nil {
		t.Fatal(err)
	}
	if reviewer.called != 1 {
		t.Fatalf("reviewer called %d times", reviewer.called)
	}
	if reviewer.excerpt == "" {
		t.Fatalf("missing excerpt passed to reviewer")
	}
	if len(updated) != 1 {
		t.Fatalf("updated findings = %d", len(updated))
	}
	if updated[0].Status != baselineStatus {
		t.Fatalf("AI review changed status from %s to %s", baselineStatus, updated[0].Status)
	}
	foundTask := false
	for _, task := range inv.Tasks {
		if task.Kind == "ai_review" && task.Status == "done" {
			foundTask = true
		}
	}
	if !foundTask {
		t.Fatalf("missing ai_review task: %+v", inv.Tasks)
	}
	foundEvidence := false
	for _, ev := range updated[0].Evidence {
		if ev.Kind == "reasoning" && ev.Label == "AI hypothesis (unverified)" && ev.Content != "" {
			foundEvidence = true
		}
	}
	if !foundEvidence {
		t.Fatalf("missing AI reasoning evidence: %+v", updated[0].Evidence)
	}
	foundHyp := false
	for _, h := range inv.Hypotheses {
		if h.Reason == "AI-generated, unverified" || (len(h.Statement) > 0 && strings.Contains(h.Statement, "check whether")) {
			foundHyp = true
		}
	}
	if !foundHyp {
		t.Fatalf("missing AI hypothesis: %+v", inv.Hypotheses)
	}
}
