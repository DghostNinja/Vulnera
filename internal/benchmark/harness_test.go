package benchmark

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"vulnera/internal/model"
	"vulnera/internal/store"
)

func writeFixture(t *testing.T, root, name, file, content, gt string) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if file != "" {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "ground_truth.json"), []byte(gt), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestHarnessMetricsAndBaseline(t *testing.T) {
	root := t.TempDir()
	vulnSrc := `from flask import request
def handler():
    q = request.args.get("q")
    cursor.execute("SELECT * FROM items WHERE name = '" + q + "'")
`
	writeFixture(t, root, "vuln", "app.py", vulnSrc, `{
  "name": "vuln",
  "findings": [
    {"engine": "sast", "rule": "SAST-SQLI", "category": "sql_injection", "file": "app.py", "line": 4, "severity": "critical"}
  ]
}`)
	writeFixture(t, root, "safe", "math.py", "def add(a, b):\n    return a + b\n", `{
  "name": "safe",
  "safe": true,
  "expect_zero": true,
  "findings": []
}`)
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	run, err := Run(context.Background(), Options{
		FixturesDir: root, BaselinePath: baseline, Store: st, Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	m := run.Metrics
	if m.TP != 1 || m.FP != 0 || m.TN != 1 || m.FN != 0 {
		t.Fatalf("metrics = %+v, want TP=1 FP=0 TN=1 FN=0", m)
	}
	if m.Precision != 1 || m.Recall != 1 || m.F1 != 1 {
		t.Fatalf("ratios = precision %v recall %v f1 %v", m.Precision, m.Recall, m.F1)
	}
	if m.VerifyAccuracy != 1 {
		t.Fatalf("verify accuracy = %v, want 1 (confirmed TP)", m.VerifyAccuracy)
	}
	if _, err := os.Stat(baseline); err != nil {
		t.Fatalf("baseline not saved: %v", err)
	}
	if _, err := st.GetBenchmark(run.ID); err != nil {
		t.Fatalf("benchmark not persisted: %v", err)
	}
	// Second run compares against the saved baseline and should not regress.
	run2, err := Run(context.Background(), Options{
		FixturesDir: root, BaselinePath: baseline, Store: st, Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if run2.BaselineID == "" || run2.Regression {
		t.Fatalf("second run baseline=%q regression=%v regs=%v", run2.BaselineID, run2.Regression, run2.Regressions)
	}
}

func TestCompareToBaselineRegression(t *testing.T) {
	base := modelBenchRun(0.95, 0.95)
	cur := modelBenchRun(0.80, 0.85)
	reg, reasons := CompareToBaseline(base, cur, 0.03)
	if !reg || len(reasons) < 2 {
		t.Fatalf("expected regression on F1 and recall drop, got %v %v", reg, reasons)
	}
	ok, _ := CompareToBaseline(base, modelBenchRun(0.94, 0.94), 0.03)
	if ok {
		t.Fatalf("small drop should not be a regression")
	}
}

func modelBenchRun(f1, recall float64) *model.BenchmarkRun {
	return &model.BenchmarkRun{Metrics: model.BenchmarkMetric{F1: f1, Recall: recall}}
}
