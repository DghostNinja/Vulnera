package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"vulnera/internal/model"
	"vulnera/internal/store"
)

func TestRunnerOrchestratesAndPersists(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.py"),
		[]byte("from flask import request\ndef h():\n    q = request.args.get('q')\n    cursor.execute('SELECT * FROM t WHERE a = ' + q)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte("FROM python:latest\nCMD [\"python\", \"app.py\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	proj, err := st.FindOrCreateProject("runner-demo", root)
	if err != nil {
		t.Fatal(err)
	}
	var stages []string
	engines := 0
	res, err := Run(context.Background(), Options{
		Root: root, Types: []string{"sast", "secrets", "iac"}, Store: st, ProjectID: proj.ID,
		Offline: true,
		Progress: func(p Progress) {
			if p.Stage != "" {
				if len(stages) == 0 || stages[len(stages)-1] != p.Stage {
					stages = append(stages, p.Stage)
				}
			}
			if p.Stage == "engines" && p.Engine != "" {
				engines++
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Scan.Status != "completed" {
		t.Fatalf("scan status = %s", res.Scan.Status)
	}
	if res.Scan.Summary == nil || res.Scan.Summary.Total != len(res.Findings) || res.Scan.Summary.Total < 2 {
		t.Fatalf("unexpected summary: %+v findings=%d", res.Scan.Summary, len(res.Findings))
	}
	if engines != 3 {
		t.Errorf("engine progress callbacks = %d, want 3", engines)
	}
	for _, want := range []string{"engines", "verify", "investigate", "remediate", "done"} {
		found := false
		for _, s := range stages {
			if s == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing progress stage %s in %v", want, stages)
		}
	}
	gotScan, err := st.GetScan(res.Scan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotScan.Status != "completed" || gotScan.Summary == nil {
		t.Fatalf("persisted scan = %+v", gotScan)
	}
	stored, err := st.ScanFindings(res.Scan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != len(res.Findings) {
		t.Fatalf("stored findings = %d, want %d", len(stored), len(res.Findings))
	}
	foundIDs := map[string]bool{}
	for _, f := range stored {
		foundIDs[f.RuleID] = true
	}
	if !foundIDs["SAST-SQLI"] || !foundIDs["IAC-DF-ROOT"] {
		t.Errorf("missing expected persisted rules: %v", foundIDs)
	}
	inv, err := st.GetInvestigationByScan(res.Scan.ID)
	if err != nil {
		t.Fatalf("investigation not persisted: %v", err)
	}
	if inv.ScanID != res.Scan.ID {
		t.Errorf("investigation scan id = %s", inv.ScanID)
	}
}

func TestRunnerSkipsUnsupportedTypesHonestly(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	proj, _ := st.FindOrCreateProject("skip-demo", root)
	res, err := Run(context.Background(), Options{
		Root: root, Types: []string{"dast"}, Store: st, ProjectID: proj.ID, Offline: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Scan.Summary == nil {
		t.Fatal("missing summary")
	}
	foundSkip := false
	for _, e := range res.Scan.Summary.EnginesSkipped {
		if e == "dast" {
			foundSkip = true
		}
	}
	if !foundSkip {
		t.Errorf("dast should be recorded as skipped, got %v", res.Scan.Summary.EnginesSkipped)
	}
	if len(res.Warnings) == 0 {
		t.Errorf("expected warning that dast is not available in Phase A")
	}
	if res.Scan.Status != "completed" {
		t.Errorf("scan status = %s", res.Scan.Status)
	}
	if res.Scan.Summary.Total != 0 {
		t.Errorf("expected no findings, got %d", res.Scan.Summary.Total)
	}
	_ = model.SeverityHigh
}
