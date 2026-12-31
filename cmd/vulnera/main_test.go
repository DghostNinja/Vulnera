package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionOutput(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"version"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("exit = %d stderr=%s", code, errBuf.String())
	}
	got := strings.TrimSpace(out.String())
	if !strings.HasPrefix(got, "vulnera 1.0.0 (") || !strings.Contains(got, "linux/") {
		t.Fatalf("unexpected version output: %q", got)
	}
}

func TestScanGateAndReportCLI(t *testing.T) {
	project := t.TempDir()
	src := "from flask import request\ndef h():\n    q = request.args.get('q')\n    cursor.execute('SELECT * FROM t WHERE a = ' + q)\n"
	if err := os.WriteFile(filepath.Join(project, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	var out, errBuf bytes.Buffer
	code := run([]string{"scan", project, "--data-dir", dataDir, "--format", "json", "--quiet", "--offline"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("scan exit=%d stderr=%s", code, errBuf.String())
	}
	var payload struct {
		Scan struct {
			ID      string `json:"id"`
			Status  string `json:"status"`
			Summary struct {
				Total int `json:"total"`
			} `json:"summary"`
		} `json:"scan"`
		Findings []struct {
			RuleID string `json:"rule_id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("scan JSON: %v\n%s", err, out.String())
	}
	if payload.Scan.Status != "completed" || payload.Scan.Summary.Total == 0 || len(payload.Findings) == 0 {
		t.Fatalf("unexpected scan payload: %+v", payload)
	}

	// Gate fails on the critical SQL injection finding.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"gate", "--data-dir", dataDir, "--fail-on", "critical"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("gate exit = %d, want 1; stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	if !strings.Contains(out.String(), "gate: fail,") || !strings.Contains(out.String(), "at or above critical") {
		t.Fatalf("unexpected gate output: %q", out.String())
	}

	// Gate passes when no findings meet the threshold.
	clean := t.TempDir()
	if err := os.WriteFile(filepath.Join(clean, "safe.py"), []byte("def add(a, b):\n    return a + b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"scan", clean, "--data-dir", dataDir, "--quiet", "--offline"}, &out, &errBuf); code != 0 {
		t.Fatalf("clean scan exit=%d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"gate", "--data-dir", dataDir, "--fail-on", "high"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("clean gate exit = %d, want 0; stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	if strings.TrimSpace(out.String()) != "gate: pass (fail-on: high)" {
		t.Fatalf("unexpected clean gate output: %q", out.String())
	}

	// Report writes a deterministic file ending with newline.
	reportPath := filepath.Join(t.TempDir(), "report.md")
	out.Reset()
	errBuf.Reset()
	code = run([]string{"report", "--data-dir", dataDir, "--scan", payload.Scan.ID, "--format", "md", "--kind", "tech", "--out", reportPath}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("report exit=%d stderr=%s", code, errBuf.String())
	}
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' || !strings.Contains(string(data), "SQL injection") {
		t.Fatalf("unexpected report file: %q", string(data))
	}
}
