package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"vulnera/internal/store"
)

func ingestPayload(projectName string) map[string]any {
	return map[string]any{
		"project": map[string]any{
			"name":     projectName,
			"repo_url": "https://github.com/org/repo",
			"branch":   "main",
		},
		"scan": map[string]any{
			"id":          "scan_local_123",
			"types":       []string{"SAST", "all"},
			"started_at":  "2026-01-02T03:04:05Z",
			"finished_at": "2026-01-02T03:04:06Z",
			"duration_ms": 1000,
			"summary":     map[string]any{"total": 999},
		},
		"findings": []map[string]any{
			{
				"id": "fnd_local_1", "scan_id": "scan_local_123", "project_id": "prj_local",
				"engine": "sast", "rule_id": "SAST-SQLI", "title": "SQL injection",
				"severity": "HIGH", "location": map[string]any{"file": "app.py", "line": 10},
			},
			{
				"id": "fnd_local_2", "scan_id": "scan_local_123", "project_id": "prj_local",
				"engine": "sast", "rule_id": "SAST-XSS", "title": "Cross-site scripting",
				"severity": "moderate", "location": map[string]any{"file": "app.py", "line": 20},
			},
		},
	}
}

func createTestToken(t *testing.T, client *http.Client, base string) string {
	t.Helper()
	status, body := doReq(t, client, http.MethodPost, base+"/api/tokens", map[string]any{"name": "ci-upload"}, true, "")
	if status != http.StatusCreated {
		t.Fatalf("create token: %d %s", status, body)
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.Token == "" {
		t.Fatalf("decode token: %v %s", err, body)
	}
	return resp.Token
}

func TestIngestScanAuthValidationAndDedupe(t *testing.T) {
	env := newTestEnv(t, nil)
	base := env.ts.URL
	admin := newClient(t)
	login(t, admin, base, "admin", env.password)

	// Admin API token (Bearer) succeeds and stores a full scan.
	adminToken := createTestToken(t, admin, base)
	status, body := doReq(t, newClient(t), http.MethodPost, base+"/api/scans/ingest", ingestPayload("vuln-bank"), true, adminToken)
	if status != http.StatusCreated {
		t.Fatalf("ingest status=%d body=%s", status, body)
	}
	resp := decodeMap(t, body)
	scanID, _ := resp["scan_id"].(string)
	projectID, _ := resp["project_id"].(string)
	if scanID == "" || projectID == "" || resp["findings"] != float64(2) || resp["new"] != float64(2) || resp["existing"] != float64(0) {
		t.Fatalf("unexpected ingest response: %s", body)
	}

	sc, err := env.srv.store.GetScan(scanID)
	if err != nil {
		t.Fatalf("GetScan: %v", err)
	}
	if sc.ProjectID != projectID || sc.Status != "completed" || sc.Stage != "done" || sc.Progress != 1 || sc.Trigger != "ci" {
		t.Fatalf("unexpected stored scan: %+v", sc)
	}
	if sc.Origin != "upload:scan_local_123" {
		t.Fatalf("origin = %q, want upload:scan_local_123", sc.Origin)
	}
	if sc.DurationMS != 1000 || sc.StartedAt == nil || sc.FinishedAt == nil {
		t.Fatalf("scan times/duration = %+v", sc)
	}
	if strings.Join(sc.Types, ",") != "iac,sast,sca,secrets" || strings.Join(sc.Config.Types, ",") != "iac,sast,sca,secrets" {
		t.Fatalf("scan types=%v config.types=%v", sc.Types, sc.Config.Types)
	}
	if sc.Summary == nil || sc.Summary.Total != 2 || sc.Summary.BySeverity["high"] != 1 || sc.Summary.BySeverity["medium"] != 1 {
		t.Fatalf("scan summary = %+v", sc.Summary)
	}
	if sc.Summary.FilesScanned != 0 || sc.Summary.LinesScanned != 0 || sc.Summary.DurationMS != 1000 {
		t.Fatalf("unexpected summary metrics: %+v", sc.Summary)
	}
	proj, err := env.srv.store.GetProject(projectID)
	if err != nil {
		t.Fatalf("GetProject: %v", err)
	}
	if proj.Name != "vuln-bank" || proj.RepoURL != "https://github.com/org/repo" || proj.SourceRef != "main" {
		t.Fatalf("project fields = %+v", proj)
	}
	stored, err := env.srv.store.ScanFindings(scanID)
	if err != nil || len(stored) != 2 {
		t.Fatalf("ScanFindings = %d err=%v", len(stored), err)
	}
	severities := map[string]int{}
	for _, f := range stored {
		severities[f.Severity]++
		if f.ProjectID != projectID || f.ScanID != scanID {
			t.Fatalf("finding not associated with stored scan: %+v", f)
		}
	}
	if severities["high"] != 1 || severities["medium"] != 1 {
		t.Fatalf("normalized severities = %v", severities)
	}

	// Browser session auth works too, and ingesting the same findings again
	// dedupes them into the same project findings.
	status, body = doReq(t, admin, http.MethodPost, base+"/api/scans/ingest", ingestPayload("vuln-bank"), true, "")
	if status != http.StatusCreated {
		t.Fatalf("session ingest status=%d body=%s", status, body)
	}
	resp = decodeMap(t, body)
	if resp["project_id"] != projectID || resp["findings"] != float64(2) || resp["new"] != float64(0) || resp["existing"] != float64(2) {
		t.Fatalf("unexpected dedupe response: %s", body)
	}
	secondScanID := resp["scan_id"].(string)
	if secondScanID == scanID {
		t.Fatalf("second ingest reused scan id %q", scanID)
	}
	_, total, err := env.srv.store.ListFindings(store.FindingFilter{ProjectID: projectID})
	if err != nil || total != 2 {
		t.Fatalf("findings after dedupe total=%d err=%v", total, err)
	}

	audits, err := env.srv.store.ListAudits(100)
	if err != nil {
		t.Fatalf("ListAudits: %v", err)
	}
	foundAudit := false
	for _, a := range audits {
		if a.Action == "scan.ingest" && a.Resource == scanID {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("scan.ingest audit for %s not found", scanID)
	}

	// Analyst token creates its own project; viewer token is denied.
	status, body = doReq(t, admin, http.MethodPost, base+"/api/users", map[string]string{
		"username": "analyst-upload", "password": "analyst-password-1", "role": "analyst",
	}, true, "")
	if status != http.StatusCreated {
		t.Fatalf("create analyst: %d %s", status, body)
	}
	status, body = doReq(t, admin, http.MethodPost, base+"/api/users", map[string]string{
		"username": "viewer-upload", "password": "viewer-password-1", "role": "viewer",
	}, true, "")
	if status != http.StatusCreated {
		t.Fatalf("create viewer: %d %s", status, body)
	}
	analyst := newClient(t)
	login(t, analyst, base, "analyst-upload", "analyst-password-1")
	analystToken := createTestToken(t, analyst, base)
	status, body = doReq(t, newClient(t), http.MethodPost, base+"/api/scans/ingest", ingestPayload("analyst-project"), true, analystToken)
	if status != http.StatusCreated {
		t.Fatalf("analyst ingest status=%d body=%s", status, body)
	}
	analystProjectID := decodeMap(t, body)["project_id"].(string)
	if status, _ := doReq(t, analyst, http.MethodGet, base+"/api/projects/"+analystProjectID, nil, false, ""); status != http.StatusOK {
		t.Fatalf("analyst cannot access project created by ingest: %d", status)
	}

	// Analyst cannot ingest into an existing project they are not a member of.
	status, body = doReq(t, admin, http.MethodPost, base+"/api/projects", map[string]string{
		"name": "admin-private", "path": t.TempDir(),
	}, true, "")
	if status != http.StatusCreated {
		t.Fatalf("create admin project: %d %s", status, body)
	}
	status, body = doReq(t, newClient(t), http.MethodPost, base+"/api/scans/ingest", ingestPayload("admin-private"), true, analystToken)
	if status != http.StatusForbidden {
		t.Fatalf("analyst ingest into inaccessible project = %d %s, want 403", status, body)
	}

	viewer := newClient(t)
	login(t, viewer, base, "viewer-upload", "viewer-password-1")
	viewerToken := createTestToken(t, viewer, base)
	status, body = doReq(t, newClient(t), http.MethodPost, base+"/api/scans/ingest", ingestPayload("viewer-project"), true, viewerToken)
	if status != http.StatusForbidden {
		t.Fatalf("viewer ingest = %d %s, want 403", status, body)
	}
	status, _ = doReq(t, viewer, http.MethodPost, base+"/api/scans/ingest", ingestPayload("viewer-session-project"), true, "")
	if status != http.StatusForbidden {
		t.Fatalf("viewer session ingest = %d, want 403", status)
	}

	// Validation failures.
	badPayloads := []struct {
		name    string
		mutate  func(map[string]any)
		wantMsg string
	}{
		{"missing project name", func(p map[string]any) { p["project"].(map[string]any)["name"] = "   " }, "project.name is required"},
		{"long project name", func(p map[string]any) { p["project"].(map[string]any)["name"] = strings.Repeat("a", 201) }, "200 characters"},
		{"missing rule id", func(p map[string]any) { p["findings"].([]map[string]any)[0]["rule_id"] = " " }, "rule_id is required"},
		{"missing title", func(p map[string]any) { p["findings"].([]map[string]any)[1]["title"] = "" }, "title is required"},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			payload := ingestPayload("validation-" + strings.ReplaceAll(tc.name, " ", "-"))
			tc.mutate(payload)
			status, body := doReq(t, newClient(t), http.MethodPost, base+"/api/scans/ingest", payload, true, adminToken)
			if status != http.StatusBadRequest || !strings.Contains(string(body), tc.wantMsg) {
				t.Fatalf("status=%d body=%s, want 400 containing %q", status, body, tc.wantMsg)
			}
		})
	}

	tooMany := map[string]any{
		"project": map[string]any{"name": "too-many"},
		"findings": func() []map[string]any {
			out := make([]map[string]any, 50001)
			for i := range out {
				out[i] = map[string]any{"rule_id": fmt.Sprintf("R%d", i), "title": "Finding"}
			}
			return out
		}(),
	}
	status, body = doReq(t, newClient(t), http.MethodPost, base+"/api/scans/ingest", tooMany, true, adminToken)
	if status != http.StatusBadRequest || !strings.Contains(string(body), "too many findings") {
		t.Fatalf("too many findings status=%d body=%s", status, body)
	}

	// Oversized bodies hit the 64 MiB ingest limit rather than the global 8 MiB cap.
	oversized := bytes.NewReader(make([]byte, maxIngestBodyBytes+1))
	req, err := http.NewRequest(http.MethodPost, base+"/api/scans/ingest", oversized)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(csrfHeader, "1")
	req.Header.Set("Authorization", "Bearer "+adminToken)
	httpResp, err := newClient(t).Do(req)
	if err != nil {
		t.Fatalf("oversized request: %v", err)
	}
	raw, _ := io.ReadAll(httpResp.Body)
	httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d body=%s, want 413", httpResp.StatusCode, raw)
	}
}
