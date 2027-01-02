package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vulnera/internal/model"
)

func TestBuildUploadPayload(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	finish := start.Add(1500 * time.Millisecond)
	sc := &model.Scan{
		ID: "scan_local", ProjectID: "prj_local", Types: []string{"sast", "secrets"},
		StartedAt: &start, FinishedAt: &finish, DurationMS: 1500,
	}
	proj := &model.Project{
		ID: "prj_local", Name: "local-project",
		RepoURL: "https://github.com/org/repo", SourceRef: "main",
	}
	findings := []model.Finding{
		{Engine: model.EngineSAST, RuleID: "R1", Title: "SQL injection", Severity: model.SeverityHigh},
		{Engine: model.EngineSecrets, RuleID: "R2", Title: "Hardcoded secret", Severity: model.SeverityMedium},
	}
	payload := buildUploadPayload(sc, proj, findings, "")
	if payload.Project.Name != "local-project" || payload.Project.RepoURL != proj.RepoURL || payload.Project.Branch != "main" {
		t.Fatalf("unexpected project payload: %+v", payload.Project)
	}
	if payload.Scan.ID != "scan_local" || payload.Scan.DurationMS != 1500 || len(payload.Scan.Types) != 2 {
		t.Fatalf("unexpected scan payload: %+v", payload.Scan)
	}
	if payload.Scan.StartedAt == nil || !payload.Scan.StartedAt.Equal(start) || payload.Scan.FinishedAt == nil || !payload.Scan.FinishedAt.Equal(finish) {
		t.Fatalf("unexpected scan times: %+v", payload.Scan)
	}
	if len(payload.Findings) != 2 || payload.Findings[0].RuleID != "R1" {
		t.Fatalf("unexpected findings payload: %+v", payload.Findings)
	}

	override := buildUploadPayload(sc, proj, findings, "  ci-project  ")
	if override.Project.Name != "ci-project" {
		t.Fatalf("project override = %q, want ci-project", override.Project.Name)
	}
}

func TestSendUploadClientAndErrorPaths(t *testing.T) {
	var gotAuth, gotCSRF, gotContentType, gotPath, gotMethod string
	var gotPayload uploadPayload
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotCSRF = r.Header.Get("X-Vulnera-Request")
		gotContentType = r.Header.Get("Content-Type")
		if err := json.NewDecoder(r.Body).Decode(&gotPayload); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"scan_id": "scan_remote", "project_id": "prj_remote",
			"findings": 2, "new": 1, "existing": 1,
		})
	}))
	defer ts.Close()

	payload := uploadPayload{
		Project: uploadProject{Name: "ci-project", RepoURL: "https://github.com/org/repo", Branch: "main"},
		Scan:    uploadScan{ID: "scan_local", Types: []string{"sast"}, DurationMS: 42},
		Findings: []model.Finding{
			{RuleID: "R1", Title: "One", Severity: model.SeverityHigh},
			{RuleID: "R2", Title: "Two", Severity: model.SeverityMedium},
		},
	}
	res, err := sendUpload(context.Background(), ts.Client(), ts.URL+"/", "tok-secret", payload)
	if err != nil {
		t.Fatalf("sendUpload: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/scans/ingest" {
		t.Fatalf("request = %s %s", gotMethod, gotPath)
	}
	if gotAuth != "Bearer tok-secret" {
		t.Fatalf("Authorization header = %q", gotAuth)
	}
	if gotCSRF != "1" {
		t.Fatalf("X-Vulnera-Request = %q", gotCSRF)
	}
	if !strings.HasPrefix(gotContentType, "application/json") {
		t.Fatalf("Content-Type = %q", gotContentType)
	}
	if gotPayload.Project.Name != "ci-project" || len(gotPayload.Findings) != 2 || gotPayload.Scan.ID != "scan_local" {
		t.Fatalf("decoded payload = %+v", gotPayload)
	}
	if res.ScanID != "scan_remote" || res.ProjectID != "prj_remote" || res.Findings != 2 || res.New != 1 || res.Existing != 1 {
		t.Fatalf("response = %+v", res)
	}

	cases := []struct {
		status int
		body   string
		want   string
	}{
		{http.StatusBadRequest, `{"error":"project.name is required"}`, "400"},
		{http.StatusUnauthorized, `{"error":"authentication required"}`, "401"},
		{http.StatusForbidden, `{"error":"insufficient role"}`, "403"},
		{http.StatusRequestEntityTooLarge, `{"error":"request body exceeds 64 MiB"}`, "413"},
	}
	for _, tc := range cases {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer errSrv.Close()
			_, err := sendUpload(context.Background(), errSrv.Client(), errSrv.URL, "tok-secret", payload)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}

	closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	if _, err := sendUpload(context.Background(), closed.Client(), closedURL, "tok-secret", payload); err == nil || !strings.Contains(err.Error(), "could not reach Vulnera server") {
		t.Fatalf("connection error = %v", err)
	}
}

func TestUploadCommandValidation(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"upload"}, &out, &errBuf); code != 1 {
		t.Fatalf("missing --server exit = %d, want 1; stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "--server is required") {
		t.Fatalf("missing --server stderr = %q", errBuf.String())
	}

	errBuf.Reset()
	t.Setenv("VULNERA_UPLOAD_TEST_EMPTY", "")
	if code := run([]string{"upload", "--server", "http://127.0.0.1:1", "--token-env", "VULNERA_UPLOAD_TEST_EMPTY"}, &out, &errBuf); code != 1 {
		t.Fatalf("missing token exit = %d, want 1; stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "VULNERA_UPLOAD_TEST_EMPTY") {
		t.Fatalf("missing token stderr = %q", errBuf.String())
	}

	out.Reset()
	if code := run([]string{"help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "vulnera upload") {
		t.Fatalf("help exit=%d out=%q", code, out.String())
	}
}
