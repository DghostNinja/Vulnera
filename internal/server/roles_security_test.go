package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"vulnera/internal/model"
)

// TestRolesCannotEscalateOrReachOtherProjects locks down the role boundaries:
// viewer is read-only, analyst is limited to assigned projects (including
// schedules and reports), and neither can promote themselves or manage users.
func TestRolesCannotEscalateOrReachOtherProjects(t *testing.T) {
	env := newTestEnv(t, nil)
	base := env.ts.URL
	admin := newClient(t)
	login(t, admin, base, "admin", env.password)

	mustCreate := func(payload map[string]string) map[string]any {
		t.Helper()
		status, body := doReq(t, admin, http.MethodPost, base+"/api/users", payload, true, "")
		if status != 201 {
			t.Fatalf("create user %v: %d %s", payload["username"], status, body)
		}
		return decodeMap(t, body)
	}
	viewerU := mustCreate(map[string]string{"username": "viewrole", "display_name": "Vee", "password": "viewer-pass-123", "role": "viewer"})
	analystU := mustCreate(map[string]string{"username": "anarole", "display_name": "Anna", "password": "analyst-pass-123", "role": "analyst"})
	otherU := mustCreate(map[string]string{"username": "otherana", "display_name": "Other", "password": "analyst-pass-123", "role": "analyst"})
	viewerID := viewerU["id"].(string)
	analystID := analystU["id"].(string)
	otherID := otherU["id"].(string)

	viewer := newClient(t)
	login(t, viewer, base, "viewrole", "viewer-pass-123")
	analyst := newClient(t)
	login(t, analyst, base, "anarole", "analyst-pass-123")
	other := newClient(t)
	login(t, other, base, "otherana", "analyst-pass-123")

	// Login accepts a unique display name and ignores role/user_id injection.
	status, body := doReq(t, newClient(t), http.MethodPost, base+"/api/auth/login", map[string]string{
		"username": "Vee", "password": "viewer-pass-123", "role": "admin", "user_id": analystID,
	}, true, "")
	if status != 200 || !strings.Contains(string(body), `"role":"viewer"`) {
		t.Fatalf("display name login or role injection: %d %s", status, body)
	}

	// Admin project and analyst project.
	status, body = doReq(t, admin, http.MethodPost, base+"/api/projects", map[string]string{"name": "admin-secret", "path": t.TempDir()}, true, "")
	if status != 201 {
		t.Fatalf("admin project: %d %s", status, body)
	}
	adminProj := decodeMap(t, body)["id"].(string)
	status, body = doReq(t, analyst, http.MethodPost, base+"/api/projects", map[string]string{"name": "analyst-own", "path": t.TempDir()}, true, "")
	if status != 201 {
		t.Fatalf("analyst project: %d %s", status, body)
	}
	analystProj := decodeMap(t, body)["id"].(string)

	// Schedule on the admin project must be hidden from and immutable by others.
	status, body = doReq(t, admin, http.MethodPost, base+"/api/schedules", map[string]any{
		"project_id": adminProj, "name": "admin schedule", "interval_minutes": 60, "types": []string{"secrets"},
	}, true, "")
	if status != 200 && status != 201 {
		t.Fatalf("create schedule: %d %s", status, body)
	}
	schedID, _ := decodeMap(t, body)["id"].(string)
	status, body = doReq(t, other, http.MethodGet, base+"/api/schedules", nil, false, "")
	if status != 200 || strings.Contains(string(body), schedID) {
		t.Fatalf("analyst saw another project's schedule: %d %s", status, body)
	}
	status, _ = doReq(t, other, http.MethodPatch, base+"/api/schedules/"+schedID, map[string]any{"interval_minutes": 120}, true, "")
	if status != 403 {
		t.Fatalf("analyst patched another project schedule = %d, want 403", status)
	}
	status, _ = doReq(t, other, http.MethodDelete, base+"/api/schedules/"+schedID, nil, true, "")
	if status != 403 {
		t.Fatalf("analyst deleted another project schedule = %d, want 403", status)
	}
	status, _ = doReq(t, viewer, http.MethodPost, base+"/api/schedules", map[string]any{
		"project_id": analystProj, "name": "x", "interval_minutes": 60, "types": []string{"secrets"},
	}, true, "")
	if status != 403 {
		t.Fatalf("viewer created schedule = %d, want 403", status)
	}

	// Viewer is read-only and cannot manage users, projects, members or settings.
	viewerBlocked := []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/api/projects", map[string]any{"name": "viewer-proj"}},
		{http.MethodPatch, "/api/projects/" + analystProj, map[string]any{"description": "x"}},
		{http.MethodDelete, "/api/projects/" + analystProj, nil},
		{http.MethodPost, "/api/projects/" + analystProj + "/members", map[string]any{"user_id": viewerID}},
		{http.MethodDelete, "/api/projects/" + analystProj + "/members", map[string]any{"user_id": analystID}},
		{http.MethodPost, "/api/users", map[string]any{"username": "evil", "password": "evil-pass-123", "role": "admin"}},
		{http.MethodPatch, "/api/users/" + viewerID, map[string]any{"role": "admin"}},
		{http.MethodDelete, "/api/users/" + analystID, nil},
		{http.MethodPut, "/api/settings", map[string]any{"branding": map[string]any{"org": "x"}}},
		{http.MethodPost, "/api/webhooks", map[string]any{"url": "https://example.com"}},
		{http.MethodPost, "/api/keys", map[string]any{"provider": "x", "key": "y"}},
		{http.MethodPost, "/api/import", map[string]any{}},
	}
	for _, tc := range viewerBlocked {
		status, _ := doReq(t, viewer, tc.method, base+tc.path, tc.body, true, "")
		if status != http.StatusForbidden {
			t.Errorf("viewer %s %s = %d, want 403", tc.method, tc.path, status)
		}
	}

	// Analyst cannot promote self or anyone else, manage users/settings/members,
	// or touch projects they are not a member of.
	analystBlocked := []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/api/users", map[string]any{"username": "evil2", "password": "evil-pass-123", "role": "admin"}},
		{http.MethodPatch, "/api/users/" + analystID, map[string]any{"role": "admin"}},
		{http.MethodPatch, "/api/users/" + otherID, map[string]any{"role": "admin"}},
		{http.MethodDelete, "/api/users/" + otherID, nil},
		{http.MethodPut, "/api/settings", map[string]any{"branding": map[string]any{"org": "x"}}},
		{http.MethodPost, "/api/projects/" + adminProj + "/members", map[string]any{"user_id": analystID}},
		{http.MethodPatch, "/api/projects/" + adminProj, map[string]any{"description": "pwn"}},
		{http.MethodPost, "/api/scans", map[string]any{"project_id": adminProj, "types": []string{"secrets"}}},
		{http.MethodPost, "/api/webhooks", map[string]any{"url": "https://example.com"}},
		{http.MethodGet, "/api/projects/" + adminProj, nil},
		{http.MethodGet, "/api/findings?project_id=" + adminProj, nil},
		{http.MethodGet, "/api/scans?project_id=" + adminProj, nil},
	}
	for _, tc := range analystBlocked {
		status, _ := doReq(t, other, tc.method, base+tc.path, tc.body, true, "")
		if status != http.StatusForbidden {
			t.Errorf("analyst %s %s = %d, want 403", tc.method, tc.path, status)
		}
	}

	// Role/user_id injected into a profile update cannot change role.
	status, body = doReq(t, admin, http.MethodPatch, base+"/api/users/"+analystID, map[string]any{"role": "viewer", "user_id": viewerID}, true, "")
	if status != 200 {
		t.Fatalf("admin role change: %d %s", status, body)
	}
	status, body = doReq(t, analyst, http.MethodGet, base+"/api/auth/me", nil, false, "")
	var meWrap struct {
		User struct {
			ID   string `json:"id"`
			Role string `json:"role"`
		} `json:"user"`
	}
	_ = json.Unmarshal(body, &meWrap)
	if status != 200 || meWrap.User.Role != "viewer" || meWrap.User.ID != analystID {
		t.Fatalf("role change mismatch: %d %s", status, body)
	}

	// Viewer-created personal token stays read-only (no privilege transfer).
	status, body = doReq(t, viewer, http.MethodPost, base+"/api/tokens", map[string]any{"name": "readonly"}, true, "")
	if status != 201 {
		t.Fatalf("viewer token create = %d %s", status, body)
	}
	var tok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(body, &tok)
	tokClient := newClient(t)
	status, _ = doReq(t, tokClient, http.MethodPost, base+"/api/scans", map[string]any{"project_id": analystProj, "types": []string{"secrets"}}, true, tok.Token)
	if status != http.StatusForbidden {
		t.Fatalf("viewer token created scan = %d, want 403", status)
	}
	status, _ = doReq(t, tokClient, http.MethodPost, base+"/api/users", map[string]any{"username": "evil3", "password": "evil-pass-123", "role": "admin"}, true, tok.Token)
	if status != http.StatusForbidden {
		t.Fatalf("viewer token created user = %d, want 403", status)
	}

	// Mutation without the CSRF header is rejected even for admin.
	status, _ = doReq(t, admin, http.MethodPost, base+"/api/projects", map[string]any{"name": fmt.Sprintf("csrf-%d", 1)}, false, "")
	if status != http.StatusForbidden {
		t.Fatalf("missing CSRF header = %d, want 403", status)
	}
}

func TestRescanClonesConfigAndEnforcesAccess(t *testing.T) {
	env := newTestEnv(t, nil)
	base := env.ts.URL
	admin := newClient(t)
	login(t, admin, base, "admin", env.password)

	status, body := doReq(t, admin, http.MethodPost, base+"/api/projects", map[string]string{"name": "rescan-proj", "path": t.TempDir()}, true, "")
	if status != 201 {
		t.Fatalf("create project: %d %s", status, body)
	}
	projID := decodeMap(t, body)["id"].(string)
	path := decodeMap(t, body)["path"].(string)

	// Create a finished scan record directly so the test focuses on rescan.
	now := model.Now()
	src := &model.Scan{
		ID: "scan_src_test", ProjectID: projID, Types: []string{"secrets", "sast"},
		Status: "cancelled", Stage: "done", Progress: 1, Trigger: "api", Origin: "Daniel",
		Path: path, CreatedAt: now, Error: "scan cancelled",
		Config: model.ScanConfig{
			Types: []string{"secrets", "sast"}, Path: path, AI: true, UseTools: true,
			IncludeTests: true, MaxFileBytes: 1048576, Concurrency: 2, MaxRequests: 50,
			TimeoutSec: 30, Intensity: "standard", Excludes: []string{"vendor"},
		},
	}
	if err := env.srv.store.CreateScan(src); err != nil {
		t.Fatalf("create source scan: %v", err)
	}

	// Users: viewer member, analyst non-member, analyst member.
	mk := func(username, role string) map[string]any {
		st, b := doReq(t, admin, http.MethodPost, base+"/api/users", map[string]string{
			"username": username, "password": "pass-word-1234", "role": role,
		}, true, "")
		if st != 201 {
			t.Fatalf("create %s: %d %s", username, st, b)
		}
		return decodeMap(t, b)
	}
	viewer := mk("rescanview", "viewer")
	member := mk("rescanmember", "analyst")
	for _, id := range []string{viewer["id"].(string), member["id"].(string)} {
		st, b := doReq(t, admin, http.MethodPost, fmt.Sprintf("%s/api/projects/%s/members", base, projID), map[string]string{"user_id": id}, true, "")
		if st != 200 {
			t.Fatalf("add member: %d %s", st, b)
		}
	}
	viewerC := newClient(t)
	login(t, viewerC, base, "rescanview", "pass-word-1234")
	mk("rescanother", "analyst")
	otherC := newClient(t)
	login(t, otherC, base, "rescanother", "pass-word-1234")
	memberC := newClient(t)
	login(t, memberC, base, "rescanmember", "pass-word-1234")

	for name, c := range map[string]*http.Client{"viewer": viewerC, "non-member analyst": otherC} {
		st, _ := doReq(t, c, http.MethodPost, base+"/api/scans/"+src.ID+"/rescan", nil, true, "")
		if st != http.StatusForbidden {
			t.Errorf("%s rescan = %d, want 403", name, st)
		}
	}
	st, b := doReq(t, memberC, http.MethodPost, base+"/api/scans/"+src.ID+"/rescan", nil, true, "")
	if st != http.StatusCreated {
		t.Fatalf("member rescan = %d %s", st, b)
	}
	var fresh model.Scan
	if err := json.Unmarshal(b, &fresh); err != nil {
		t.Fatalf("decode rescan: %v", err)
	}
	if fresh.ID == "" || fresh.ID == src.ID || fresh.Trigger != "rescan" || fresh.Origin != "rescanmember" {
		t.Fatalf("unexpected rescan identity: %+v", fresh)
	}
	if !fresh.Config.AI || !fresh.Config.UseTools || !fresh.Config.IncludeTests || fresh.Config.Intensity != "standard" {
		t.Fatalf("rescan did not copy config: %+v", fresh.Config)
	}
	if fresh.Path != src.Path || strings.Join(fresh.Types, ",") != "sast,secrets" {
		t.Fatalf("rescan path/types mismatch: path=%s types=%v", fresh.Path, fresh.Types)
	}
	// Let the queued job finish before the test server shuts down.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if sc, err := env.srv.store.GetScan(fresh.ID); err == nil && sc.Status != "queued" && sc.Status != "running" {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
}

func TestContinueOnlyInterruptedAndResumesSameScan(t *testing.T) {
	env := newTestEnv(t, nil)
	base := env.ts.URL
	admin := newClient(t)
	login(t, admin, base, "admin", env.password)

	status, body := doReq(t, admin, http.MethodPost, base+"/api/projects", map[string]string{"name": "continue-proj", "path": t.TempDir()}, true, "")
	if status != 201 {
		t.Fatalf("create project: %d %s", status, body)
	}
	proj := decodeMap(t, body)
	projID := proj["id"].(string)
	path := proj["path"].(string)

	mk := func(username, role string) map[string]any {
		st, b := doReq(t, admin, http.MethodPost, base+"/api/users", map[string]string{"username": username, "password": "pass-word-1234", "role": role}, true, "")
		if st != 201 {
			t.Fatalf("create %s: %d %s", username, st, b)
		}
		return decodeMap(t, b)
	}
	viewer := mk("contview", "viewer")
	mk("contother", "analyst")
	member := mk("contmember", "analyst")
	for _, id := range []string{viewer["id"].(string), member["id"].(string)} {
		if st, b := doReq(t, admin, http.MethodPost, fmt.Sprintf("%s/api/projects/%s/members", base, projID), map[string]string{"user_id": id}, true, ""); st != 200 {
			t.Fatalf("add member: %d %s", st, b)
		}
	}
	viewerC := newClient(t)
	login(t, viewerC, base, "contview", "pass-word-1234")
	otherC := newClient(t)
	login(t, otherC, base, "contother", "pass-word-1234")
	memberC := newClient(t)
	login(t, memberC, base, "contmember", "pass-word-1234")

	now := model.Now()
	interrupted := &model.Scan{
		ID: "scan_continue_test", ProjectID: projID, Types: []string{"secrets"},
		Status: "interrupted", Stage: "ai-review", Progress: 0.5, Trigger: "api", Origin: "Daniel",
		Path: path, Error: "scan worker recovered", CreatedAt: now, StartedAt: &now,
		Config: model.ScanConfig{Types: []string{"secrets"}, Path: path, MaxFileBytes: 1048576, Concurrency: 1, MaxRequests: 10, TimeoutSec: 10, Intensity: "standard"},
	}
	if err := env.srv.store.CreateScan(interrupted); err != nil {
		t.Fatalf("create interrupted scan: %v", err)
	}
	cancelled := &model.Scan{
		ID: "scan_cancelled_test", ProjectID: projID, Types: []string{"secrets"},
		Status: "cancelled", Stage: "done", Progress: 1, Trigger: "api", Origin: "Daniel",
		Path: path, Error: "scan cancelled", CreatedAt: now,
		Config: interrupted.Config,
	}
	if err := env.srv.store.CreateScan(cancelled); err != nil {
		t.Fatalf("create cancelled scan: %v", err)
	}

	for name, c := range map[string]*http.Client{"viewer": viewerC, "non-member analyst": otherC} {
		if st, _ := doReq(t, c, http.MethodPost, base+"/api/scans/"+interrupted.ID+"/continue", nil, true, ""); st != http.StatusForbidden {
			t.Errorf("%s continue = %d, want 403", name, st)
		}
	}
	if st, _ := doReq(t, memberC, http.MethodPost, base+"/api/scans/"+cancelled.ID+"/continue", nil, true, ""); st != http.StatusConflict {
		t.Errorf("continue cancelled scan = %d, want 409", st)
	}
	st, b := doReq(t, memberC, http.MethodPost, base+"/api/scans/"+interrupted.ID+"/continue", nil, true, "")
	if st != http.StatusOK {
		t.Fatalf("continue interrupted scan = %d %s", st, b)
	}
	var resumed model.Scan
	_ = json.Unmarshal(b, &resumed)
	if resumed.ID != interrupted.ID || resumed.Status != "queued" || resumed.Error != "" {
		t.Fatalf("continue should reuse the same scan and reset state: %+v", resumed)
	}
	if resumed.Origin != "Daniel" || resumed.Trigger != "api" {
		t.Fatalf("continue changed scan identity: %+v", resumed)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if sc, err := env.srv.store.GetScan(interrupted.ID); err == nil && sc.Status != "queued" && sc.Status != "running" {
			if sc.Status != "completed" {
				t.Fatalf("continued scan final status = %q, want completed", sc.Status)
			}
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("continued scan did not finish in time")
}

func TestContinueUsesSavedCheckpointInsteadOfRestartingWork(t *testing.T) {
	env := newTestEnv(t, nil)
	base := env.ts.URL
	admin := newClient(t)
	login(t, admin, base, "admin", env.password)

	status, body := doReq(t, admin, http.MethodPost, base+"/api/projects", map[string]string{"name": "resume-proj", "path": t.TempDir()}, true, "")
	if status != 201 {
		t.Fatalf("create project: %d %s", status, body)
	}
	proj := decodeMap(t, body)
	projID := proj["id"].(string)
	path := proj["path"].(string)
	now := model.Now()
	cfg := model.ScanConfig{Types: []string{"secrets"}, Path: path, MaxFileBytes: 1048576, Concurrency: 1, MaxRequests: 10, TimeoutSec: 10, Intensity: "standard"}
	sc := &model.Scan{
		ID: "scan_resume_cp_test", ProjectID: projID, Types: []string{"secrets"},
		Status: "interrupted", Stage: "ai-review", Progress: 0.88, Trigger: "api", Origin: "Daniel",
		Path: path, CreatedAt: now, Config: cfg,
	}
	if err := env.srv.store.CreateScan(sc); err != nil {
		t.Fatalf("create scan: %v", err)
	}
	saved := model.Finding{
		ID: "fnd_saved_checkpoint", Engine: model.EngineSAST, RuleID: "SAST-CKPT", Category: "sql_injection",
		Title: "Finding from saved checkpoint", Severity: model.SeverityHigh, Status: model.StatusPotential,
		Confidence: 80, Location: model.Location{File: "saved.py", Line: 3},
		Fingerprint: model.ComputeFingerprint(model.EngineSAST, "SAST-CKPT", "saved.py", "", ""),
		Description: "Saved before interruption", CWEs: []string{"CWE-89"},
	}
	cp, _ := json.Marshal(map[string]any{
		"stage": "ai", "types": []string{"secrets"}, "path": path, "target": "",
		"findings": []model.Finding{saved}, "warnings": []string{"checkpoint warning"},
		"run_names": []string{"secrets"}, "files_scanned": 1, "lines_scanned": 10,
	})
	if err := env.srv.store.SaveScanCheckpoint(sc.ID, string(cp)); err != nil {
		t.Fatalf("save checkpoint: %v", err)
	}

	st, b := doReq(t, admin, http.MethodPost, base+"/api/scans/"+sc.ID+"/continue", nil, true, "")
	if st != http.StatusOK {
		t.Fatalf("continue: %d %s", st, b)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cur, err := env.srv.store.GetScan(sc.ID)
		if err == nil && cur.Status != "queued" && cur.Status != "running" {
			if cur.Status != "completed" {
				t.Fatalf("resumed scan status = %s error=%s", cur.Status, cur.Error)
			}
			found, _ := env.srv.store.ScanFindings(sc.ID)
			if len(found) != 1 || found[0].Title != saved.Title {
				t.Fatalf("checkpoint findings were not reused: %+v", found)
			}
			if raw, _ := env.srv.store.GetScanCheckpoint(sc.ID); raw != "" {
				t.Fatalf("checkpoint should be cleared after completion")
			}
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("continued scan did not finish in time")
}
