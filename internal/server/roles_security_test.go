package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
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
