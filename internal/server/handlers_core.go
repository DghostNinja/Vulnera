package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"vulnera/internal/apprun"
	"vulnera/internal/benchmark"
	"vulnera/internal/engine/sca"
	"vulnera/internal/engine/tools"
	"vulnera/internal/importer"
	"vulnera/internal/model"
	"vulnera/internal/remediate"
	"vulnera/internal/report"
	"vulnera/internal/store"
)

// ---------- auth ----------

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.loginLim.Allow("login:" + ip) {
		writeError(w, http.StatusTooManyRequests, "login rate limit exceeded")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	u, err := s.store.FindUserForLogin(req.Username)
	if err != nil || !VerifyPassword(req.Password, u.PasswordHash) {
		s.audit(r, req.Username, "login.failed", "auth", "invalid credentials")
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	token := randomToken(32)
	ttl := s.config().Server.SessionTTLHours
	if ttl <= 0 {
		ttl = 168
	}
	expires := model.Now().Add(time.Duration(ttl) * time.Hour)
	if err := s.store.CreateSession(token, u.ID, expires); err != nil {
		writeError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	_ = s.store.TouchUserLogin(u.ID, model.Now())
	now := model.Now()
	u.LastLoginAt = &now
	s.setSessionCookie(w, r, token, int(ttl*3600))
	s.audit(r, u.Username, "login", "auth", "session created")
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "expires_at": expires})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	u := userFromRequest(r)
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		_ = s.store.DeleteSession(c.Value)
	}
	s.setSessionCookie(w, r, "", -1)
	if u != nil {
		s.audit(r, u.Username, "logout", "auth", "session ended")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	full, err := s.store.GetUser(u.ID)
	if err != nil || !VerifyPassword(req.CurrentPassword, full.PasswordHash) {
		writeError(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	if len(req.NewPassword) < 8 {
		writeError(w, http.StatusBadRequest, "new password must be at least 8 characters")
		return
	}
	hash, err := HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not hash password")
		return
	}
	if err := s.store.UpdateUserPassword(u.ID, hash); err != nil {
		writeError(w, http.StatusInternalServerError, "could not update password")
		return
	}
	s.audit(r, u.Username, "password.change", u.ID, "password changed")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---------- projects ----------

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	all, err := s.store.ListProjects()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := []model.Project{}
	for _, p := range all {
		if s.canAccessProject(u, p.ID) {
			out = append(out, p)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": out})
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Path        string `json:"path"`
		RepoURL     string `json:"repo_url"`
		SourceType  string `json:"source_type"`
		GitBranch   string `json:"git_branch"`
		GitUsername string `json:"git_username"`
		GitToken    string `json:"git_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "project name is required")
		return
	}
	source := strings.ToLower(strings.TrimSpace(req.SourceType))
	if source == "" {
		if importer.IsGitURL(req.RepoURL) && strings.TrimSpace(req.Path) == "" {
			source = "git"
		} else {
			source = "local"
		}
	}
	switch source {
	case "local", "git", "upload":
	default:
		writeError(w, http.StatusBadRequest, "source_type must be local, git, or upload")
		return
	}
	p := &model.Project{
		Name: strings.TrimSpace(req.Name), Description: req.Description, Path: req.Path,
		RepoURL: strings.TrimSpace(req.RepoURL), SourceType: source,
	}
	if source == "git" {
		if err := importer.ValidateGitURL(p.RepoURL); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else if source == "upload" {
		p.Path = ""
	}
	if err := s.store.CreateProject(p); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.store.AddProjectMember(p.ID, u.ID)
	if source == "git" {
		username := strings.TrimSpace(req.GitUsername)
		if username == "" {
			username = "x-access-token"
		}
		res, err := s.cloneIntoProject(r, u, p, req.GitBranch, username, req.GitToken)
		if err != nil {
			_ = s.store.DeleteProject(p.ID)
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.audit(r, u.Username, "project.create", p.ID, fmt.Sprintf("source=git files=%d", res.Files))
		writeJSON(w, http.StatusCreated, p)
		return
	}
	if source == "upload" {
		p.Path = s.workspaceDir(p.ID)
		_ = s.store.UpdateProject(p)
	}
	s.audit(r, u.Username, "project.create", p.ID, "source="+source)
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	p, err := s.store.GetProject(id)
	if err != nil {
		if store.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "project not found")
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	if !s.canAccessProject(u, p.ID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleProjectAppRun(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	p, err := s.store.GetProject(r.PathValue("id"))
	if err != nil {
		if store.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "project not found")
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	if !s.canAccessProject(u, p.ID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	resp := map[string]any{"available": false, "dockerfile": false, "port": 0, "reason": ""}
	plan, derr := apprun.Detect(p.Path)
	if derr != nil {
		resp["reason"] = derr.Error()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp["dockerfile"] = true
	resp["port"] = plan.Port
	if derr := apprun.DockerAvailable(); derr != nil {
		resp["reason"] = derr.Error()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp["available"] = true
	resp["reason"] = fmt.Sprintf("Starts %s in a disposable container on port %d", plan.Dockerfile, plan.Port)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	id := r.PathValue("id")
	p, err := s.store.GetProject(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if !s.canAccessProject(u, p.ID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	var req struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
		Path        *string `json:"path"`
		RepoURL     *string `json:"repo_url"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		p.Name = strings.TrimSpace(*req.Name)
	}
	if req.Description != nil {
		p.Description = *req.Description
	}
	if req.Path != nil {
		p.Path = *req.Path
	}
	if req.RepoURL != nil {
		p.RepoURL = *req.RepoURL
	}
	if err := s.store.UpdateProject(p); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "project.update", p.ID, p.Name)
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !s.store.ProjectExists(id) {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	var existing *model.Project
	if p, err := s.store.GetProject(id); err == nil {
		existing = p
	}
	if err := s.store.DeleteProject(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.removeProjectWorkspace(existing)
	s.removeGitCredentials(u.Username, id)
	s.audit(r, u.Username, "project.delete", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !s.store.ProjectExists(id) {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if !s.canAccessProject(u, id) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	ids, _ := s.store.ProjectMembers(id)
	users, _ := s.store.ProjectMemberUsers(id)
	writeJSON(w, http.StatusOK, map[string]any{"project_id": id, "member_ids": ids, "members": users})
}

func (s *Server) handleAddMember(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !s.store.ProjectExists(id) {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	var req struct {
		UserID string `json:"user_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := s.store.GetUser(req.UserID); err != nil {
		writeError(w, http.StatusBadRequest, "user not found")
		return
	}
	if err := s.store.AddProjectMember(id, req.UserID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "project.member.add", id, req.UserID)
	ids, _ := s.store.ProjectMembers(id)
	writeJSON(w, http.StatusOK, map[string]any{"project_id": id, "member_ids": ids})
}

func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	id := r.PathValue("id")
	userID := r.URL.Query().Get("user_id")
	if userID == "" {
		var req struct {
			UserID string `json:"user_id"`
		}
		_ = decodeOptionalJSON(r, &req)
		userID = req.UserID
	}
	if userID == "" {
		writeError(w, http.StatusBadRequest, "user_id is required")
		return
	}
	if err := s.store.RemoveProjectMember(id, userID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "project.member.remove", id, userID)
	ids, _ := s.store.ProjectMembers(id)
	writeJSON(w, http.StatusOK, map[string]any{"project_id": id, "member_ids": ids})
}

// ---------- scans ----------

func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	projectID := r.URL.Query().Get("project_id")
	if projectID != "" && !s.canAccessProject(u, projectID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	limit := 100
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}
	scans, err := s.store.ListScans(projectID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := []model.Scan{}
	for _, sc := range scans {
		if s.canAccessProject(u, sc.ProjectID) {
			out = append(out, sc)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"scans": out})
}

type createScanRequest struct {
	ProjectID      string            `json:"project_id"`
	Types          []string          `json:"types"`
	Target         string            `json:"target"`
	Path           string            `json:"path"`
	OpenAPI        string            `json:"openapi"`
	Depth          int               `json:"depth"`
	MaxRequests    int               `json:"max_requests"`
	TimeoutSec     int               `json:"timeout_sec"`
	Concurrency    int               `json:"concurrency"`
	RatePerSec     int               `json:"rate_per_sec"`
	Auth           *model.DASTAuth   `json:"auth"`
	Auth2          *model.DASTAuth   `json:"auth2"`
	AI             bool              `json:"ai"`
	UseTools       bool              `json:"use_tools"`
	BaselineScanID string            `json:"baseline_scan_id"`
	Intensity      string            `json:"intensity"`
	Excludes       []string          `json:"excludes"`
	AllowedDomains []string          `json:"allowed_domains"`
	Headers        map[string]string `json:"headers"`
	Cookies        map[string]string `json:"cookies"`
	ProtectedPaths []string          `json:"protected_paths"`
	FailOn         string            `json:"fail_on"`
	DiffBase       string            `json:"diff_base"`
	RunApp         bool              `json:"run_app"`
	Config         *model.ScanConfig `json:"config"`
}

func (s *Server) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	var req createScanRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.ProjectID) == "" {
		writeError(w, http.StatusBadRequest, "project_id is required")
		return
	}
	project, err := s.store.GetProject(req.ProjectID)
	if err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if !s.canAccessProject(u, project.ID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	cfg := model.ScanConfig{}
	if req.Config != nil {
		cfg = *req.Config
	}
	if len(req.Types) > 0 {
		cfg.Types = req.Types
	}
	if req.Target != "" {
		cfg.Target = req.Target
	}
	if req.Path != "" {
		cfg.Path = req.Path
	}
	if req.OpenAPI != "" {
		cfg.OpenAPI = req.OpenAPI
	}
	if req.Depth > 0 {
		cfg.Depth = req.Depth
	}
	if req.MaxRequests > 0 {
		cfg.MaxRequests = req.MaxRequests
	}
	if req.TimeoutSec > 0 {
		cfg.TimeoutSec = req.TimeoutSec
	}
	if req.Concurrency > 0 {
		cfg.Concurrency = req.Concurrency
	}
	if req.RatePerSec > 0 {
		cfg.RatePerSec = req.RatePerSec
	}
	if req.Auth != nil {
		cfg.Auth = req.Auth
	}
	if req.Auth2 != nil {
		cfg.Auth2 = req.Auth2
	}
	if req.AI {
		cfg.AI = true
	}
	if req.UseTools {
		cfg.UseTools = true
	}
	if req.BaselineScanID != "" {
		cfg.BaselineScanID = req.BaselineScanID
	}
	if req.Intensity != "" {
		cfg.Intensity = req.Intensity
	}
	if len(req.Excludes) > 0 {
		cfg.Excludes = req.Excludes
	}
	if len(req.AllowedDomains) > 0 {
		cfg.AllowedDomains = req.AllowedDomains
	}
	if req.Headers != nil {
		cfg.Headers = req.Headers
	}
	if req.Cookies != nil {
		cfg.Cookies = req.Cookies
	}
	if len(req.ProtectedPaths) > 0 {
		cfg.ProtectedPaths = req.ProtectedPaths
	}
	if req.FailOn != "" {
		cfg.FailOn = req.FailOn
	}
	if req.DiffBase != "" {
		cfg.DiffBase = req.DiffBase
	}
	if req.RunApp && strings.TrimSpace(cfg.Target) == "" {
		cfg.RunApp = true
	}
	if cfg.Path == "" {
		cfg.Path = project.Path
	}
	types := cfg.Types
	if len(types) == 0 {
		types = []string{"sast", "secrets", "sca", "iac"}
	}
	types = model.NormalizeScanTypes(types)
	if len(types) == 0 {
		writeError(w, http.StatusBadRequest, "at least one scan type is required")
		return
	}
	if cfg.RunApp {
		if _, derr := apprun.Detect(cfg.Path); derr != nil {
			writeError(w, http.StatusBadRequest, "cannot start the app automatically: "+derr.Error())
			return
		}
		if derr := apprun.DockerAvailable(); derr != nil {
			writeError(w, http.StatusBadRequest, "cannot start the app automatically: "+derr.Error())
			return
		}
	}
	cfg.Types = types
	// Defaults from server config when the request omits them.
	srvCfg := s.config()
	if srvCfg.Scan.UseTools {
		cfg.UseTools = true
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = srvCfg.Scan.MaxFileBytes
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = srvCfg.Scan.Concurrency
	}
	if cfg.MaxRequests <= 0 {
		cfg.MaxRequests = srvCfg.Scan.MaxRequests
	}
	if cfg.TimeoutSec <= 0 {
		cfg.TimeoutSec = srvCfg.Scan.TimeoutSec
	}
	if cfg.Intensity == "" {
		cfg.Intensity = srvCfg.Scan.Intensity
	}
	sc := &model.Scan{
		ProjectID: project.ID, Types: types, Target: cfg.Target, Path: cfg.Path,
		Status: "queued", Stage: "queued", Trigger: "api", Origin: u.Username,
		Config: cfg, CreatedAt: model.Now(),
	}
	if err := s.store.CreateScan(sc); err != nil {
		writeError(w, http.StatusInternalServerError, "could not create scan: "+err.Error())
		return
	}
	s.audit(r, u.Username, "scan.create", sc.ID, fmt.Sprintf("project=%s types=%s", project.ID, strings.Join(types, ",")))
	s.jobs.enqueue(sc.ID)
	writeJSON(w, http.StatusCreated, sc)
}

// handleContinueScan resumes an interrupted scan on the same scan record,
// keeping its ID, configuration and history. It is allowed only when the scan
// status is interrupted; cancelled or failed scans must be rescanned instead.
func (s *Server) handleContinueScan(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	sc, err := s.store.GetScan(r.PathValue("id"))
	if err != nil {
		if store.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "scan not found")
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	if !s.canAccessProject(u, sc.ProjectID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	workerCrash := sc.Status == "failed" && strings.Contains(strings.ToLower(sc.Error), "internal scan error")
	if sc.Status != "interrupted" && !workerCrash {
		writeError(w, http.StatusConflict, "only interrupted scans can be continued; use rescan for a finished scan")
		return
	}
	if err := s.store.ClearScanFindings(sc.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "could not prepare scan: "+err.Error())
		return
	}
	sc.Status = "queued"
	sc.Stage = "queued"
	sc.Progress = 0
	sc.Error = ""
	sc.Summary = nil
	sc.StartedAt = nil
	sc.FinishedAt = nil
	sc.DurationMS = 0
	if err := s.store.UpdateScan(sc); err != nil {
		writeError(w, http.StatusInternalServerError, "could not queue continued scan: "+err.Error())
		return
	}
	s.audit(r, u.Username, "scan.continue", sc.ID, "resumed interrupted scan")
	s.jobs.enqueue(sc.ID)
	writeJSON(w, http.StatusOK, sc)
}

// handleRescan creates a new scan with the same project, target, path and
// configuration as an existing scan. It never mutates the original scan.
func (s *Server) handleRescan(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	src, err := s.store.GetScan(r.PathValue("id"))
	if err != nil {
		if store.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "scan not found")
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	if !s.canAccessProject(u, src.ProjectID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	if src.Status == "queued" || src.Status == "running" {
		writeError(w, http.StatusConflict, "scan is still running; wait for it to finish or cancel it before rescanning")
		return
	}
	project, err := s.store.GetProject(src.ProjectID)
	if err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	cfg := src.Config
	types := src.Types
	if len(types) == 0 {
		types = cfg.Types
	}
	types = model.NormalizeScanTypes(types)
	if len(types) == 0 {
		types = []string{"sast", "secrets", "sca", "iac"}
	}
	cfg.Types = types
	if strings.TrimSpace(cfg.Path) == "" {
		cfg.Path = src.Path
	}
	if strings.TrimSpace(cfg.Path) == "" {
		cfg.Path = project.Path
	}
	if strings.TrimSpace(cfg.Target) == "" {
		cfg.Target = src.Target
	}
	srvCfg := s.config()
	if srvCfg.Scan.UseTools {
		cfg.UseTools = true
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = srvCfg.Scan.MaxFileBytes
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = srvCfg.Scan.Concurrency
	}
	if cfg.MaxRequests <= 0 {
		cfg.MaxRequests = srvCfg.Scan.MaxRequests
	}
	if cfg.TimeoutSec <= 0 {
		cfg.TimeoutSec = srvCfg.Scan.TimeoutSec
	}
	if cfg.Intensity == "" {
		cfg.Intensity = srvCfg.Scan.Intensity
	}
	if cfg.RunApp && strings.TrimSpace(cfg.Target) != "" {
		cfg.RunApp = false
	}
	if cfg.RunApp {
		if _, derr := apprun.Detect(cfg.Path); derr != nil {
			writeError(w, http.StatusBadRequest, "cannot start the app automatically: "+derr.Error())
			return
		}
		if derr := apprun.DockerAvailable(); derr != nil {
			writeError(w, http.StatusBadRequest, "cannot start the app automatically: "+derr.Error())
			return
		}
	}
	sc := &model.Scan{
		ProjectID: project.ID, Types: types, Target: cfg.Target, Path: cfg.Path,
		Status: "queued", Stage: "queued", Trigger: "rescan", Origin: u.Username,
		Config: cfg, CreatedAt: model.Now(),
	}
	if err := s.store.CreateScan(sc); err != nil {
		writeError(w, http.StatusInternalServerError, "could not create scan: "+err.Error())
		return
	}
	s.audit(r, u.Username, "scan.rescan", sc.ID, "source="+src.ID+" project="+project.ID+" types="+strings.Join(types, ","))
	s.jobs.enqueue(sc.ID)
	writeJSON(w, http.StatusCreated, sc)
}

func (s *Server) loadScanForUser(w http.ResponseWriter, r *http.Request) (*model.Scan, *model.User, bool) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return nil, nil, false
	}
	id := r.PathValue("id")
	sc, err := s.store.GetScan(id)
	if err != nil {
		if store.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "scan not found")
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return nil, nil, false
	}
	if !s.canAccessProject(u, sc.ProjectID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return nil, nil, false
	}
	return sc, u, true
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	sc, _, ok := s.loadScanForUser(w, r)
	if !ok {
		return
	}
	if u, err := s.store.AIUsageForScan(sc.ID); err == nil && u != nil && u.Calls > 0 {
		sc.AIUsage = u
	}
	writeJSON(w, http.StatusOK, sc)
}

func (s *Server) handleCancelScan(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.loadScanForUser(w, r)
	if !ok {
		return
	}
	if u.Role != "admin" && u.Role != "analyst" {
		writeError(w, http.StatusForbidden, "insufficient role")
		return
	}
	sc, err := s.store.GetScan(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	switch sc.Status {
	case "completed", "failed", "cancelled", "interrupted":
		writeJSON(w, http.StatusOK, sc)
		return
	}
	s.jobs.cancel(sc.ID)
	if sc.Status == "queued" {
		now := model.Now()
		sc.Status = "cancelled"
		sc.Stage = "done"
		sc.Progress = 1
		sc.Error = "scan cancelled"
		sc.FinishedAt = &now
		_ = s.store.UpdateScan(sc)
	} else if sc.Status == "running" {
		sc.Stage = "cancelling"
		_ = s.store.UpdateScan(sc)
	}
	s.audit(r, u.Username, "scan.cancel", sc.ID, "")
	writeJSON(w, http.StatusOK, sc)
}

func (s *Server) handleDeleteScan(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, err := s.store.GetScan(id); err != nil {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	s.jobs.cancel(id)
	if err := s.store.DeleteScan(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "scan.delete", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleScanFindings(w http.ResponseWriter, r *http.Request) {
	sc, _, ok := s.loadScanForUser(w, r)
	if !ok {
		return
	}
	findings, err := s.store.ScanFindings(sc.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if findings == nil {
		findings = []model.Finding{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"scan_id": sc.ID, "findings": findings})
}

// ---------- findings ----------

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	filter := findingFilterFromQuery(q)
	if filter.ProjectID != "" {
		if !s.canAccessProject(u, filter.ProjectID) {
			writeError(w, http.StatusForbidden, "project access denied")
			return
		}
	} else if u.Role != "admin" {
		ids, err := s.store.ProjectIDsForUser(u)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		filter.ProjectIDs = ids
	}
	list, total, err := s.store.ListFindings(filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []model.Finding{}
	}
	counts, err := s.store.FindingTabCounts(filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"findings": list, "total": total, "limit": filter.Limit, "offset": filter.Offset,
		"counts": counts,
	})
}

func findingFilterFromQuery(q url.Values) store.FindingFilter {
	f := store.FindingFilter{
		ProjectID: q.Get("project_id"), ScanID: q.Get("scan_id"),
		Engine: q.Get("engine"), Severity: q.Get("severity"), Status: q.Get("status"),
		Delta: q.Get("delta"), Category: q.Get("category"), Query: q.Get("q"),
		Assignee: q.Get("assignee"), DateFrom: q.Get("from"), DateTo: q.Get("to"),
		Sort: q.Get("sort"),
	}
	if l, err := strconv.Atoi(q.Get("limit")); err == nil {
		f.Limit = l
	}
	if o, err := strconv.Atoi(q.Get("offset")); err == nil {
		f.Offset = o
	}
	return f
}

func (s *Server) handleFindingsBulk(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	var req struct {
		IDs    []string `json:"ids"`
		Action string   `json:"action"`
		Value  string   `json:"value"`
		Note   string   `json:"note"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	seen := map[string]bool{}
	ids := make([]string, 0, len(req.IDs))
	for _, raw := range req.IDs {
		id := strings.TrimSpace(raw)
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		writeError(w, http.StatusBadRequest, "ids are required")
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	value := strings.TrimSpace(req.Value)
	switch action {
	case "status", "set_status", "set-status":
		action = "status"
		value = strings.ToLower(value)
		if value == "reopen" {
			value = model.StatusPotential
		}
		if !model.ValidStatus(value) {
			writeError(w, http.StatusBadRequest, "value must be a valid status or reopen")
			return
		}
	case "assign", "assignee":
		action = "assign"
	default:
		writeError(w, http.StatusBadRequest, "action must be status or assign")
		return
	}
	findings := make([]*model.Finding, 0, len(ids))
	for _, id := range ids {
		f, err := s.store.GetFinding(id)
		if err != nil {
			if store.IsNotFound(err) {
				writeError(w, http.StatusNotFound, "finding not found: "+id)
			} else {
				writeError(w, http.StatusInternalServerError, err.Error())
			}
			return
		}
		if !s.canAccessProject(u, f.ProjectID) {
			writeError(w, http.StatusForbidden, "project access denied")
			return
		}
		findings = append(findings, f)
	}
	updated := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		var (
			next *model.Finding
			err  error
		)
		if action == "status" {
			next, err = s.store.UpdateFindingStatus(f.ID, value, u.Username, strings.TrimSpace(req.Note))
		} else {
			next, err = s.store.AssignFinding(f.ID, value, u.Username)
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		updated = append(updated, *next)
		s.audit(r, u.Username, "finding.bulk."+action, f.ID, value)
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": len(updated), "findings": updated})
}

func (s *Server) loadFindingForUser(w http.ResponseWriter, r *http.Request) (*model.Finding, *model.User, bool) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return nil, nil, false
	}
	id := r.PathValue("id")
	f, err := s.store.GetFinding(id)
	if err != nil {
		if store.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "finding not found")
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return nil, nil, false
	}
	if !s.canAccessProject(u, f.ProjectID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return nil, nil, false
	}
	return f, u, true
}

func (s *Server) handleGetFinding(w http.ResponseWriter, r *http.Request) {
	f, _, ok := s.loadFindingForUser(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) handleFindingStatus(w http.ResponseWriter, r *http.Request) {
	f, u, ok := s.loadFindingForUser(w, r)
	if !ok {
		return
	}
	if u.Role != "admin" && u.Role != "analyst" {
		writeError(w, http.StatusForbidden, "insufficient role")
		return
	}
	var req struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.store.UpdateFindingStatus(f.ID, req.Status, u.Username, req.Note)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, u.Username, "finding.status", f.ID, req.Status)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleFindingAssign(w http.ResponseWriter, r *http.Request) {
	f, u, ok := s.loadFindingForUser(w, r)
	if !ok {
		return
	}
	if u.Role != "admin" && u.Role != "analyst" {
		writeError(w, http.StatusForbidden, "insufficient role")
		return
	}
	var req struct {
		Assignee string `json:"assignee"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.store.AssignFinding(f.ID, strings.TrimSpace(req.Assignee), u.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "finding.assign", f.ID, req.Assignee)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleFindingComments(w http.ResponseWriter, r *http.Request) {
	f, _, ok := s.loadFindingForUser(w, r)
	if !ok {
		return
	}
	comments := f.Comments
	if comments == nil {
		comments = []model.Comment{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"comments": comments})
}

func (s *Server) handleFindingComment(w http.ResponseWriter, r *http.Request) {
	f, u, ok := s.loadFindingForUser(w, r)
	if !ok {
		return
	}
	if u.Role != "admin" && u.Role != "analyst" {
		writeError(w, http.StatusForbidden, "insufficient role")
		return
	}
	var req struct {
		Body string `json:"body"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Body) == "" {
		writeError(w, http.StatusBadRequest, "comment body is required")
		return
	}
	updated, err := s.store.AddFindingComment(f.ID, u.Username, req.Body)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "finding.comment", f.ID, "")
	var last model.Comment
	if len(updated.Comments) > 0 {
		last = updated.Comments[len(updated.Comments)-1]
	}
	writeJSON(w, http.StatusCreated, map[string]any{"comment": last, "finding": updated})
}

func (s *Server) handleFindingEvents(w http.ResponseWriter, r *http.Request) {
	f, _, ok := s.loadFindingForUser(w, r)
	if !ok {
		return
	}
	events, err := s.store.FindingEvents(f.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if events == nil {
		events = []model.FindingEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleFindingPatch(w http.ResponseWriter, r *http.Request) {
	f, u, ok := s.loadFindingForUser(w, r)
	if !ok {
		return
	}
	if u.Role != "admin" {
		writeError(w, http.StatusForbidden, "patch approval requires admin role")
		return
	}
	var req struct {
		Action  string `json:"action"`
		Approve bool   `json:"approve"`
		Apply   bool   `json:"apply"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		if req.Approve {
			action = "approve"
		}
		if req.Apply {
			action = "apply"
		}
	}
	if f.Patch == nil || !f.Patch.Available {
		writeError(w, http.StatusBadRequest, "no patch is available for this finding")
		return
	}
	switch action {
	case "approve":
		f.Patch.ApprovedBy = u.Username
		if err := s.store.SaveFinding(f); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = s.store.AddFindingEvent(f.ID, "patch_approved", u.Username, f.Patch.Summary)
		s.audit(r, u.Username, "finding.patch.approve", f.ID, f.Patch.Summary)
		writeJSON(w, http.StatusOK, f)
	case "apply":
		if f.Patch.ApprovedBy == "" {
			writeError(w, http.StatusBadRequest, "patch requires explicit approval before apply")
			return
		}
		if f.Patch.Applied {
			writeError(w, http.StatusConflict, "patch already applied")
			return
		}
		project, err := s.store.GetProject(f.ProjectID)
		if err != nil || project.Path == "" {
			writeError(w, http.StatusBadRequest, "project root path is not configured")
			return
		}
		if err := remediate.ApplyPatch(f, project.Path); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		now := model.Now()
		f.Patch.Applied = true
		f.Patch.AppliedAt = &now
		if err := s.store.SaveFinding(f); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = s.store.AddFindingEvent(f.ID, "patch_applied", u.Username, f.Patch.Summary)
		s.audit(r, u.Username, "finding.patch.apply", f.ID, f.Location.File)
		writeJSON(w, http.StatusOK, f)
	default:
		writeError(w, http.StatusBadRequest, "action must be approve or apply")
	}
}

// ---------- reports / investigations ----------

func (s *Server) handleListReports(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	limit := 100
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}
	reports, err := s.store.ListReports(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := []model.ReportRecord{}
	for _, rep := range reports {
		pid := rep.ProjectID
		if pid == "" && rep.ScanID != "" {
			if sc, serr := s.store.GetScan(rep.ScanID); serr == nil {
				pid = sc.ProjectID
			}
		}
		if (pid == "" && u.Role == "admin") || (pid != "" && s.canAccessProject(u, pid)) {
			rep.ProjectName, rep.ProjectRepo, rep.ProjectPath, rep.ScanTypes = s.reportIdentity(&rep, pid)
			out = append(out, rep)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": out})
}

func (s *Server) handleCreateReport(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	var req struct {
		ScanID string `json:"scan_id"`
		Kind   string `json:"kind"`
		Format string `json:"format"`
		Org    string `json:"org"`
		Color  string `json:"color"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.ScanID == "" {
		writeError(w, http.StatusBadRequest, "scan_id is required")
		return
	}
	sc, err := s.store.GetScan(req.ScanID)
	if err != nil {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	if !s.canAccessProject(u, sc.ProjectID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	if sc.Status == "queued" || sc.Status == "running" {
		writeError(w, http.StatusConflict, "scan is still running; wait until it finishes before generating a report")
		return
	}
	kind, err := report.NormalizeKind(req.Kind)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	format, err := report.NormalizeFormat(req.Format)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	findings, err := s.store.ScanFindings(sc.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	project, _ := s.store.GetProject(sc.ProjectID)
	var baseline *model.Scan
	if sc.Config.BaselineScanID != "" {
		if b, berr := s.store.GetScan(sc.Config.BaselineScanID); berr == nil {
			baseline = b
		}
	}
	org := req.Org
	color := req.Color
	if org == "" {
		org, _ = s.store.GetSetting("branding.org")
	}
	if color == "" {
		color, _ = s.store.GetSetting("branding.color")
	}
	data, err := report.Build(kind, format, report.Input{
		Scan: *sc, Project: project, Findings: findings, Baseline: baseline,
		Branding: report.Branding{OrgName: org, Color: color},
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rec := &model.ReportRecord{
		ID: model.NewID("rpt"), ScanID: sc.ID, ProjectID: sc.ProjectID,
		Kind: kind, Format: format, Size: int64(len(data)), CreatedBy: u.Username,
		CreatedAt: model.Now(),
	}
	ext := format
	if format == "markdown" {
		ext = "md"
	}
	dir := filepath.Join(s.dataDir, "reports")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rec.ProjectName = "n/a"
	if project != nil && project.Name != "" {
		rec.ProjectName = project.Name
	}
	rec.ScanTypes = sc.Types
	if project != nil {
		rec.ProjectRepo = project.RepoURL
		rec.ProjectPath = project.Path
	}
	slug := slugifyName(rec.ProjectName)
	if slug == "project" && project != nil && project.ID != "" {
		slug = slugifyName(project.ID)
	}
	rec.File = filepath.Join(dir, rec.ID+"-"+slug+"-"+kind+"."+ext)
	if err := os.WriteFile(rec.File, data, 0o600); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.store.SaveReport(rec); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "report.create", rec.ID, fmt.Sprintf("scan=%s kind=%s format=%s", sc.ID, kind, format))
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleDownloadReport(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	rec, err := s.store.GetReport(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "report not found")
		return
	}
	pid := rec.ProjectID
	if pid == "" && rec.ScanID != "" {
		if sc, serr := s.store.GetScan(rec.ScanID); serr == nil {
			pid = sc.ProjectID
		}
	}
	if (pid == "" && u.Role != "admin") || (pid != "" && !s.canAccessProject(u, pid)) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	f, err := os.Open(rec.File)
	if err != nil {
		writeError(w, http.StatusNotFound, "report file not found")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		writeError(w, http.StatusNotFound, "report file not found")
		return
	}
	name := s.reportFriendlyName(rec, pid)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeContent(w, r, name, info.ModTime(), f)
}

// reportIdentity resolves the human-readable project name and scan types for a
// stored report so lists and downloads can show which codebase each report
// belongs to.
func (s *Server) reportIdentity(rep *model.ReportRecord, pid string) (name, repo, location string, types []string) {
	name, repo, location = "n/a", "", ""
	load := func(id string) {
		if id == "" {
			return
		}
		if p, err := s.store.GetProject(id); err == nil && p != nil {
			if p.Name != "" && name == "n/a" {
				name = p.Name
			}
			if repo == "" {
				repo = p.RepoURL
			}
			if location == "" {
				location = p.Path
			}
		}
	}
	load(pid)
	if rep.ScanID != "" {
		if sc, err := s.store.GetScan(rep.ScanID); err == nil {
			types = sc.Types
			load(sc.ProjectID)
		}
	}
	return name, repo, location, types
}

// reportFriendlyName builds a readable download filename such as
// vulnera-deps-technical-scan_ab12-20261231.pdf.
func (s *Server) reportFriendlyName(rec *model.ReportRecord, pid string) string {
	name, _, _, _ := s.reportIdentity(rec, pid)
	ext := strings.TrimPrefix(filepath.Ext(rec.File), ".")
	if ext == "" {
		ext = rec.Format
	}
	parts := []string{"vulnera", slugifyName(name), rec.Kind}
	if rec.ScanID != "" {
		parts = append(parts, rec.ScanID)
	}
	if !rec.CreatedAt.IsZero() {
		parts = append(parts, rec.CreatedAt.Format("20060102"))
	}
	return strings.Join(parts, "-") + "." + ext
}

// handleDeleteReport removes a stored report record and its file.
func (s *Server) handleDeleteReport(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	id := r.PathValue("id")
	rec, err := s.store.GetReport(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "report not found")
		return
	}
	pid := rec.ProjectID
	if pid == "" && rec.ScanID != "" {
		if sc, serr := s.store.GetScan(rec.ScanID); serr == nil {
			pid = sc.ProjectID
		}
	}
	if (pid == "" && u.Role != "admin") || (pid != "" && !s.canAccessProject(u, pid)) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	if rec.File != "" {
		if rerr := os.Remove(rec.File); rerr != nil && !os.IsNotExist(rerr) {
			writeError(w, http.StatusInternalServerError, "could not remove report file: "+rerr.Error())
			return
		}
	}
	if err := s.store.DeleteReport(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "report.delete", id, "scan="+rec.ScanID+" kind="+rec.Kind+" format="+rec.Format)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

// slugifyName turns a project name into a safe lowercase filename fragment.
func slugifyName(s string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 40 {
		out = strings.Trim(out[:40], "-")
	}
	if out == "" {
		return "project"
	}
	return out
}

func (s *Server) handleGetInvestigation(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	scanID := r.PathValue("scan_id")
	sc, err := s.store.GetScan(scanID)
	if err != nil {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	if !s.canAccessProject(u, sc.ProjectID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	inv, err := s.store.GetInvestigationByScan(scanID)
	if err != nil {
		writeError(w, http.StatusNotFound, "investigation not found")
		return
	}
	writeJSON(w, http.StatusOK, inv)
}

// ---------- intel / benchmarks / integrations ----------

func (s *Server) handleIntelStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	states, _ := s.store.ListIntelSync()
	if states == nil {
		states = []model.IntelSyncState{}
	}
	var newest time.Time
	for _, st := range states {
		if t, err := time.Parse(time.RFC3339Nano, st.LastSync); err == nil && t.After(newest) {
			newest = t
		} else if t, err := time.Parse(time.RFC3339, st.LastSync); err == nil && t.After(newest) {
			newest = t
		}
	}
	var ageSeconds int64
	if !newest.IsZero() {
		ageSeconds = int64(time.Since(newest).Seconds())
		if ageSeconds < 0 {
			ageSeconds = 0
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"advisories": s.store.CountAdvisories(), "kev": s.store.CountKEV(),
		"sources": states, "cache_age_seconds": ageSeconds,
		"last_sync": func() string {
			if newest.IsZero() {
				return ""
			}
			return newest.UTC().Format(time.RFC3339)
		}(),
	})
}

func (s *Server) handleIntelSync(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	var req struct {
		SkipNVD bool `json:"skip_nvd"`
		Days    int  `json:"days"`
		Limit   int  `json:"limit"`
	}
	_ = decodeOptionalJSON(r, &req)
	if req.Days <= 0 {
		req.Days = 7
	}
	if req.Limit <= 0 {
		req.Limit = 50
	}
	counts, errs := sca.SyncIntel(r.Context(), s.store, sca.SyncOptions{
		APIKey: os.Getenv("NVD_API_KEY"), NVDDays: req.Days, NVDLimit: req.Limit, SkipNVD: req.SkipNVD,
	})
	s.audit(r, u.Username, "intel.sync", "intel", fmt.Sprintf("counts=%v errors=%d", counts, len(errs)))
	writeJSON(w, http.StatusOK, map[string]any{"counts": counts, "errors": errs})
}

func (s *Server) handleListBenchmarks(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	limit := 50
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}
	runs, err := s.store.ListBenchmarks(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if runs == nil {
		runs = []model.BenchmarkRun{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"benchmarks": runs})
}

func (s *Server) handleRunBenchmark(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	var req struct {
		Suite        string `json:"suite"`
		FixturesDir  string `json:"fixtures_dir"`
		BaselinePath string `json:"baseline_path"`
	}
	_ = decodeOptionalJSON(r, &req)
	if req.Suite == "" {
		req.Suite = "all"
	}
	if req.FixturesDir == "" {
		cfg := s.config()
		if _, err := os.Stat("benchmarks/fixtures"); err == nil {
			req.FixturesDir = "benchmarks/fixtures"
		} else if _, err := os.Stat(filepath.Join(cfg.Benchmark.Dir, "fixtures")); err == nil {
			req.FixturesDir = filepath.Join(cfg.Benchmark.Dir, "fixtures")
		} else {
			req.FixturesDir = filepath.Join(cfg.Benchmark.Dir, "fixtures")
		}
	}
	cfg := s.config()
	run, err := benchmark.Run(r.Context(), benchmark.Options{
		FixturesDir: req.FixturesDir, Suite: req.Suite, Store: s.store,
		BaselinePath: req.BaselinePath, MaxF1Drop: cfg.Benchmark.MaxF1Drop,
		MinRecall: cfg.Benchmark.MinRecall, Version: "1.0.0",
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, u.Username, "benchmark.run", run.ID, fmt.Sprintf("suite=%s f1=%.3f", run.Suite, run.Metrics.F1))
	writeJSON(w, http.StatusCreated, run)
}

func (s *Server) handleIntegrations(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	statuses := tools.Detect()
	useTools := s.config().Scan.UseTools
	zapUp := tools.ZapReachable()
	replacedZap := false
	for i := range statuses {
		if statuses[i].Name == "zap-cli" && zapUp {
			statuses[i] = model.ToolStatus{Name: "zap", Kind: "dast", Installed: true, Path: tools.ZapBaseURL(), Note: "ZAP daemon reachable (native REST integration: spider + passive scan)"}
			replacedZap = true
		} else if statuses[i].Name == "zap-cli" && !zapUp {
			statuses[i].Note = "No ZAP daemon detected. Start zaproxy in daemon mode and set ZAP_API_URL/ZAP_API_KEY if not on 127.0.0.1:8090."
		}
		statuses[i].Enabled = useTools && statuses[i].Installed
	}
	if zapUp && !replacedZap {
		statuses = append(statuses, model.ToolStatus{Name: "zap", Kind: "dast", Installed: true, Enabled: useTools, Path: tools.ZapBaseURL(), Note: "ZAP daemon reachable (native REST integration: spider + passive scan)"})
	}
	writeJSON(w, http.StatusOK, map[string]any{"tools": statuses, "use_tools": useTools})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireRoles(w, r, "admin"); !ok {
		return
	}
	limit := 200
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}
	entries, err := s.store.ListAudits(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *Server) handleAIAudits(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	limit := 200
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}
	entries, err := s.store.ListAIAudits(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	totals, _ := s.store.AITokenTotals()
	writeJSON(w, http.StatusOK, map[string]any{"audits": entries, "totals": totals})
}

// ---------- users (admin) ----------

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireRoles(w, r, "admin"); !ok {
		return
	}
	users, err := s.store.ListUsers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if users == nil {
		users = []model.User{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	var req struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || len(req.Password) < 8 {
		writeError(w, http.StatusBadRequest, "username and password (min 8 chars) are required")
		return
	}
	if req.Role == "" {
		req.Role = "viewer"
	}
	if req.Role != "admin" && req.Role != "analyst" && req.Role != "viewer" {
		writeError(w, http.StatusBadRequest, "role must be admin, analyst, or viewer")
		return
	}
	if _, err := s.store.GetUserByUsername(req.Username); err == nil {
		writeError(w, http.StatusConflict, "username already exists")
		return
	}
	hash, err := HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	nu := &model.User{Username: req.Username, DisplayName: req.DisplayName, PasswordHash: hash, Role: req.Role}
	if err := s.store.CreateUser(nu); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, u.Username, "user.create", nu.ID, nu.Username+" role="+nu.Role)
	writeJSON(w, http.StatusCreated, nu)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	target, err := s.store.GetUser(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	var req struct {
		DisplayName *string `json:"display_name"`
		Role        *string `json:"role"`
		Password    *string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.DisplayName != nil {
		target.DisplayName = *req.DisplayName
	}
	if req.Role != nil {
		if *req.Role != "admin" && *req.Role != "analyst" && *req.Role != "viewer" {
			writeError(w, http.StatusBadRequest, "invalid role")
			return
		}
		target.Role = *req.Role
	}
	if err := s.store.UpdateUser(target); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.Password != nil && *req.Password != "" {
		if len(*req.Password) < 8 {
			writeError(w, http.StatusBadRequest, "password must be at least 8 characters")
			return
		}
		hash, err := HashPassword(*req.Password)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := s.store.UpdateUserPassword(target.ID, hash); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = s.store.DeleteUserSessions(target.ID)
	}
	s.audit(r, u.Username, "user.update", target.ID, target.Username)
	writeJSON(w, http.StatusOK, target)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	id := r.PathValue("id")
	if id == u.ID {
		writeError(w, http.StatusBadRequest, "cannot delete the current user")
		return
	}
	target, err := s.store.GetUser(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if err := s.store.DeleteUser(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "user.delete", id, target.Username)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

var (
	_ = context.Background
	_ = json.Marshal
)
