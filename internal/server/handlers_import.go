package server

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vulnera/internal/importer"
	"vulnera/internal/model"
)

const (
	maxUploadBytes    = 256 << 20
	maxExtractedBytes = 1 << 30
)

func (s *Server) workspacesDir() string {
	return filepath.Join(s.dataDir, "workspaces")
}

func (s *Server) workspaceDir(projectID string) string {
	return filepath.Join(s.workspacesDir(), projectID)
}

func gitKeyProvider(projectID string) string { return "git:" + projectID }

func (s *Server) storeGitCredential(actor, projectID, username, token string) error {
	if strings.TrimSpace(token) == "" {
		return nil
	}
	if username == "" {
		username = "x-access-token"
	}
	_, err := s.keys.Add(actor, "", gitKeyProvider(projectID), "git-user:"+username, token)
	return err
}

func (s *Server) gitCredentialFor(u *model.User, projectID string) (username, token string) {
	secret, _, keyID, err := s.keys.Resolve(gitKeyProvider(projectID), u.ID, "")
	if err != nil || secret == "" {
		return "", ""
	}
	username = "x-access-token"
	if k, err := s.keys.Get(keyID); err == nil && k != nil {
		if strings.HasPrefix(k.Label, "git-user:") {
			username = strings.TrimPrefix(k.Label, "git-user:")
		}
	}
	return username, secret
}

func (s *Server) removeGitCredentials(actor, projectID string) {
	keys, err := s.keys.List("")
	if err != nil {
		return
	}
	for _, k := range keys {
		if k.Provider == gitKeyProvider(projectID) {
			_ = s.keys.Remove(actor, k.ID)
		}
	}
}

func (s *Server) removeProjectWorkspace(p *model.Project) {
	if p == nil || p.Path == "" {
		return
	}
	ws := filepath.Clean(s.workspacesDir()) + string(os.PathSeparator)
	clean := filepath.Clean(p.Path)
	if strings.HasPrefix(clean, ws) {
		_ = os.RemoveAll(clean)
	}
}

func (s *Server) cloneIntoProject(r *http.Request, u *model.User, p *model.Project, branch, username, token string) (importer.Result, error) {
	dest := s.workspaceDir(p.ID)
	res, err := importer.CloneGit(r.Context(), dest, p.RepoURL, branch, username, token, 180*time.Second)
	if err != nil {
		return res, err
	}
	p.Path = dest
	p.SourceType = "git"
	p.SourceRef = strings.TrimSpace(branch)
	if err := s.store.UpdateProject(p); err != nil {
		return res, err
	}
	if strings.TrimSpace(token) != "" {
		_ = s.storeGitCredential(u.Username, p.ID, username, token)
	}
	return res, nil
}

func (s *Server) saveUploadedFile(w http.ResponseWriter, r *http.Request, filename string) (string, error) {
	tmpDir := filepath.Join(s.dataDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(tmpDir, "upload-*")
	if err != nil {
		return "", err
	}
	limited := io.LimitReader(r.Body, maxUploadBytes+1)
	n, err := io.Copy(f, limited)
	closeErr := f.Close()
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	if closeErr != nil {
		_ = os.Remove(f.Name())
		return "", closeErr
	}
	if n > maxUploadBytes {
		_ = os.Remove(f.Name())
		return "", fmt.Errorf("archive is larger than the %d MB limit", maxUploadBytes>>20)
	}
	if n == 0 {
		_ = os.Remove(f.Name())
		return "", fmt.Errorf("uploaded file is empty")
	}
	return f.Name(), nil
}

// handleImportUpload accepts a multipart archive (zip or tar.gz) plus project
// name and description, creates a project, and extracts the archive into a
// managed workspace directory.
func (s *Server) handleImportUpload(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes+(4<<20))
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "could not read upload: "+err.Error())
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	name := strings.TrimSpace(r.FormValue("name"))
	desc := strings.TrimSpace(r.FormValue("description"))
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "file field is required")
		return
	}
	defer file.Close()
	filename := filepath.Base(hdr.Filename)
	if name == "" {
		base := strings.TrimSuffix(filename, filepath.Ext(filename))
		base = strings.TrimSuffix(base, ".tar")
		if base == "" {
			base = "imported-project"
		}
		name = base
	}
	p := &model.Project{Name: name, Description: desc, SourceType: "upload", SourceRef: filename}
	if err := s.store.CreateProject(p); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// The multipart reader consumes the file part from the request stream;
	// save that part directly to a temp file.
	tmpDir := filepath.Join(s.dataDir, "tmp")
	_ = os.MkdirAll(tmpDir, 0o700)
	tmp, err := os.CreateTemp(tmpDir, "upload-*")
	if err != nil {
		_ = s.store.DeleteProject(p.ID)
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	n, copyErr := io.Copy(tmp, io.LimitReader(file, maxUploadBytes+1))
	closeErr := tmp.Close()
	if copyErr != nil || closeErr != nil || n == 0 || n > maxUploadBytes {
		_ = os.Remove(tmp.Name())
		_ = s.store.DeleteProject(p.ID)
		msg := "could not store upload"
		if n > maxUploadBytes {
			msg = fmt.Sprintf("archive is larger than the %d MB limit", maxUploadBytes>>20)
		}
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	res, err := importer.ExtractArchive(tmp.Name(), s.workspaceDir(p.ID), importer.Options{MaxBytes: maxExtractedBytes})
	_ = os.Remove(tmp.Name())
	if err != nil {
		_ = os.RemoveAll(s.workspaceDir(p.ID))
		_ = s.store.DeleteProject(p.ID)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p.Path = res.Dest
	if err := s.store.UpdateProject(p); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.AddProjectMember(p.ID, u.ID)
	s.audit(r, u.Username, "project.import", p.ID, fmt.Sprintf("source=upload file=%s files=%d bytes=%d", filename, res.Files, res.Bytes))
	writeJSON(w, http.StatusCreated, map[string]any{"project": p, "import": res})
}

// handleUploadProject replaces the workspace content of an existing project
// with a newly uploaded archive.
func (s *Server) handleUploadProject(w http.ResponseWriter, r *http.Request) {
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
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes+(4<<20))
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "could not read upload: "+err.Error())
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "file field is required")
		return
	}
	defer file.Close()
	filename := filepath.Base(hdr.Filename)
	tmpDir := filepath.Join(s.dataDir, "tmp")
	_ = os.MkdirAll(tmpDir, 0o700)
	tmp, err := os.CreateTemp(tmpDir, "upload-*")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	n, copyErr := io.Copy(tmp, io.LimitReader(file, maxUploadBytes+1))
	closeErr := tmp.Close()
	if copyErr != nil || closeErr != nil || n == 0 || n > maxUploadBytes {
		_ = os.Remove(tmp.Name())
		msg := "could not store upload"
		if n > maxUploadBytes {
			msg = fmt.Sprintf("archive is larger than the %d MB limit", maxUploadBytes>>20)
		}
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	res, err := importer.ExtractArchive(tmp.Name(), s.workspaceDir(p.ID), importer.Options{MaxBytes: maxExtractedBytes})
	_ = os.Remove(tmp.Name())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p.Path = res.Dest
	p.SourceType = "upload"
	p.SourceRef = filename
	if err := s.store.UpdateProject(p); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "project.upload", p.ID, fmt.Sprintf("file=%s files=%d bytes=%d", filename, res.Files, res.Bytes))
	writeJSON(w, http.StatusOK, map[string]any{"project": p, "import": res})
}

type gitImportRequest struct {
	GitURL      string `json:"git_url"`
	Repository  string `json:"repository"`
	GitBranch   string `json:"git_branch"`
	Branch      string `json:"branch"`
	GitUsername string `json:"git_username"`
	Username    string `json:"username"`
	GitToken    string `json:"git_token"`
	Token       string `json:"token"`
}

func (req gitImportRequest) normalized() gitImportRequest {
	if req.GitURL == "" {
		req.GitURL = req.Repository
	}
	if req.GitBranch == "" {
		req.GitBranch = req.Branch
	}
	if req.GitUsername == "" {
		req.GitUsername = req.Username
	}
	if req.GitToken == "" {
		req.GitToken = req.Token
	}
	return req
}

// handleProjectGit clones or refreshes a project's git source.
func (s *Server) handleProjectGit(w http.ResponseWriter, r *http.Request) {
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
	var req gitImportRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req = req.normalized()
	if req.GitURL != "" {
		if err := importer.ValidateGitURL(req.GitURL); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		p.RepoURL = strings.TrimSpace(req.GitURL)
	}
	if !importer.IsGitURL(p.RepoURL) {
		writeError(w, http.StatusBadRequest, "git_url is required")
		return
	}
	username, token := req.GitUsername, req.GitToken
	if token == "" {
		username, token = s.gitCredentialFor(u, p.ID)
	}
	if username == "" {
		username = "x-access-token"
	}
	res, err := s.cloneIntoProject(r, u, p, req.GitBranch, username, token)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, u.Username, "project.git", p.ID, fmt.Sprintf("branch=%s files=%d", req.GitBranch, res.Files))
	writeJSON(w, http.StatusOK, map[string]any{"project": p, "import": res})
}

// handleSyncProject refreshes a git-sourced project from its remote.
func (s *Server) handleSyncProject(w http.ResponseWriter, r *http.Request) {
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
	if p.SourceType != "git" || !importer.IsGitURL(p.RepoURL) {
		writeError(w, http.StatusBadRequest, "project source is not a git repository; upload a new archive or rescan the local path instead")
		return
	}
	username, token := s.gitCredentialFor(u, p.ID)
	if username == "" {
		username = "x-access-token"
	}
	res, err := s.cloneIntoProject(r, u, p, p.SourceRef, username, token)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, u.Username, "project.sync", p.ID, fmt.Sprintf("files=%d", res.Files))
	writeJSON(w, http.StatusOK, map[string]any{"project": p, "import": res})
}
