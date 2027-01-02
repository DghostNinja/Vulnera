package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"vulnera/internal/model"
	"vulnera/internal/scan"
)

const (
	maxIngestBodyBytes = 64 << 20
	maxIngestFindings  = 50000
)

type ingestRequest struct {
	Project struct {
		Name    string `json:"name"`
		RepoURL string `json:"repo_url"`
		Branch  string `json:"branch"`
	} `json:"project"`
	Scan struct {
		ID         string         `json:"id"`
		Types      []string       `json:"types"`
		StartedAt  *time.Time     `json:"started_at"`
		FinishedAt *time.Time     `json:"finished_at"`
		DurationMS int64          `json:"duration_ms"`
		Summary    *model.Summary `json:"summary"`
	} `json:"scan"`
	Findings []model.Finding `json:"findings"`
}

func normalizeIngestSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "crit", "severe":
		return model.SeverityCritical
	case "high", "major", "error", "blocker":
		return model.SeverityHigh
	case "low", "minor", "note":
		return model.SeverityLow
	case "info", "informational":
		return model.SeverityInfo
	case "medium", "moderate", "warning", "warn", "unknown", "":
		return model.SeverityMedium
	}
	return model.SeverityMedium
}

func (s *Server) handleIngestScan(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxIngestBodyBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body exceeds 64 MiB")
			return
		}
		writeError(w, http.StatusBadRequest, "could not read request body")
		return
	}
	if len(bytes.TrimSpace(data)) == 0 {
		writeError(w, http.StatusBadRequest, "request body is empty")
		return
	}
	var req ingestRequest
	if err := json.Unmarshal(data, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	name := strings.TrimSpace(req.Project.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "project.name is required")
		return
	}
	if utf8.RuneCountInString(name) > 200 {
		writeError(w, http.StatusBadRequest, "project.name must be 200 characters or fewer")
		return
	}
	if len(req.Findings) > maxIngestFindings {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("too many findings: maximum is %d", maxIngestFindings))
		return
	}
	findings := make([]model.Finding, len(req.Findings))
	for i, f := range req.Findings {
		f.RuleID = strings.TrimSpace(f.RuleID)
		f.Title = strings.TrimSpace(f.Title)
		if f.RuleID == "" {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("findings[%d].rule_id is required", i))
			return
		}
		if f.Title == "" {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("findings[%d].title is required", i))
			return
		}
		f.Severity = normalizeIngestSeverity(f.Severity)
		// The server assigns finding IDs; the client's local IDs and scan
		// association must not collide with or leak across server projects.
		f.ID = ""
		f.ProjectID = ""
		f.ScanID = ""
		findings[i] = f
	}

	_, lookupErr := s.store.GetProject(name)
	existed := lookupErr == nil
	project, err := s.store.FindOrCreateProject(name, "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load project: "+err.Error())
		return
	}
	if existed && !s.canAccessProject(u, project.ID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	if !existed {
		_ = s.store.AddProjectMember(project.ID, u.ID)
	}
	projectChanged := false
	if repoURL := strings.TrimSpace(req.Project.RepoURL); repoURL != "" && project.RepoURL == "" {
		project.RepoURL = repoURL
		projectChanged = true
	}
	if branch := strings.TrimSpace(req.Project.Branch); branch != "" && project.SourceRef == "" {
		project.SourceRef = branch
		projectChanged = true
	}
	if projectChanged {
		if err := s.store.UpdateProject(project); err != nil {
			writeError(w, http.StatusInternalServerError, "could not update project: "+err.Error())
			return
		}
	}

	now := model.Now()
	startedAt := now
	if req.Scan.StartedAt != nil && !req.Scan.StartedAt.IsZero() {
		startedAt = req.Scan.StartedAt.UTC()
	}
	finishedAt := now
	if req.Scan.FinishedAt != nil && !req.Scan.FinishedAt.IsZero() {
		finishedAt = req.Scan.FinishedAt.UTC()
	}
	durationMS := req.Scan.DurationMS
	if durationMS < 0 {
		durationMS = 0
	}
	types := model.NormalizeScanTypes(req.Scan.Types)
	origin := "upload"
	if clientID := strings.TrimSpace(req.Scan.ID); clientID != "" {
		origin = "upload:" + clientID
	}
	sc := &model.Scan{
		ProjectID:  project.ID,
		Types:      types,
		Status:     "completed",
		Stage:      "done",
		Progress:   1,
		Trigger:    "ci",
		Origin:     origin,
		Config:     model.ScanConfig{Types: types},
		StartedAt:  &startedAt,
		FinishedAt: &finishedAt,
		DurationMS: durationMS,
	}
	if err := s.store.CreateScan(sc); err != nil {
		writeError(w, http.StatusInternalServerError, "could not create scan: "+err.Error())
		return
	}
	deltas, err := s.store.UpsertFindings(project.ID, sc.ID, findings)
	if err != nil {
		sc.Status = "failed"
		sc.Error = "persist findings: " + err.Error()
		sc.FinishedAt = &finishedAt
		sc.DurationMS = durationMS
		_ = s.store.UpdateScan(sc)
		writeError(w, http.StatusInternalServerError, "could not save findings: "+err.Error())
		return
	}
	newCount, existingCount := 0, 0
	for _, d := range deltas {
		if d.Delta == "new" {
			newCount++
		} else {
			existingCount++
		}
	}
	summary := scan.BuildSummary(findings, 0, 0, types, nil, nil, nil, durationMS)
	sc.Summary = &summary
	if err := s.store.UpdateScan(sc); err != nil {
		writeError(w, http.StatusInternalServerError, "could not update scan: "+err.Error())
		return
	}
	_ = s.store.ClearScanCheckpoint(sc.ID)
	s.audit(r, u.Username, "scan.ingest", sc.ID, fmt.Sprintf("project=%s findings=%d new=%d existing=%d", project.Name, len(findings), newCount, existingCount))
	writeJSON(w, http.StatusCreated, map[string]any{
		"scan_id":    sc.ID,
		"project_id": project.ID,
		"findings":   len(findings),
		"new":        newCount,
		"existing":   existingCount,
	})
}
