package server

import (
	"encoding/json"
	"net/http"

	"vulnera/internal/model"
	"vulnera/internal/store"
	"vulnera/internal/threatmodel"
)

func (s *Server) generateThreatModel(p *model.Project) (*threatmodel.Model, error) {
	findings, _, err := s.store.ListFindings(store.FindingFilter{ProjectID: p.ID, Limit: 1000, Sort: "severity"})
	if err != nil {
		return nil, err
	}
	tm, err := threatmodel.Generate(p, findings, threatmodel.Options{})
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(tm)
	if err != nil {
		return nil, err
	}
	_ = s.store.SaveThreatModel(p.ID, string(payload), tm.GeneratedAt)
	return tm, nil
}

// POST /api/projects/{id}/threat-model regenerates and stores the threat model.
func (s *Server) handleGenerateThreatModel(w http.ResponseWriter, r *http.Request) {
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
	tm, err := s.generateThreatModel(p)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "threatmodel.generate", p.ID, tm.Summary)
	writeJSON(w, http.StatusOK, tm)
}

// GET /api/projects/{id}/threat-model returns the stored model or 404.
func (s *Server) handleGetThreatModel(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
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
	payload, _, err := s.store.GetThreatModel(p.ID)
	if err != nil {
		writeError(w, http.StatusNotFound, "no threat model generated yet")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(payload))
}
