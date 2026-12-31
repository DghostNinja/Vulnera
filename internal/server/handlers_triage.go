package server

import (
	"fmt"
	"net/http"

	"vulnera/internal/triage"
)

// POST /api/findings/{id}/ai-review runs AI false-positive triage for one
// finding. The model may reject a clear false positive; it never confirms.
func (s *Server) handleFindingAIReview(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	id := r.PathValue("id")
	f, err := s.store.GetFinding(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "finding not found")
		return
	}
	if !s.canAccessProject(u, f.ProjectID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	if s.router == nil || !s.router.HasUsableProvider() {
		writeError(w, http.StatusServiceUnavailable, "AI unavailable: configure a usable provider in Settings")
		return
	}
	root := ""
	if f.ProjectID != "" {
		if p, perr := s.store.GetProject(f.ProjectID); perr == nil && p != nil {
			root = p.Path
		}
	}
	updated, verdict, err := triage.ReviewFinding(r.Context(), s.router, u.ID, *f, root)
	if err != nil {
		writeError(w, http.StatusBadGateway, "AI review failed: "+err.Error())
		return
	}
	if err := s.store.SaveFinding(&updated); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	note := fmt.Sprintf("%s (%d%%): %s", verdict.Verdict, verdict.Confidence, verdict.Reason)
	_ = s.store.AddFindingEvent(id, "ai.review", u.Username, note)
	s.audit(r, u.Username, "finding.ai_review", id, verdict.Verdict)
	writeJSON(w, http.StatusOK, map[string]any{"finding": updated, "verdict": verdict})
}
