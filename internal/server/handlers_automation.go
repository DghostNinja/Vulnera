package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"vulnera/internal/model"
	"vulnera/internal/notify"
	"vulnera/internal/prscan"
)

// ---------------- schedules ----------------

func (s *Server) handleListSchedules(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	projectID := r.URL.Query().Get("project_id")
	list, err := s.store.ListSchedules(projectID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := []model.Schedule{}
	for _, sch := range list {
		if u.Role == "admin" || s.canAccessProject(u, sch.ProjectID) {
			out = append(out, sch)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedules": out})
}

func (s *Server) handleSaveSchedule(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	var req struct {
		ID              string   `json:"id"`
		ProjectID       string   `json:"project_id"`
		Name            string   `json:"name"`
		IntervalMinutes int      `json:"interval_minutes"`
		Types           []string `json:"types"`
		AI              bool     `json:"ai"`
		UseTools        bool     `json:"use_tools"`
		Enabled         *bool    `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	id := r.PathValue("id")
	if id == "" {
		id = req.ID
	}
	var sch *model.Schedule
	if id != "" {
		if existing, err := s.store.GetSchedule(id); err == nil {
			sch = existing
		}
	}
	if sch != nil {
		if !s.canAccessProject(u, sch.ProjectID) {
			writeError(w, http.StatusForbidden, "project access denied")
			return
		}
		if p := strings.TrimSpace(req.ProjectID); p != "" && p != sch.ProjectID {
			writeError(w, http.StatusBadRequest, "schedule project cannot be changed")
			return
		}
	}
	if sch == nil {
		if strings.TrimSpace(req.ProjectID) == "" {
			writeError(w, http.StatusBadRequest, "project_id is required")
			return
		}
		proj, err := s.store.GetProject(req.ProjectID)
		if err != nil {
			writeError(w, http.StatusNotFound, "project not found")
			return
		}
		if !s.canAccessProject(u, proj.ID) {
			writeError(w, http.StatusForbidden, "project access denied")
			return
		}
		sch = &model.Schedule{ProjectID: proj.ID, Enabled: true, IntervalMinutes: 1440}
	}
	if req.Name != "" {
		sch.Name = req.Name
	}
	if req.IntervalMinutes > 0 {
		if req.IntervalMinutes < 5 {
			writeError(w, http.StatusBadRequest, "interval_minutes must be at least 5")
			return
		}
		sch.IntervalMinutes = req.IntervalMinutes
	}
	if len(req.Types) > 0 {
		sch.Types = model.NormalizeScanTypes(req.Types)
	}
	if req.AI {
		sch.AI = true
	}
	if req.UseTools {
		sch.UseTools = true
	}
	if req.Enabled != nil {
		sch.Enabled = *req.Enabled
	}
	if sch.Name == "" {
		sch.Name = "Scheduled scan"
	}
	if sch.Enabled {
		next := model.Now().Add(time.Duration(sch.IntervalMinutes) * time.Minute)
		sch.NextRunAt = &next
	} else {
		sch.NextRunAt = nil
	}
	if err := s.store.SaveSchedule(sch); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "schedule.save", sch.ID, fmt.Sprintf("project=%s every %d min", sch.ProjectID, sch.IntervalMinutes))
	writeJSON(w, http.StatusOK, sch)
}

func (s *Server) handleDeleteSchedule(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return
	}
	id := r.PathValue("id")
	sch, err := s.store.GetSchedule(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "schedule not found")
		return
	}
	if !s.canAccessProject(u, sch.ProjectID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return
	}
	if err := s.store.DeleteSchedule(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "schedule.delete", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---------------- webhooks ----------------

func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireRoles(w, r, "admin"); !ok {
		return
	}
	list, err := s.store.ListWebhooks(true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []model.Webhook{}
	}
	deliv, _ := s.store.ListWebhookDeliveries("", 25)
	writeJSON(w, http.StatusOK, map[string]any{"webhooks": list, "deliveries": deliv})
}

func (s *Server) handleSaveWebhook(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	var req struct {
		ID      string   `json:"id"`
		Name    string   `json:"name"`
		Type    string   `json:"type"`
		URL     string   `json:"url"`
		Secret  string   `json:"secret"`
		ChatID  string   `json:"chat_id"`
		Events  []string `json:"events"`
		Enabled *bool    `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	id := r.PathValue("id")
	if id == "" {
		id = req.ID
	}
	var wh *model.Webhook
	if id != "" {
		if existing, err := s.store.GetWebhook(id); err == nil {
			wh = existing
		}
	}
	if wh == nil {
		wh = &model.Webhook{Enabled: true}
	}
	if strings.TrimSpace(req.Name) != "" {
		wh.Name = strings.TrimSpace(req.Name)
	}
	if req.Type != "" {
		if !notify.ValidateType(req.Type) {
			writeError(w, http.StatusBadRequest, "unsupported webhook type (generic, slack, discord, telegram, email)")
			return
		}
		wh.Type = strings.ToLower(strings.TrimSpace(req.Type))
	}
	if wh.Type == "" {
		wh.Type = "generic"
	}
	if req.URL != "" {
		wh.URL = strings.TrimSpace(req.URL)
	}
	if req.Secret != "" {
		wh.Secret = req.Secret
	}
	if req.ChatID != "" {
		wh.ChatID = strings.TrimSpace(req.ChatID)
	}
	if len(req.Events) > 0 {
		wh.Events = req.Events
	}
	if req.Enabled != nil {
		wh.Enabled = *req.Enabled
	}
	if wh.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if wh.URL == "" {
		writeError(w, http.StatusBadRequest, "url is required")
		return
	}
	if len(wh.Events) == 0 {
		wh.Events = []string{notify.EventScanCompleted, notify.EventNewHigh}
	}
	if err := s.store.SaveWebhook(wh); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Never echo the secret back.
	wh.Secret = ""
	wh.SecretSet = true
	s.audit(r, u.Username, "webhook.save", wh.ID, wh.Name+" ("+wh.Type+")")
	writeJSON(w, http.StatusOK, wh)
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	id := r.PathValue("id")
	if err := s.store.DeleteWebhook(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, u.Username, "webhook.delete", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoles(w, r, "admin")
	if !ok {
		return
	}
	id := r.PathValue("id")
	wh, err := s.store.GetWebhook(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "webhook not found")
		return
	}
	msg := notify.Message{
		Event: "webhook.test",
		Title: "Vulnera test alert",
		Text:  "This is a test notification from Vulnera AppSec Platform. If you can read this, the channel works.",
		Payload: map[string]any{
			"test": true, "time": model.Now().Format(time.RFC3339),
		},
	}
	status, sendErr := notify.Send(wh, msg)
	now := model.Now()
	errText := ""
	if sendErr != nil {
		errText = sendErr.Error()
	}
	s.store.RecordWebhookResult(wh.ID, msg.Event, status, errText, now)
	s.audit(r, u.Username, "webhook.test", wh.ID, status)
	if sendErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "status": status, "error": sendErr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": status})
}

func (s *Server) handleListWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireRoles(w, r, "admin"); !ok {
		return
	}
	list, err := s.store.ListWebhookDeliveries(r.URL.Query().Get("webhook_id"), 100)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deliveries": list})
}

// ---------------- alert dispatch ----------------

// dispatchAlerts sends scan completion and new high-severity alerts.
func (s *Server) dispatchAlerts(scanID string) {
	sc, err := s.store.GetScan(scanID)
	if err != nil || sc.Status != "completed" {
		return
	}
	hooks, err := s.store.ListWebhooks(false)
	if err != nil || len(hooks) == 0 {
		return
	}
	findings, _ := s.store.ScanFindings(scanID)
	now := model.Now()
	var newHigh []model.Finding
	openCrit, openHigh, openTotal := 0, 0, 0
	for _, f := range findings {
		if f.Status == model.StatusRejected || f.Status == model.StatusFixed {
			continue
		}
		openTotal++
		if f.ActiveWaiver(now) {
			continue
		}
		switch f.Severity {
		case model.SeverityCritical:
			openCrit++
		case model.SeverityHigh:
			openHigh++
		}
		if (f.Severity == model.SeverityCritical || f.Severity == model.SeverityHigh) && (f.BaselineDelta == "new" || f.BaselineDelta == "regressed") {
			newHigh = append(newHigh, f)
		}
	}
	if len(newHigh) > 15 {
		newHigh = newHigh[:15]
	}
	projectName := sc.ProjectID
	if p, perr := s.store.GetProject(sc.ProjectID); perr == nil && p != nil {
		projectName = p.Name
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Project %s: %d open findings (%d critical, %d high, %d new high/critical since baseline).\n", projectName, openTotal, openCrit, openHigh, len(newHigh))
	for _, f := range newHigh {
		loc := f.Location.File
		if f.Location.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Location.Line)
		}
		fmt.Fprintf(&sb, "- [%s] %s (%s) %s\n", strings.ToUpper(f.Severity), f.Title, loc, f.RuleID)
	}
	scanPayload := map[string]any{
		"scan_id": sc.ID, "project_id": sc.ProjectID, "project": projectName,
		"status": sc.Status, "open": openTotal, "critical": openCrit, "high": openHigh,
		"new_high_or_critical": len(newHigh),
		"summary":              sc.Summary,
	}
	scanMsg := notify.Message{
		Event:   notify.EventScanCompleted,
		Title:   "Vulnera scan completed: " + projectName,
		Text:    sb.String(),
		Payload: scanPayload,
	}
	var highText strings.Builder
	if len(newHigh) > 0 {
		fmt.Fprintf(&highText, "Project %s has %d new high or critical finding(s):\n", projectName, len(newHigh))
		var items []map[string]any
		for _, f := range newHigh {
			loc := f.Location.File
			if f.Location.Line > 0 {
				loc = fmt.Sprintf("%s:%d", loc, f.Location.Line)
			}
			fmt.Fprintf(&highText, "- [%s] %s (%s)\n", strings.ToUpper(f.Severity), f.Title, loc)
			items = append(items, map[string]any{
				"id": f.ID, "severity": f.Severity, "title": f.Title, "rule_id": f.RuleID,
				"file": f.Location.File, "line": f.Location.Line, "status": f.Status,
			})
		}
		highMsg := notify.Message{
			Event:   notify.EventNewHigh,
			Title:   fmt.Sprintf("Vulnera: %d new high/critical finding(s) in %s", len(newHigh), projectName),
			Text:    highText.String(),
			Payload: map[string]any{"scan_id": sc.ID, "project": projectName, "findings": items},
		}
		for _, wh := range hooks {
			if !notify.EventWanted(&wh, notify.EventNewHigh) {
				continue
			}
			s.sendWebhookAsync(wh.ID, highMsg)
		}
	}
	for _, wh := range hooks {
		if !notify.EventWanted(&wh, notify.EventScanCompleted) {
			continue
		}
		s.sendWebhookAsync(wh.ID, scanMsg)
	}
}

// sendWebhookAsync delivers one alert in the background and records the result.
func (s *Server) sendWebhookAsync(webhookID string, msg notify.Message) {
	go func() {
		wh, err := s.store.GetWebhook(webhookID)
		if err != nil || !wh.Enabled {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		status, sendErr := notify.Send(wh, msg)
		errText := ""
		if sendErr != nil {
			errText = sendErr.Error()
		}
		_ = ctx
		s.store.RecordWebhookResult(wh.ID, msg.Event, status, errText, model.Now())
	}()
}

// ---------------- scheduler ----------------

func (s *Server) startScheduler() {
	s.schedStop = make(chan struct{})
	go func() {
		timer := time.NewTimer(8 * time.Second)
		defer timer.Stop()
		select {
		case <-s.schedStop:
			return
		case <-timer.C:
		}
		s.runDueSchedules()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.schedStop:
				return
			case <-ticker.C:
				s.runDueSchedules()
			}
		}
	}()
}

// runDueSchedules creates and queues scans for schedules whose next_run_at has
// passed.
func (s *Server) runDueSchedules() {
	now := model.Now()
	due, err := s.store.DueSchedules(now)
	if err != nil {
		return
	}
	for _, sch := range due {
		project, perr := s.store.GetProject(sch.ProjectID)
		if perr != nil || project == nil {
			// Project gone: disable the schedule instead of looping forever.
			sch.Enabled = false
			sch.NextRunAt = nil
			_ = s.store.SaveSchedule(&sch)
			continue
		}
		if s.store.ProjectExists(sch.ProjectID) == false {
			continue
		}
		cfg := model.ScanConfig{
			Types: sch.Types, Path: project.Path, AI: sch.AI, UseTools: sch.UseTools,
		}
		if srv := s.config(); srv != nil {
			cfg.UseTools = cfg.UseTools || srv.Scan.UseTools
			cfg.MaxFileBytes = srv.Scan.MaxFileBytes
			cfg.Concurrency = srv.Scan.Concurrency
			cfg.MaxRequests = srv.Scan.MaxRequests
			cfg.TimeoutSec = srv.Scan.TimeoutSec
			cfg.Intensity = srv.Scan.Intensity
			cfg.Excludes = srv.Scan.Excludes
		}
		sc := &model.Scan{
			ProjectID: project.ID, Types: cfg.Types, Path: cfg.Path,
			Status: "queued", Stage: "queued", Trigger: "schedule", Origin: sch.Name,
			Config: cfg, CreatedAt: now,
		}
		if err := s.store.CreateScan(sc); err != nil {
			continue
		}
		s.jobs.enqueue(sc.ID)
		sch.LastRunAt = &now
		sch.LastScanID = sc.ID
		next := now.Add(time.Duration(sch.IntervalMinutes) * time.Minute)
		sch.NextRunAt = &next
		_ = s.store.SaveSchedule(&sch)
	}
}

// ---------------- finding workflow: SLA, waiver, issue, proof replay ----------------

func (s *Server) loadFindingForWorkflow(w http.ResponseWriter, r *http.Request) (*model.Finding, *model.User, bool) {
	u, ok := s.requireRoles(w, r, "admin", "analyst")
	if !ok {
		return nil, nil, false
	}
	f, err := s.store.GetFinding(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "finding not found")
		return nil, nil, false
	}
	if !s.canAccessProject(u, f.ProjectID) {
		writeError(w, http.StatusForbidden, "project access denied")
		return nil, nil, false
	}
	return f, u, true
}

var dateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

func parseDatePtr(raw string) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if dateRe.MatchString(raw) {
		t, err := time.Parse("2006-01-02", raw)
		if err != nil {
			return nil, err
		}
		return &t, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil, fmt.Errorf("invalid date %q (use YYYY-MM-DD)", raw)
	}
	return &t, nil
}

func (s *Server) handleFindingWorkflow(w http.ResponseWriter, r *http.Request) {
	f, u, ok := s.loadFindingForWorkflow(w, r)
	if !ok {
		return
	}
	var req struct {
		DueDate      *string `json:"due_date"`
		WaiverUntil  *string `json:"waiver_until"`
		WaiverReason *string `json:"waiver_reason"`
		ClearWaiver  bool    `json:"clear_waiver"`
	}
	if err := decodeJSONOptional(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if r.Method == http.MethodDelete || (strings.HasSuffix(r.URL.Path, "/waiver") && req.WaiverUntil == nil && !req.ClearWaiver) {
		if r.Method == http.MethodDelete || (req.DueDate == nil && req.WaiverUntil == nil && req.WaiverReason == nil) {
			req.ClearWaiver = true
		}
	}
	changed := false
	if req.DueDate != nil {
		due, err := parseDatePtr(*req.DueDate)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		f.DueDate = due
		changed = true
	}
	if req.ClearWaiver {
		f.Waiver = nil
		changed = true
	}
	if req.WaiverUntil != nil {
		untilRaw := strings.TrimSpace(*req.WaiverUntil)
		if untilRaw == "" {
			f.Waiver = nil
			changed = true
		} else {
			until, err := parseDatePtr(untilRaw)
			if err != nil || until == nil {
				writeError(w, http.StatusBadRequest, "invalid waiver_until")
				return
			}
			if !until.After(model.Now()) {
				writeError(w, http.StatusBadRequest, "waiver_until must be in the future")
				return
			}
			reason := ""
			if req.WaiverReason != nil {
				reason = strings.TrimSpace(*req.WaiverReason)
			} else if f.Waiver != nil {
				reason = f.Waiver.Reason
			}
			if reason == "" {
				writeError(w, http.StatusBadRequest, "waiver_reason is required")
				return
			}
			f.Waiver = &model.Waiver{Reason: reason, Until: *until, AcceptedBy: u.Username, AcceptedAt: model.Now()}
			changed = true
		}
	}
	if !changed {
		writeError(w, http.StatusBadRequest, "nothing to update: provide due_date, waiver_until, waiver_reason or clear_waiver")
		return
	}
	f.UpdatedAt = model.Now()
	if err := s.store.SaveFinding(f); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	note := "workflow updated"
	if f.Waiver != nil && req.WaiverUntil != nil && !req.ClearWaiver {
		note = fmt.Sprintf("risk accepted until %s: %s", f.Waiver.Until.Format("2006-01-02"), f.Waiver.Reason)
	} else if req.ClearWaiver {
		note = "risk waiver removed"
	} else if req.DueDate != nil {
		if f.DueDate == nil {
			note = "due date cleared"
		} else {
			note = "due date set to " + f.DueDate.Format("2006-01-02")
		}
	}
	_ = s.store.AddFindingEvent(f.ID, "workflow", u.Username, note)
	s.audit(r, u.Username, "finding.workflow", f.ID, note)
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) handleFindingReplayProof(w http.ResponseWriter, r *http.Request) {
	f, u, ok := s.loadFindingForWorkflow(w, r)
	if !ok {
		return
	}
	if f.Proof == nil || !f.Proof.Replayable || f.Proof.URL == "" {
		writeError(w, http.StatusBadRequest, "this finding has no replayable proof (only safe GET proofs can be replayed)")
		return
	}
	if !strings.HasPrefix(f.Proof.URL, "http://") && !strings.HasPrefix(f.Proof.URL, "https://") {
		writeError(w, http.StatusBadRequest, "proof URL is not http(s)")
		return
	}
	start := time.Now()
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, f.Proof.URL, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid proof request: "+err.Error())
		return
	}
	req.Header.Set("User-Agent", "vulnera-proof-replay/1.0")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway, "replay failed: "+err.Error())
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	elapsed := time.Since(start).Milliseconds()
	excerpt := fmt.Sprintf("status: %d\n%s", resp.StatusCode, strings.TrimSpace(string(body)))
	if len(excerpt) > 900 {
		excerpt = excerpt[:900] + "\n... (truncated)"
	}
	reproduced := resp.StatusCode > 0 && (f.Proof.StatusCode == 0 || resp.StatusCode == f.Proof.StatusCode)
	f.Proof.StatusCode = resp.StatusCode
	f.Proof.DurationMS = elapsed
	f.Proof.ResponseExcerpt = excerpt
	f.Proof.Reproduced = reproduced
	f.Proof.CheckedAt = model.Now()
	if f.Verification == nil {
		f.Verification = &model.Verification{Method: "deterministic", VerifiedAt: model.Now(), VerifiedBy: u.Username}
	}
	passed := reproduced
	f.Verification.Checks = append(f.Verification.Checks, model.VerifyCheck{
		Name:   "replay_verified",
		Passed: passed,
		Detail: fmt.Sprintf("replayed %s GET %s -> HTTP %d in %dms", "safe", f.Proof.URL, resp.StatusCode, elapsed),
	})
	f.UpdatedAt = model.Now()
	if err := s.store.SaveFinding(f); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	note := fmt.Sprintf("proof replay: HTTP %d in %dms (reproduced=%t)", resp.StatusCode, elapsed, reproduced)
	_ = s.store.AddFindingEvent(f.ID, "proof.replay", u.Username, note)
	s.audit(r, u.Username, "finding.replay", f.ID, note)
	writeJSON(w, http.StatusOK, map[string]any{"finding": f, "proof": f.Proof, "reproduced": reproduced})
}

// handleFindingIssue creates a GitHub issue for a finding.
func (s *Server) handleFindingIssue(w http.ResponseWriter, r *http.Request) {
	f, u, ok := s.loadFindingForWorkflow(w, r)
	if !ok {
		return
	}
	var req struct {
		Repo string `json:"repo"`
	}
	_ = decodeJSONOptional(r, &req)
	repo := strings.TrimSpace(req.Repo)
	if repo == "" {
		if p, perr := s.store.GetProject(f.ProjectID); perr == nil && p != nil {
			repo = repoFromURL(p.RepoURL)
		}
	}
	if repo == "" {
		writeError(w, http.StatusBadRequest, "repo is required (owner/repo); project has no GitHub URL")
		return
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GITHUB_API_TOKEN")
	}
	if token == "" {
		writeError(w, http.StatusBadRequest, "GitHub token not configured: set GITHUB_TOKEN in the server environment")
		return
	}
	body := buildIssueBody(f)
	payload := map[string]any{
		"title": fmt.Sprintf("[Vulnera][%s] %s", strings.ToUpper(f.Severity), f.Title),
		"body":  body,
	}
	if f.IssueURL != "" {
		writeError(w, http.StatusConflict, "finding already has a linked issue: "+f.IssueURL)
		return
	}
	b, _ := json.Marshal(payload)
	url := fmt.Sprintf("https://api.github.com/repos/%s/issues", repo)
	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, url, strings.NewReader(string(b)))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Accept", "application/vnd.github+json")
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "vulnera/1.0")
	resp, err := (&http.Client{Timeout: 25 * time.Second}).Do(httpReq)
	if err != nil {
		writeError(w, http.StatusBadGateway, "GitHub request failed: "+err.Error())
		return
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("GitHub API returned %d: %s", resp.StatusCode, strings.TrimSpace(string(rb))))
		return
	}
	var out struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	_ = json.Unmarshal(rb, &out)
	if out.HTMLURL == "" {
		writeError(w, http.StatusBadGateway, "GitHub issue created but response could not be parsed")
		return
	}
	f.IssueURL = out.HTMLURL
	f.IssueNumber = out.Number
	f.IssueProvider = "github"
	f.UpdatedAt = model.Now()
	if err := s.store.SaveFinding(f); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	note := fmt.Sprintf("created GitHub issue #%d in %s", out.Number, repo)
	_ = s.store.AddFindingEvent(f.ID, "issue.created", u.Username, note)
	s.audit(r, u.Username, "finding.issue", f.ID, note)
	writeJSON(w, http.StatusOK, map[string]any{"finding": f, "issue_url": out.HTMLURL, "issue_number": out.Number, "repo": repo})
}

func decodeJSONOptional(r *http.Request, out any) error {
	if r.Body == nil {
		return nil
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	err := dec.Decode(out)
	if err == io.EOF {
		return nil
	}
	return err
}

func repoFromURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	raw = strings.TrimSuffix(raw, ".git")
	if i := strings.Index(raw, "github.com"); i >= 0 {
		rest := strings.Trim(raw[i+len("github.com"):], "/:")
		parts := strings.Split(rest, "/")
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
	}
	return ""
}

func buildIssueBody(f *model.Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## %s\n\n", f.Title)
	fmt.Fprintf(&b, "- **Severity:** %s (%s confidence)\n", strings.ToUpper(f.Severity), fmt.Sprint(f.Confidence)+"%")
	fmt.Fprintf(&b, "- **Rule:** `%s` | **Engine:** %s\n", f.RuleID, f.Engine)
	if f.Location.File != "" {
		loc := f.Location.File
		if f.Location.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Location.Line)
		}
		fmt.Fprintf(&b, "- **Location:** `%s`\n", loc)
	}
	if len(f.CWEs) > 0 {
		fmt.Fprintf(&b, "- **CWE:** %s\n", strings.Join(f.CWEs, ", "))
	}
	if f.OWASP != "" {
		fmt.Fprintf(&b, "- **OWASP:** %s\n", f.OWASP)
	}
	if f.DueDate != nil {
		fmt.Fprintf(&b, "- **Remediation due:** %s\n", f.DueDate.Format("2006-01-02"))
	}
	fmt.Fprintf(&b, "- **Vulnera finding:** `%s`\n\n", f.ID)
	if f.Description != "" {
		b.WriteString("### Description\n\n" + f.Description + "\n\n")
	}
	if f.Impact != "" {
		b.WriteString("### Impact\n\n" + f.Impact + "\n\n")
	}
	if f.Code != "" {
		b.WriteString("### Relevant code\n\n```\n" + f.Code + "\n```\n\n")
	}
	if f.Remediation != "" {
		b.WriteString("### Remediation\n\n" + f.Remediation + "\n\n")
	}
	if f.FixExample != "" {
		b.WriteString("### Suggested fix\n\n```\n" + f.FixExample + "\n```\n\n")
	}
	if len(f.Verification.Checks) > 0 {
		b.WriteString("### Verification checks\n\n")
		for _, c := range f.Verification.Checks {
			status := "FAIL"
			if c.Passed {
				status = "PASS"
			}
			fmt.Fprintf(&b, "- `%s` %s: %s\n", status, c.Name, c.Detail)
		}
		b.WriteString("\n")
	}
	b.WriteString("---\nGenerated by Vulnera AppSec Platform.\n")
	return b.String()
}

var _ = prscan.Scope{}
var _ = context.Background
