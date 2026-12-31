package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"vulnera/internal/model"
)

const automationSchema = `
CREATE TABLE IF NOT EXISTS schedules (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  name TEXT,
  interval_minutes INTEGER NOT NULL,
  types TEXT,
  ai INTEGER DEFAULT 0,
  use_tools INTEGER DEFAULT 0,
  enabled INTEGER DEFAULT 1,
  last_run_at TEXT,
  next_run_at TEXT,
  last_scan_id TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_schedules_project ON schedules(project_id);
CREATE INDEX IF NOT EXISTS idx_schedules_next ON schedules(enabled, next_run_at);
CREATE TABLE IF NOT EXISTS webhooks (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  url TEXT,
  secret TEXT,
  chat_id TEXT,
  events TEXT,
  enabled INTEGER DEFAULT 1,
  last_status TEXT,
  last_sent_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id TEXT PRIMARY KEY,
  webhook_id TEXT NOT NULL,
  event TEXT,
  status TEXT,
  error TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries ON webhook_deliveries(webhook_id, created_at);
`

func (s *Store) ensureAutomationSchema() error {
	_, err := s.db.Exec(automationSchema)
	return err
}

// AISpendThisMonth returns the sum of recorded AI costs since the first day of
// the current UTC month. It powers the monthly AI budget cap.
func (s *Store) AISpendThisMonth() float64 {
	now := time.Now().UTC()
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	var total sql.NullFloat64
	_ = s.db.QueryRow(`SELECT COALESCE(SUM(cost_usd),0) FROM ai_audits WHERE timestamp >= ?`, ts(start)).Scan(&total)
	if total.Valid {
		return total.Float64
	}
	return 0
}

func scanSchedule(sc interface{ Scan(...any) error }) (*model.Schedule, error) {
	var s model.Schedule
	var types, lastRun, nextRun sql.NullString
	var created, updated string
	var ai, tools, enabled int
	if err := sc.Scan(&s.ID, &s.ProjectID, &s.Name, &s.IntervalMinutes, &types, &ai, &tools, &enabled, &lastRun, &nextRun, &s.LastScanID, &created, &updated); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(types.String), &s.Types)
	s.AI = ai != 0
	s.UseTools = tools != 0
	s.Enabled = enabled != 0
	s.LastRunAt = parseTSNull(lastRun)
	s.NextRunAt = parseTSNull(nextRun)
	s.CreatedAt = parseTS(created)
	s.UpdatedAt = parseTS(updated)
	return &s, nil
}

const scheduleCols = `id, project_id, COALESCE(name,''), interval_minutes, COALESCE(types,'[]'), ai, use_tools, enabled, last_run_at, next_run_at, COALESCE(last_scan_id,''), created_at, updated_at`

func (s *Store) SaveSchedule(sch *model.Schedule) error {
	if sch.ID == "" {
		sch.ID = model.NewShortID("sch")
	}
	now := model.Now()
	if sch.CreatedAt.IsZero() {
		sch.CreatedAt = now
	}
	sch.UpdatedAt = now
	if len(sch.Types) == 0 {
		sch.Types = []string{"sast", "secrets", "sca", "iac"}
	}
	types, _ := json.Marshal(sch.Types)
	ai, tools, enabled := 0, 0, 0
	if sch.AI {
		ai = 1
	}
	if sch.UseTools {
		tools = 1
	}
	if sch.Enabled {
		enabled = 1
	}
	_, err := s.db.Exec(`INSERT INTO schedules(id,project_id,name,interval_minutes,types,ai,use_tools,enabled,last_run_at,next_run_at,last_scan_id,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET project_id=excluded.project_id, name=excluded.name, interval_minutes=excluded.interval_minutes, types=excluded.types, ai=excluded.ai, use_tools=excluded.use_tools, enabled=excluded.enabled, last_run_at=excluded.last_run_at, next_run_at=excluded.next_run_at, last_scan_id=excluded.last_scan_id, updated_at=excluded.updated_at`,
		sch.ID, sch.ProjectID, sch.Name, sch.IntervalMinutes, string(types), ai, tools, enabled, tsPtr(sch.LastRunAt), tsPtr(sch.NextRunAt), sch.LastScanID, ts(sch.CreatedAt), ts(sch.UpdatedAt))
	return err
}

func (s *Store) GetSchedule(id string) (*model.Schedule, error) {
	return scanSchedule(s.db.QueryRow(`SELECT `+scheduleCols+` FROM schedules WHERE id=?`, id))
}

func (s *Store) ListSchedules(projectID string) ([]model.Schedule, error) {
	q := `SELECT ` + scheduleCols + ` FROM schedules`
	var args []any
	if projectID != "" {
		q += ` WHERE project_id=?`
		args = append(args, projectID)
	}
	q += ` ORDER BY created_at DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Schedule
	for rows.Next() {
		sc, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *sc)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSchedule(id string) error {
	_, err := s.db.Exec(`DELETE FROM schedules WHERE id=?`, id)
	return err
}

// DueSchedules returns enabled schedules whose next run time has passed.
func (s *Store) DueSchedules(now time.Time) ([]model.Schedule, error) {
	rows, err := s.db.Query(`SELECT `+scheduleCols+` FROM schedules WHERE enabled=1 AND (next_run_at IS NULL OR next_run_at='' OR next_run_at<=?)`, ts(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Schedule
	for rows.Next() {
		sc, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *sc)
	}
	return out, rows.Err()
}

const webhookCols = `id, name, type, COALESCE(url,''), COALESCE(secret,''), COALESCE(chat_id,''), COALESCE(events,'[]'), enabled, COALESCE(last_status,''), last_sent_at, created_at, updated_at`

func scanWebhook(sc interface{ Scan(...any) error }, withSecret bool) (*model.Webhook, error) {
	var w model.Webhook
	var events, lastSent sql.NullString
	var created, updated string
	var enabled int
	if err := sc.Scan(&w.ID, &w.Name, &w.Type, &w.URL, &w.Secret, &w.ChatID, &events, &enabled, &w.LastStatus, &lastSent, &created, &updated); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(events.String), &w.Events)
	w.SecretSet = w.Secret != ""
	if !withSecret {
		w.Secret = ""
	}
	w.Enabled = enabled != 0
	w.LastSentAt = parseTSNull(lastSent)
	w.CreatedAt = parseTS(created)
	w.UpdatedAt = parseTS(updated)
	return &w, nil
}

func (s *Store) SaveWebhook(w *model.Webhook) error {
	if w.ID == "" {
		w.ID = model.NewShortID("whk")
	}
	now := model.Now()
	if w.CreatedAt.IsZero() {
		w.CreatedAt = now
	}
	w.UpdatedAt = now
	if len(w.Events) == 0 {
		w.Events = []string{"scan.completed", "finding.new_high"}
	}
	events, _ := json.Marshal(w.Events)
	enabled := 0
	if w.Enabled {
		enabled = 1
	}
	// Empty secret keeps the stored one on update; "-" clears it.
	secret := w.Secret
	if secret == "-" {
		secret = ""
	} else if secret == "" {
		var existing sql.NullString
		_ = s.db.QueryRow(`SELECT secret FROM webhooks WHERE id=?`, w.ID).Scan(&existing)
		secret = nullStr(existing)
	}
	_, err := s.db.Exec(`INSERT INTO webhooks(id,name,type,url,secret,chat_id,events,enabled,last_status,last_sent_at,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, type=excluded.type, url=excluded.url, secret=excluded.secret, chat_id=excluded.chat_id, events=excluded.events, enabled=excluded.enabled, last_status=excluded.last_status, last_sent_at=excluded.last_sent_at, updated_at=excluded.updated_at`,
		w.ID, w.Name, w.Type, w.URL, secret, w.ChatID, string(events), enabled, w.LastStatus, tsPtr(w.LastSentAt), ts(w.CreatedAt), ts(w.UpdatedAt))
	return err
}

// ListWebhooks returns webhooks with secrets blanked for API display.
func (s *Store) ListWebhooks(includeDisabled bool) ([]model.Webhook, error) {
	q := `SELECT ` + webhookCols + ` FROM webhooks`
	if !includeDisabled {
		q += ` WHERE enabled=1`
	}
	q += ` ORDER BY created_at DESC`
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Webhook
	for rows.Next() {
		w, err := scanWebhook(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, *w)
	}
	return out, rows.Err()
}

// GetWebhook returns the webhook including its secret for delivery use.
func (s *Store) GetWebhook(id string) (*model.Webhook, error) {
	return scanWebhook(s.db.QueryRow(`SELECT `+webhookCols+` FROM webhooks WHERE id=?`, id), true)
}

func (s *Store) DeleteWebhook(id string) error {
	if _, err := s.db.Exec(`DELETE FROM webhook_deliveries WHERE webhook_id=?`, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM webhooks WHERE id=?`, id)
	return err
}

func (s *Store) RecordWebhookResult(id, event, status, errText string, when time.Time) {
	_, _ = s.db.Exec(`UPDATE webhooks SET last_status=?, last_sent_at=?, updated_at=? WHERE id=?`, status, ts(when), ts(when), id)
	_, _ = s.db.Exec(`INSERT INTO webhook_deliveries(id, webhook_id, event, status, error, created_at) VALUES(?,?,?,?,?,?)`,
		fmt.Sprintf("dlv_%d_%s", when.UnixNano(), id), id, event, status, errText, ts(when))
}

func (s *Store) ListWebhookDeliveries(webhookID string, limit int) ([]map[string]any, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := `SELECT id, webhook_id, COALESCE(event,''), COALESCE(status,''), COALESCE(error,''), created_at FROM webhook_deliveries`
	var args []any
	if webhookID != "" {
		q += ` WHERE webhook_id=?`
		args = append(args, webhookID)
	}
	q += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, wid, event, status, errText, created string
		if err := rows.Scan(&id, &wid, &event, &status, &errText, &created); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"id": id, "webhook_id": wid, "event": event, "status": status, "error": errText, "created_at": created})
	}
	return out, rows.Err()
}
