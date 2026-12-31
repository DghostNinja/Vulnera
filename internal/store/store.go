package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"vulnera/internal/model"
)

type Store struct {
	db   *sql.DB
	Path string
}

const schemaV1 = `
CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT,
  path TEXT,
  repo_url TEXT,
  source_type TEXT DEFAULT '',
  source_ref TEXT DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS project_members (
  project_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  PRIMARY KEY (project_id, user_id)
);
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  types TEXT,
  target TEXT,
  path TEXT,
  status TEXT NOT NULL,
  stage TEXT,
  progress REAL DEFAULT 0,
  trigger TEXT,
  origin TEXT,
  config TEXT,
  summary TEXT,
  error TEXT,
  started_at TEXT,
  finished_at TEXT,
  duration_ms INTEGER DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id, created_at);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  scan_id TEXT,
  project_id TEXT NOT NULL,
  engine TEXT,
  rule_id TEXT,
  fingerprint TEXT NOT NULL,
  category TEXT,
  title TEXT,
  severity TEXT,
  status TEXT,
  confidence INTEGER,
  file TEXT,
  line INTEGER,
  assignee TEXT,
  payload TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_project_fp ON findings(project_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id, severity, status);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE TABLE IF NOT EXISTS scan_findings (
  scan_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  delta TEXT,
  PRIMARY KEY (scan_id, finding_id)
);
CREATE TABLE IF NOT EXISTS finding_events (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL,
  action TEXT NOT NULL,
  actor TEXT,
  note TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_finding ON finding_events(finding_id, created_at);
CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  scan_id TEXT,
  project_id TEXT,
  kind TEXT,
  format TEXT,
  file TEXT,
  size INTEGER,
  created_by TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  display_name TEXT,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_login_at TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audits (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  actor TEXT,
  action TEXT,
  resource TEXT,
  detail TEXT,
  ip TEXT
);
CREATE INDEX IF NOT EXISTS idx_audits_ts ON audits(timestamp);
CREATE TABLE IF NOT EXISTS ai_audits (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  scan_id TEXT,
  provider TEXT,
  model TEXT,
  task TEXT,
  prompt_tokens INTEGER,
  completion_tokens INTEGER,
  cost_usd REAL,
  redactions INTEGER,
  duration_ms INTEGER,
  error TEXT,
  external INTEGER
);
CREATE TABLE IF NOT EXISTS investigations (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL,
  project_id TEXT,
  status TEXT,
  payload TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inv_scan ON investigations(scan_id);
CREATE TABLE IF NOT EXISTS benchmarks (
  id TEXT PRIMARY KEY,
  created_at TEXT NOT NULL,
  version TEXT,
  suite TEXT,
  metrics TEXT,
  baseline_id TEXT,
  regression INTEGER,
  payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
`

func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dataDir, "vulnera.db")
	dsn := fmt.Sprintf("file:%s?_journal_mode=WAL&_busy_timeout=15000&_foreign_keys=on&_synchronous=NORMAL&_txlock=immediate", path)
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, err
	}
	// Small pool for concurrent readers; write transactions start IMMEDIATE
	// (_txlock=immediate) so concurrent scan workers wait on busy_timeout
	// instead of failing with SQLITE_BUSY during lock upgrades.
	db.SetMaxOpenConns(4)
	if _, err := db.Exec(schemaV1); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	s := &Store{db: db, Path: path}
	if err := s.ensureExtraSchema(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate extra: %w", err)
	}
	if err := s.ensureAutomationSchema(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate automation: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) DB() *sql.DB { return s.db }

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func tsPtr(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return ts(*t)
}

func parseTS(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

func parseTSNull(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	t := parseTS(ns.String)
	if t.IsZero() {
		return nil
	}
	return &t
}

func nullStr(ns sql.NullString) string {
	if ns.Valid {
		return ns.String
	}
	return ""
}

// ---------- projects ----------

func (s *Store) CreateProject(p *model.Project) error {
	now := model.Now()
	if p.ID == "" {
		p.ID = model.NewShortID("prj")
	}
	p.CreatedAt, p.UpdatedAt = now, now
	_, err := s.db.Exec(`INSERT INTO projects(id,name,description,path,repo_url,source_type,source_ref,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Name, p.Description, p.Path, p.RepoURL, p.SourceType, p.SourceRef, ts(p.CreatedAt), ts(p.UpdatedAt))
	return err
}

func (s *Store) UpdateProject(p *model.Project) error {
	p.UpdatedAt = model.Now()
	_, err := s.db.Exec(`UPDATE projects SET name=?,description=?,path=?,repo_url=?,source_type=?,source_ref=?,updated_at=? WHERE id=?`,
		p.Name, p.Description, p.Path, p.RepoURL, p.SourceType, p.SourceRef, ts(p.UpdatedAt), p.ID)
	return err
}

func (s *Store) GetProject(id string) (*model.Project, error) {
	row := s.db.QueryRow(`SELECT id,name,COALESCE(description,''),COALESCE(path,''),COALESCE(repo_url,''),COALESCE(source_type,''),COALESCE(source_ref,''),created_at,updated_at FROM projects WHERE id=? OR name=?`, id, id)
	var p model.Project
	var ca, ua string
	if err := row.Scan(&p.ID, &p.Name, &p.Description, &p.Path, &p.RepoURL, &p.SourceType, &p.SourceRef, &ca, &ua); err != nil {
		return nil, err
	}
	p.CreatedAt, p.UpdatedAt = parseTS(ca), parseTS(ua)
	s.enrichProject(&p)
	return &p, nil
}

func (s *Store) FindOrCreateProject(name, path string) (*model.Project, error) {
	if p, err := s.GetProject(name); err == nil {
		if path != "" && p.Path != path {
			p.Path = path
			_ = s.UpdateProject(p)
		}
		return p, nil
	}
	p := &model.Project{Name: name, Path: path}
	if path != "" {
		p.Name = name
	}
	if err := s.CreateProject(p); err != nil {
		return nil, err
	}
	return p, nil
}

func (s *Store) ListProjects() ([]model.Project, error) {
	rows, err := s.db.Query(`SELECT id,name,COALESCE(description,''),COALESCE(path,''),COALESCE(repo_url,''),COALESCE(source_type,''),COALESCE(source_ref,''),created_at,updated_at FROM projects ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Project
	for rows.Next() {
		var p model.Project
		var ca, ua string
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Path, &p.RepoURL, &p.SourceType, &p.SourceRef, &ca, &ua); err != nil {
			return nil, err
		}
		p.CreatedAt, p.UpdatedAt = parseTS(ca), parseTS(ua)
		out = append(out, p)
	}
	for i := range out {
		s.enrichProject(&out[i])
	}
	return out, nil
}

func (s *Store) enrichProject(p *model.Project) {
	_ = s.db.QueryRow(`SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN status NOT IN ('fixed','rejected') THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN severity='critical' AND status NOT IN ('fixed','rejected') THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN severity='high' AND status NOT IN ('fixed','rejected') THEN 1 ELSE 0 END),0)
		FROM findings WHERE project_id=?`, p.ID).Scan(&p.Findings, &p.OpenFindings, &p.Critical, &p.High)
	var last sql.NullString
	_ = s.db.QueryRow(`SELECT MAX(finished_at) FROM scans WHERE project_id=? AND status='completed'`, p.ID).Scan(&last)
	p.LastScanAt = parseTSNull(last)
	// Risk from the latest completed scan summary when present.
	if last.Valid {
		var cfg sql.NullString
		_ = s.db.QueryRow(`SELECT summary FROM scans WHERE project_id=? AND status='completed' ORDER BY finished_at DESC LIMIT 1`, p.ID).Scan(&cfg)
		if cfg.Valid && cfg.String != "" {
			var sum model.Summary
			if json.Unmarshal([]byte(cfg.String), &sum) == nil {
				p.RiskScore = sum.RiskScore
			}
		}
	}
}

func (s *Store) DeleteProject(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmts := []struct {
		q    string
		args int
	}{
		{`DELETE FROM scan_findings WHERE scan_id IN (SELECT id FROM scans WHERE project_id=?)`, 1},
		{`DELETE FROM finding_events WHERE finding_id IN (SELECT id FROM findings WHERE project_id=?)`, 1},
		{`DELETE FROM chat_messages WHERE session_id IN (SELECT id FROM chat_sessions WHERE project_id=? OR finding_id IN (SELECT id FROM findings WHERE project_id=?))`, 2},
		{`DELETE FROM chat_sessions WHERE project_id=? OR finding_id IN (SELECT id FROM findings WHERE project_id=?)`, 2},
		{`DELETE FROM findings WHERE project_id=?`, 1},
		{`DELETE FROM threat_models WHERE project_id=?`, 1},
		{`DELETE FROM scans WHERE project_id=?`, 1},
		{`DELETE FROM investigations WHERE project_id=?`, 1},
		{`DELETE FROM reports WHERE project_id=?`, 1},
		{`DELETE FROM project_members WHERE project_id=?`, 1},
		{`DELETE FROM schedules WHERE project_id=?`, 1},
		{`DELETE FROM projects WHERE id=?`, 1},
	}
	for _, st := range stmts {
		args := make([]any, st.args)
		for i := range args {
			args[i] = id
		}
		if _, err := tx.Exec(st.q, args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) AddProjectMember(projectID, userID string) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO project_members(project_id,user_id) VALUES(?,?)`, projectID, userID)
	return err
}

func (s *Store) ProjectMembers(projectID string) ([]string, error) {
	rows, err := s.db.Query(`SELECT user_id FROM project_members WHERE project_id=?`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// UserCanAccessProject implements project isolation: admins see everything,
// other roles only see projects they are members of (or that have no members
// restriction yet and are owned implicitly by the creating user).
func (s *Store) UserCanAccessProject(u *model.User, projectID string) bool {
	if u == nil {
		return false
	}
	if u.Role == "admin" {
		return true
	}
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM project_members WHERE project_id=? AND user_id=?`, projectID, u.ID).Scan(&n)
	return n > 0
}

// ---------- scans ----------

func (s *Store) CreateScan(sc *model.Scan) error {
	if sc.ID == "" {
		sc.ID = model.NewShortID("scan")
	}
	if sc.CreatedAt.IsZero() {
		sc.CreatedAt = model.Now()
	}
	types, _ := json.Marshal(sc.Types)
	cfg, _ := json.Marshal(sc.Config)
	_, err := s.db.Exec(`INSERT INTO scans(id,project_id,types,target,path,status,stage,progress,trigger,origin,config,summary,error,started_at,finished_at,duration_ms,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		sc.ID, sc.ProjectID, string(types), sc.Target, sc.Path, sc.Status, sc.Stage, sc.Progress, sc.Trigger, sc.Origin, string(cfg), nil, sc.Error,
		tsPtr(sc.StartedAt), tsPtr(sc.FinishedAt), sc.DurationMS, ts(sc.CreatedAt))
	return err
}

func (s *Store) UpdateScan(sc *model.Scan) error {
	var sum any
	if sc.Summary != nil {
		b, _ := json.Marshal(sc.Summary)
		sum = string(b)
	}
	cfg, _ := json.Marshal(sc.Config)
	_, err := s.db.Exec(`UPDATE scans SET status=?,stage=?,progress=?,config=?,summary=?,error=?,started_at=?,finished_at=?,duration_ms=?,target=?,path=?,types=? WHERE id=?`,
		sc.Status, sc.Stage, sc.Progress, string(cfg), sum, sc.Error, tsPtr(sc.StartedAt), tsPtr(sc.FinishedAt), sc.DurationMS, sc.Target, sc.Path,
		mustJSON(sc.Types), sc.ID)
	return err
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

const scanCols = `id,project_id,types,COALESCE(target,''),COALESCE(path,''),status,COALESCE(stage,''),progress,COALESCE(trigger,''),COALESCE(origin,''),COALESCE(config,''),COALESCE(summary,''),COALESCE(error,''),started_at,finished_at,duration_ms,created_at`

func decodeScan(scanner interface{ Scan(...any) error }) (*model.Scan, error) {
	var sc model.Scan
	var types, cfg, summary, started, finished sql.NullString
	var created string
	err := scanner.Scan(&sc.ID, &sc.ProjectID, &types, &sc.Target, &sc.Path, &sc.Status, &sc.Stage, &sc.Progress, &sc.Trigger, &sc.Origin, &cfg, &summary, &sc.Error, &started, &finished, &sc.DurationMS, &created)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(nullStr(types)), &sc.Types)
	_ = json.Unmarshal([]byte(nullStr(cfg)), &sc.Config)
	if summary.Valid && summary.String != "" {
		var sm model.Summary
		if json.Unmarshal([]byte(summary.String), &sm) == nil {
			sc.Summary = &sm
		}
	}
	sc.StartedAt = parseTSNull(started)
	sc.FinishedAt = parseTSNull(finished)
	sc.CreatedAt = parseTS(created)
	return &sc, nil
}

func (s *Store) GetScan(id string) (*model.Scan, error) {
	row := s.db.QueryRow(`SELECT `+scanCols+` FROM scans WHERE id=?`, id)
	return decodeScan(row)
}

func (s *Store) ListScans(projectID string, limit int) ([]model.Scan, error) {
	if limit <= 0 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if projectID != "" {
		rows, err = s.db.Query(`SELECT `+scanCols+` FROM scans WHERE project_id=? ORDER BY created_at DESC LIMIT ?`, projectID, limit)
	} else {
		rows, err = s.db.Query(`SELECT `+scanCols+` FROM scans ORDER BY created_at DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Scan
	for rows.Next() {
		sc, err := decodeScan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *sc)
	}
	return out, nil
}

// MarkStaleScans flips scans left in running/queued state (process crash) to
// interrupted so the UI does not show phantom progress.
func (s *Store) MarkStaleScans() error {
	_, err := s.db.Exec(`UPDATE scans SET status='interrupted', error=COALESCE(error,'process exited before scan finished') WHERE status IN ('running','queued')`)
	return err
}

// ClearScanFindings removes the finding links for a scan before it is
// continued, so a resumed scan does not keep stale findings from an older run.
func (s *Store) ClearScanFindings(scanID string) error {
	_, err := s.db.Exec(`DELETE FROM scan_findings WHERE scan_id=?`, scanID)
	return err
}

func (s *Store) ScanFindings(scanID string) ([]model.Finding, error) {
	rows, err := s.db.Query(`SELECT f.payload FROM scan_findings sf JOIN findings f ON f.id=sf.finding_id WHERE sf.scan_id=?`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Finding
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var f model.Finding
		if err := json.Unmarshal([]byte(payload), &f); err != nil {
			continue
		}
		out = append(out, f)
	}
	return out, nil
}

// ---------- generic helpers ----------

func (s *Store) GetSetting(key string) (string, bool) {
	var v string
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v); err != nil {
		return "", false
	}
	return v, true
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func IsNotFound(err error) bool { return errors.Is(err, sql.ErrNoRows) }

func (s *Store) DeleteScan(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM scan_findings WHERE scan_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM investigations WHERE scan_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM reports WHERE scan_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM scans WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func sanitizeLike(q string) string {
	return "%" + strings.ReplaceAll(strings.ReplaceAll(q, "%", ""), "_", "") + "%"
}
