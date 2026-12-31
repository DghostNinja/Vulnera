package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"vulnera/internal/model"
)

const schemaExtra = `
CREATE TABLE IF NOT EXISTS advisories (
  id TEXT PRIMARY KEY,
  ecosystem TEXT,
  package TEXT,
  aliases TEXT,
  summary TEXT,
  details TEXT,
  severity TEXT,
  affected TEXT,
  fixed_version TEXT,
  published TEXT,
  modified TEXT,
  source TEXT,
  malicious INTEGER DEFAULT 0,
  database_specific TEXT,
  raw TEXT,
  fetched_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_adv_pkg ON advisories(ecosystem, package);
CREATE TABLE IF NOT EXISTS package_cache (
  ecosystem TEXT NOT NULL,
  package TEXT NOT NULL,
  version TEXT NOT NULL,
  advisory_ids TEXT,
  fetched_at TEXT NOT NULL,
  source TEXT,
  PRIMARY KEY (ecosystem, package, version)
);
CREATE TABLE IF NOT EXISTS kev (
  cve_id TEXT PRIMARY KEY,
  vendor TEXT,
  product TEXT,
  name TEXT,
  date_added TEXT,
  required_action TEXT,
  due_date TEXT,
  known_ransomware TEXT,
  fetched_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS intel_sync (
  source TEXT PRIMARY KEY,
  last_sync TEXT,
  last_error TEXT,
  items INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  owner TEXT NOT NULL,
  provider TEXT NOT NULL,
  label TEXT,
  ciphertext TEXT NOT NULL,
  last4 TEXT,
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  disabled INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_api_keys_owner ON api_keys(owner, provider, created_at);
CREATE TABLE IF NOT EXISTS api_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  name TEXT,
  prefix TEXT,
  token_hash TEXT UNIQUE NOT NULL,
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  expires_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(user_id, created_at);
CREATE TABLE IF NOT EXISTS chat_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  title TEXT,
  provider TEXT,
  model TEXT,
  project_id TEXT,
  finding_id TEXT,
  scan_id TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chat_sessions_user ON chat_sessions(user_id, updated_at);
CREATE TABLE IF NOT EXISTS chat_messages (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  role TEXT NOT NULL,
  content TEXT NOT NULL,
  citations TEXT,
  tokens INTEGER DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chat_messages_session ON chat_messages(session_id, created_at);
`

func (s *Store) ensureExtraSchema() error {
	if _, err := s.db.Exec(schemaExtra); err != nil {
		return err
	}
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS threat_models (
  project_id TEXT PRIMARY KEY,
  payload TEXT NOT NULL,
  generated_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
)`); err != nil {
		return err
	}
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS ai_model_evals (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  evaluated_at TEXT NOT NULL,
  payload TEXT NOT NULL
)`); err != nil {
		return err
	}
	for _, stmt := range []string{
		`ALTER TABLE chat_sessions ADD COLUMN scan_id TEXT`,
		`ALTER TABLE ai_audits ADD COLUMN scan_id TEXT`,
		`ALTER TABLE projects ADD COLUMN source_type TEXT DEFAULT ''`,
		`ALTER TABLE projects ADD COLUMN source_ref TEXT DEFAULT ''`,
		`ALTER TABLE scans ADD COLUMN checkpoint TEXT`,
	} {
		if _, err := s.db.Exec(stmt); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return err
			}
		}
	}
	return nil
}

// ---------- advisories ----------

func (s *Store) UpsertAdvisory(a *model.Advisory) error {
	if a.ID == "" {
		return fmt.Errorf("advisory id required")
	}
	aliases, _ := json.Marshal(a.Aliases)
	affected, _ := json.Marshal(a.Affected)
	dbs, _ := json.Marshal(a.DatabaseSpecific)
	fetched := a.FetchedAt
	if fetched == "" {
		fetched = ts(model.Now())
	}
	mal := 0
	if a.Malicious {
		mal = 1
	}
	_, err := s.db.Exec(`INSERT INTO advisories(id,ecosystem,package,aliases,summary,details,severity,affected,fixed_version,published,modified,source,malicious,database_specific,raw,fetched_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET ecosystem=excluded.ecosystem,package=excluded.package,aliases=excluded.aliases,summary=excluded.summary,details=excluded.details,severity=excluded.severity,affected=excluded.affected,fixed_version=excluded.fixed_version,published=excluded.published,modified=excluded.modified,source=excluded.source,malicious=excluded.malicious,database_specific=excluded.database_specific,raw=excluded.raw,fetched_at=excluded.fetched_at`,
		a.ID, a.Ecosystem, a.Package, string(aliases), a.Summary, a.Details, a.Severity, string(affected), a.FixedVersion, a.Published, a.Modified, a.Source, mal, string(dbs), a.Raw, fetched)
	return err
}

func (s *Store) GetAdvisory(id string) (*model.Advisory, error) {
	row := s.db.QueryRow(`SELECT id,COALESCE(ecosystem,''),COALESCE(package,''),COALESCE(aliases,'[]'),COALESCE(summary,''),COALESCE(details,''),COALESCE(severity,''),COALESCE(affected,'[]'),COALESCE(fixed_version,''),COALESCE(published,''),COALESCE(modified,''),COALESCE(source,''),malicious,COALESCE(database_specific,'{}'),COALESCE(raw,''),fetched_at FROM advisories WHERE id=?`, id)
	return scanAdvisory(row)
}

func scanAdvisory(sc interface{ Scan(...any) error }) (*model.Advisory, error) {
	var a model.Advisory
	var aliases, affected, dbs, fetched string
	var mal int
	if err := sc.Scan(&a.ID, &a.Ecosystem, &a.Package, &aliases, &a.Summary, &a.Details, &a.Severity, &affected, &a.FixedVersion, &a.Published, &a.Modified, &a.Source, &mal, &dbs, &a.Raw, &fetched); err != nil {
		return nil, err
	}
	a.Malicious = mal != 0
	a.FetchedAt = fetched
	_ = json.Unmarshal([]byte(aliases), &a.Aliases)
	_ = json.Unmarshal([]byte(affected), &a.Affected)
	_ = json.Unmarshal([]byte(dbs), &a.DatabaseSpecific)
	return &a, nil
}

func (s *Store) AdvisoriesForPackage(ecosystem, pkg string) ([]model.Advisory, error) {
	rows, err := s.db.Query(`SELECT id,COALESCE(ecosystem,''),COALESCE(package,''),COALESCE(aliases,'[]'),COALESCE(summary,''),COALESCE(details,''),COALESCE(severity,''),COALESCE(affected,'[]'),COALESCE(fixed_version,''),COALESCE(published,''),COALESCE(modified,''),COALESCE(source,''),malicious,COALESCE(database_specific,'{}'),COALESCE(raw,''),fetched_at FROM advisories WHERE LOWER(ecosystem)=LOWER(?) AND LOWER(package)=LOWER(?)`, ecosystem, pkg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Advisory
	for rows.Next() {
		a, err := scanAdvisory(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, nil
}

func (s *Store) ListAdvisories(limit int) ([]model.Advisory, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := s.db.Query(`SELECT id,COALESCE(ecosystem,''),COALESCE(package,''),COALESCE(aliases,'[]'),COALESCE(summary,''),COALESCE(details,''),COALESCE(severity,''),COALESCE(affected,'[]'),COALESCE(fixed_version,''),COALESCE(published,''),COALESCE(modified,''),COALESCE(source,''),malicious,COALESCE(database_specific,'{}'),COALESCE(raw,''),fetched_at FROM advisories ORDER BY fetched_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Advisory
	for rows.Next() {
		a, err := scanAdvisory(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, nil
}

func (s *Store) CountAdvisories() int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM advisories`).Scan(&n)
	return n
}

// PackageCache returns cached advisory IDs for a package/version and when it was fetched.
func (s *Store) PackageCache(ecosystem, pkg, version string) ([]string, time.Time, bool) {
	var ids, fetched string
	err := s.db.QueryRow(`SELECT COALESCE(advisory_ids,'[]'),fetched_at FROM package_cache WHERE ecosystem=? AND package=? AND version=?`, ecosystem, pkg, version).Scan(&ids, &fetched)
	if err != nil {
		return nil, time.Time{}, false
	}
	var out []string
	_ = json.Unmarshal([]byte(ids), &out)
	t, _ := time.Parse(time.RFC3339Nano, fetched)
	return out, t, true
}

func (s *Store) SetPackageCache(ecosystem, pkg, version, source string, ids []string) error {
	b, _ := json.Marshal(ids)
	_, err := s.db.Exec(`INSERT INTO package_cache(ecosystem,package,version,advisory_ids,fetched_at,source) VALUES(?,?,?,?,?,?)
		ON CONFLICT(ecosystem,package,version) DO UPDATE SET advisory_ids=excluded.advisory_ids,fetched_at=excluded.fetched_at,source=excluded.source`,
		ecosystem, pkg, version, string(b), ts(model.Now()), source)
	return err
}

// ---------- KEV ----------

func (s *Store) UpsertKEV(e *model.KEVEntry) error {
	if e.CVEID == "" {
		return fmt.Errorf("cve id required")
	}
	if e.FetchedAt == "" {
		e.FetchedAt = ts(model.Now())
	}
	_, err := s.db.Exec(`INSERT INTO kev(cve_id,vendor,product,name,date_added,required_action,due_date,known_ransomware,fetched_at)
		VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(cve_id) DO UPDATE SET vendor=excluded.vendor,product=excluded.product,name=excluded.name,date_added=excluded.date_added,required_action=excluded.required_action,due_date=excluded.due_date,known_ransomware=excluded.known_ransomware,fetched_at=excluded.fetched_at`,
		e.CVEID, e.Vendor, e.Product, e.Name, e.DateAdded, e.RequiredAction, e.DueDate, e.KnownRansomware, e.FetchedAt)
	return err
}

func (s *Store) GetKEV(cve string) (*model.KEVEntry, bool) {
	var e model.KEVEntry
	err := s.db.QueryRow(`SELECT cve_id,COALESCE(vendor,''),COALESCE(product,''),COALESCE(name,''),COALESCE(date_added,''),COALESCE(required_action,''),COALESCE(due_date,''),COALESCE(known_ransomware,''),COALESCE(fetched_at,'') FROM kev WHERE cve_id=?`, strings.ToUpper(cve)).
		Scan(&e.CVEID, &e.Vendor, &e.Product, &e.Name, &e.DateAdded, &e.RequiredAction, &e.DueDate, &e.KnownRansomware, &e.FetchedAt)
	if err != nil {
		return nil, false
	}
	return &e, true
}

func (s *Store) KEVList(limit int) ([]model.KEVEntry, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := s.db.Query(`SELECT cve_id,COALESCE(vendor,''),COALESCE(product,''),COALESCE(name,''),COALESCE(date_added,''),COALESCE(required_action,''),COALESCE(due_date,''),COALESCE(known_ransomware,''),COALESCE(fetched_at,'') FROM kev ORDER BY date_added DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.KEVEntry
	for rows.Next() {
		var e model.KEVEntry
		if err := rows.Scan(&e.CVEID, &e.Vendor, &e.Product, &e.Name, &e.DateAdded, &e.RequiredAction, &e.DueDate, &e.KnownRansomware, &e.FetchedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

func (s *Store) CountKEV() int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM kev`).Scan(&n)
	return n
}

// ---------- intel sync state ----------

func (s *Store) RecordIntelSync(source string, items int, syncErr string) error {
	_, err := s.db.Exec(`INSERT INTO intel_sync(source,last_sync,last_error,items) VALUES(?,?,?,?)
		ON CONFLICT(source) DO UPDATE SET last_sync=excluded.last_sync,last_error=excluded.last_error,items=excluded.items`,
		source, ts(model.Now()), syncErr, items)
	return err
}

func (s *Store) IntelSyncState(source string) (*model.IntelSyncState, bool) {
	var st model.IntelSyncState
	err := s.db.QueryRow(`SELECT source,COALESCE(last_sync,''),COALESCE(last_error,''),COALESCE(items,0) FROM intel_sync WHERE source=?`, source).
		Scan(&st.Source, &st.LastSync, &st.LastError, &st.Items)
	if err != nil {
		return nil, false
	}
	return &st, true
}

func (s *Store) ListIntelSync() ([]model.IntelSyncState, error) {
	rows, err := s.db.Query(`SELECT source,COALESCE(last_sync,''),COALESCE(last_error,''),COALESCE(items,0) FROM intel_sync ORDER BY source`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.IntelSyncState
	for rows.Next() {
		var st model.IntelSyncState
		if err := rows.Scan(&st.Source, &st.LastSync, &st.LastError, &st.Items); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, nil
}

// ---------- investigations ----------

func (s *Store) SaveInvestigation(inv *model.Investigation) error {
	now := model.Now()
	if inv.ID == "" {
		inv.ID = model.NewID("inv")
	}
	if inv.CreatedAt.IsZero() {
		inv.CreatedAt = now
	}
	inv.UpdatedAt = now
	payload, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO investigations(id,scan_id,project_id,status,payload,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET status=excluded.status,payload=excluded.payload,updated_at=excluded.updated_at`,
		inv.ID, inv.ScanID, inv.ProjectID, inv.Status, string(payload), ts(inv.CreatedAt), ts(inv.UpdatedAt))
	return err
}

func (s *Store) GetInvestigationByScan(scanID string) (*model.Investigation, error) {
	var payload string
	err := s.db.QueryRow(`SELECT payload FROM investigations WHERE scan_id=? ORDER BY updated_at DESC LIMIT 1`, scanID).Scan(&payload)
	if err != nil {
		return nil, err
	}
	var inv model.Investigation
	if err := json.Unmarshal([]byte(payload), &inv); err != nil {
		return nil, err
	}
	return &inv, nil
}

func (s *Store) ListInvestigations() ([]model.Investigation, error) {
	rows, err := s.db.Query(`SELECT payload FROM investigations ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Investigation
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var inv model.Investigation
		if json.Unmarshal([]byte(payload), &inv) == nil {
			out = append(out, inv)
		}
	}
	return out, nil
}

// ---------- reports ----------

func (s *Store) SaveReport(r *model.ReportRecord) error {
	if r.ID == "" {
		r.ID = model.NewID("rpt")
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = model.Now()
	}
	_, err := s.db.Exec(`INSERT INTO reports(id,scan_id,project_id,kind,format,file,size,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)`,
		r.ID, r.ScanID, r.ProjectID, r.Kind, r.Format, r.File, r.Size, r.CreatedBy, ts(r.CreatedAt))
	return err
}

func (s *Store) GetReport(id string) (*model.ReportRecord, error) {
	var r model.ReportRecord
	var created string
	err := s.db.QueryRow(`SELECT id,COALESCE(scan_id,''),COALESCE(project_id,''),kind,format,file,size,COALESCE(created_by,''),created_at FROM reports WHERE id=?`, id).
		Scan(&r.ID, &r.ScanID, &r.ProjectID, &r.Kind, &r.Format, &r.File, &r.Size, &r.CreatedBy, &created)
	if err != nil {
		return nil, err
	}
	r.CreatedAt = parseTS(created)
	return &r, nil
}

func (s *Store) DeleteReport(id string) error {
	_, err := s.db.Exec(`DELETE FROM reports WHERE id=?`, id)
	return err
}

func (s *Store) ListReports(limit int) ([]model.ReportRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id,COALESCE(scan_id,''),COALESCE(project_id,''),kind,format,file,size,COALESCE(created_by,''),created_at FROM reports ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ReportRecord
	for rows.Next() {
		var r model.ReportRecord
		var created string
		if err := rows.Scan(&r.ID, &r.ScanID, &r.ProjectID, &r.Kind, &r.Format, &r.File, &r.Size, &r.CreatedBy, &created); err != nil {
			return nil, err
		}
		r.CreatedAt = parseTS(created)
		out = append(out, r)
	}
	return out, nil
}

// ---------- benchmarks ----------

func (s *Store) SaveBenchmark(b *model.BenchmarkRun) error {
	if b.ID == "" {
		b.ID = model.NewID("bench")
	}
	if b.CreatedAt.IsZero() {
		b.CreatedAt = model.Now()
	}
	metrics, _ := json.Marshal(b.Metrics)
	payload, _ := json.Marshal(b)
	reg := 0
	if b.Regression {
		reg = 1
	}
	_, err := s.db.Exec(`INSERT INTO benchmarks(id,created_at,version,suite,metrics,baseline_id,regression,payload) VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET metrics=excluded.metrics,regression=excluded.regression,payload=excluded.payload`,
		b.ID, ts(b.CreatedAt), b.Version, b.Suite, string(metrics), b.BaselineID, reg, string(payload))
	return err
}

func (s *Store) GetBenchmark(id string) (*model.BenchmarkRun, error) {
	var payload string
	if err := s.db.QueryRow(`SELECT payload FROM benchmarks WHERE id=?`, id).Scan(&payload); err != nil {
		return nil, err
	}
	var b model.BenchmarkRun
	if err := json.Unmarshal([]byte(payload), &b); err != nil {
		return nil, err
	}
	return &b, nil
}

func (s *Store) ListBenchmarks(limit int) ([]model.BenchmarkRun, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT payload FROM benchmarks ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.BenchmarkRun
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var b model.BenchmarkRun
		if json.Unmarshal([]byte(payload), &b) == nil {
			out = append(out, b)
		}
	}
	return out, nil
}

var _ = sql.ErrNoRows
