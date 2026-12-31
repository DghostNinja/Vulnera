package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"vulnera/internal/model"
)

type FindingFilter struct {
	ProjectID  string
	ProjectIDs []string
	ScanID     string
	Engine     string
	Severity   string
	Status     string
	Delta      string
	Category   string
	Query      string
	Assignee   string
	DateFrom   string
	DateTo     string
	Limit      int
	Offset     int
	Sort       string
}

type FindingDelta struct {
	FindingID string
	Delta     string // new, existing
}

// UpsertFindings merges scan output into project-scoped findings by
// fingerprint. User-managed fields (status, assignee, comments, patch state)
// are preserved across rescans. A previously fixed finding that reappears is
// reopened automatically.
func (s *Store) UpsertFindings(projectID, scanID string, found []model.Finding) ([]FindingDelta, error) {
	now := model.Now()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var deltas []FindingDelta
	for i := range found {
		f := &found[i]
		if f.Fingerprint == "" {
			f.Fingerprint = model.ComputeFingerprint(f.Engine, f.RuleID, f.Location.File, f.Source, f.Sink)
		}
		f.ProjectID = projectID
		f.ScanID = scanID
		if f.FirstSeen.IsZero() {
			f.FirstSeen = now
		}
		f.LastSeen = now
		if f.UpdatedAt.IsZero() {
			f.UpdatedAt = now
		}
		if f.CreatedAt.IsZero() {
			f.CreatedAt = now
		}
		if f.Status == "" {
			f.Status = model.StatusPotential
		}

		var existingID, existingPayload, existingStatus, existingCreated string
		err := tx.QueryRow(`SELECT id, payload, status, created_at FROM findings WHERE project_id=? AND fingerprint=?`, projectID, f.Fingerprint).
			Scan(&existingID, &existingPayload, &existingStatus, &existingCreated)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			var old model.Finding
			if json.Unmarshal([]byte(existingPayload), &old) == nil {
				// Preserve user-managed state.
				f.ID = old.ID
				f.Status = old.Status
				f.Assignee = old.Assignee
				f.Comments = old.Comments
				f.FirstSeen = old.FirstSeen
				f.CreatedAt = old.CreatedAt
				f.Patch = old.Patch
				// Preserve triage workflow state across rescans.
				f.Waiver = old.Waiver
				if old.DueDate != nil {
					f.DueDate = old.DueDate
				}
				f.IssueURL = old.IssueURL
				f.IssueNumber = old.IssueNumber
				f.IssueProvider = old.IssueProvider
				if f.Proof == nil {
					f.Proof = old.Proof
				}
				if old.Status == model.StatusFixed {
					// Regression: previously fixed issue is back.
					f.Status = model.StatusPotential
					f.BaselineDelta = "regressed"
					_, _ = tx.Exec(`INSERT INTO finding_events(id,finding_id,action,actor,note,created_at) VALUES(?,?,?,?,?,?)`,
						model.NewID("evt"), f.ID, "reopened", "system", "Finding reappeared in a later scan", ts(now))
				}
			}
			if f.Status == model.StatusConfirmed && old.Status != "" {
				f.Status = old.Status
			}
			if f.BaselineDelta == "" {
				f.BaselineDelta = "existing"
			}
			f.UpdatedAt = now
			payload, _ := json.Marshal(f)
			_, err = tx.Exec(`UPDATE findings SET scan_id=?, engine=?, rule_id=?, category=?, title=?, severity=?, status=?, confidence=?, file=?, line=?, assignee=?, payload=?, last_seen=?, updated_at=? WHERE id=?`,
				scanID, f.Engine, f.RuleID, f.Category, f.Title, f.Severity, f.Status, f.Confidence, f.Location.File, f.Location.Line, f.Assignee, string(payload), ts(f.LastSeen), ts(now), f.ID)
			if err != nil {
				return nil, err
			}
			deltas = append(deltas, FindingDelta{FindingID: f.ID, Delta: "existing"})
		} else {
			if f.ID == "" {
				f.ID = model.NewID("fnd")
			}
			f.BaselineDelta = "new"
			payload, _ := json.Marshal(f)
			_, err = tx.Exec(`INSERT INTO findings(id,scan_id,project_id,engine,rule_id,fingerprint,category,title,severity,status,confidence,file,line,assignee,payload,first_seen,last_seen,created_at,updated_at)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				f.ID, scanID, projectID, f.Engine, f.RuleID, f.Fingerprint, f.Category, f.Title, f.Severity, f.Status, f.Confidence, f.Location.File, f.Location.Line, f.Assignee, string(payload), ts(f.FirstSeen), ts(f.LastSeen), ts(f.CreatedAt), ts(now))
			if err != nil {
				return nil, err
			}
			_, _ = tx.Exec(`INSERT INTO finding_events(id,finding_id,action,actor,note,created_at) VALUES(?,?,?,?,?,?)`,
				model.NewID("evt"), f.ID, "detected", "scanner", fmt.Sprintf("Detected by %s (%s)", f.Engine, f.RuleID), ts(now))
			deltas = append(deltas, FindingDelta{FindingID: f.ID, Delta: "new"})
		}
		_, err = tx.Exec(`INSERT INTO scan_findings(scan_id,finding_id,delta) VALUES(?,?,?) ON CONFLICT(scan_id,finding_id) DO UPDATE SET delta=excluded.delta`,
			scanID, f.ID, f.BaselineDelta)
		if err != nil {
			return nil, err
		}
		// Reflect the stored finding back to the caller so reports match DB.
		found[i] = *f
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return deltas, nil
}

func defaultReopenStatus(f *model.Finding) string {
	if f.Status == model.StatusConfirmed || f.Status == model.StatusHighConfidence {
		return model.StatusConfirmed
	}
	return model.StatusPotential
}

func decodeFinding(payload string) (*model.Finding, error) {
	var f model.Finding
	if err := json.Unmarshal([]byte(payload), &f); err != nil {
		return nil, err
	}
	return &f, nil
}

func (s *Store) GetFinding(id string) (*model.Finding, error) {
	var payload string
	if err := s.db.QueryRow(`SELECT payload FROM findings WHERE id=?`, id).Scan(&payload); err != nil {
		return nil, err
	}
	return decodeFinding(payload)
}

func findingWhere(filter FindingFilter) (string, []any, bool) {
	where := []string{"1=1"}
	var args []any
	if filter.ProjectID != "" {
		where = append(where, "project_id=?")
		args = append(args, filter.ProjectID)
	} else if filter.ProjectIDs != nil {
		if len(filter.ProjectIDs) == 0 {
			return "", nil, false
		}
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(filter.ProjectIDs)), ",")
		where = append(where, "project_id IN ("+placeholders+")")
		for _, id := range filter.ProjectIDs {
			args = append(args, id)
		}
	}
	if filter.ScanID != "" {
		where = append(where, "scan_id=?")
		args = append(args, filter.ScanID)
	}
	if filter.Engine != "" {
		where = append(where, "engine=?")
		args = append(args, filter.Engine)
	}
	if filter.Severity != "" {
		where = append(where, "severity=?")
		args = append(args, filter.Severity)
	}
	if filter.Status != "" {
		where = append(where, "status=?")
		args = append(args, filter.Status)
	}
	if filter.Delta != "" {
		where = append(where, "COALESCE(json_extract(payload,'$.baseline_delta'),'')=?")
		args = append(args, filter.Delta)
	}
	if filter.Category != "" {
		where = append(where, "category=?")
		args = append(args, filter.Category)
	}
	if filter.Assignee != "" {
		where = append(where, "assignee=?")
		args = append(args, filter.Assignee)
	}
	if filter.DateFrom != "" {
		where = append(where, "substr(first_seen,1,10)>=?")
		args = append(args, filter.DateFrom)
	}
	if filter.DateTo != "" {
		where = append(where, "substr(first_seen,1,10)<=?")
		args = append(args, filter.DateTo)
	}
	if filter.Query != "" {
		where = append(where, "(title LIKE ? OR file LIKE ? OR category LIKE ? OR rule_id LIKE ? OR payload LIKE ?)")
		like := sanitizeLike(filter.Query)
		args = append(args, like, like, like, like, like)
	}
	return strings.Join(where, " AND "), args, true
}

func findingOrder(sortBy string) string {
	switch sortBy {
	case "updated":
		return "updated_at DESC"
	case "file":
		return "file ASC, line ASC"
	case "severity":
		return "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, updated_at DESC"
	case "confidence":
		return "confidence DESC"
	case "age":
		return "first_seen ASC"
	case "title":
		return "title COLLATE NOCASE ASC"
	case "status":
		return "status ASC, updated_at DESC"
	}
	return "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, updated_at DESC"
}

// FindingTabCounts returns totals for the findings workspace tabs using the
// given base filters. Status and delta filters are ignored so the counts show
// every tab total while other filters still apply.
func (s *Store) FindingTabCounts(filter FindingFilter) (map[string]int, error) {
	filter.Status = ""
	filter.Delta = ""
	clause, args, ok := findingWhere(filter)
	if !ok {
		return map[string]int{
			"all": 0, "confirmed": 0, "high_confidence": 0, "potential": 0,
			"needs_investigation": 0, "rejected": 0, "fixed": 0,
			"new": 0, "regressed": 0,
		}, nil
	}
	q := `SELECT
		COUNT(*),
		COALESCE(SUM(CASE WHEN status='confirmed' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='high_confidence' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='potential' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='needs_investigation' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='rejected' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='fixed' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN COALESCE(json_extract(payload,'$.baseline_delta'),'')='new' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN COALESCE(json_extract(payload,'$.baseline_delta'),'')='regressed' THEN 1 ELSE 0 END),0)
		FROM findings WHERE ` + clause
	var all, confirmed, high, potential, needs, rejected, fixed, isNew, regressed int
	if err := s.db.QueryRow(q, args...).Scan(&all, &confirmed, &high, &potential, &needs, &rejected, &fixed, &isNew, &regressed); err != nil {
		return nil, err
	}
	return map[string]int{
		"all": all, "confirmed": confirmed, "high_confidence": high,
		"potential": potential, "needs_investigation": needs,
		"rejected": rejected, "fixed": fixed, "new": isNew, "regressed": regressed,
	}, nil
}

func (s *Store) ListFindings(filter FindingFilter) ([]model.Finding, int, error) {
	clause, args, ok := findingWhere(filter)
	if !ok {
		return []model.Finding{}, 0, nil
	}
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM findings WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	order := findingOrder(filter.Sort)
	limit := filter.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := fmt.Sprintf(`SELECT payload FROM findings WHERE %s ORDER BY %s LIMIT ? OFFSET ?`, clause, order)
	args = append(args, limit, filter.Offset)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []model.Finding{}
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, 0, err
		}
		f, err := decodeFinding(payload)
		if err == nil {
			out = append(out, *f)
		}
	}
	return out, total, nil
}

func (s *Store) saveFindingPayload(tx *sql.Tx, f *model.Finding) error {
	f.UpdatedAt = model.Now()
	payload, err := json.Marshal(f)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE findings SET status=?,assignee=?,severity=?,confidence=?,title=?,payload=?,updated_at=? WHERE id=?`,
		f.Status, f.Assignee, f.Severity, f.Confidence, f.Title, string(payload), ts(f.UpdatedAt), f.ID)
	return err
}

func (s *Store) UpdateFindingStatus(id, status, actor, note string) (*model.Finding, error) {
	if !model.ValidStatus(status) {
		return nil, fmt.Errorf("invalid status %q", status)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var payload string
	if err := tx.QueryRow(`SELECT payload FROM findings WHERE id=?`, id).Scan(&payload); err != nil {
		return nil, err
	}
	f, err := decodeFinding(payload)
	if err != nil {
		return nil, err
	}
	old := f.Status
	f.Status = status
	if err := s.saveFindingPayload(tx, f); err != nil {
		return nil, err
	}
	_, err = tx.Exec(`INSERT INTO finding_events(id,finding_id,action,actor,note,created_at) VALUES(?,?,?,?,?,?)`,
		model.NewID("evt"), id, "status:"+old+"->"+status, actor, note, ts(model.Now()))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return f, nil
}

func (s *Store) AssignFinding(id, assignee, actor string) (*model.Finding, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var payload string
	if err := tx.QueryRow(`SELECT payload FROM findings WHERE id=?`, id).Scan(&payload); err != nil {
		return nil, err
	}
	f, err := decodeFinding(payload)
	if err != nil {
		return nil, err
	}
	f.Assignee = assignee
	if err := s.saveFindingPayload(tx, f); err != nil {
		return nil, err
	}
	_, _ = tx.Exec(`INSERT INTO finding_events(id,finding_id,action,actor,note,created_at) VALUES(?,?,?,?,?,?)`,
		model.NewID("evt"), id, "assigned", actor, assignee, ts(model.Now()))
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return f, nil
}

func (s *Store) AddFindingComment(id, author, body string) (*model.Finding, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var payload string
	if err := tx.QueryRow(`SELECT payload FROM findings WHERE id=?`, id).Scan(&payload); err != nil {
		return nil, err
	}
	f, err := decodeFinding(payload)
	if err != nil {
		return nil, err
	}
	f.Comments = append(f.Comments, model.Comment{ID: model.NewID("cmt"), Author: author, Body: body, CreatedAt: model.Now()})
	if err := s.saveFindingPayload(tx, f); err != nil {
		return nil, err
	}
	_, _ = tx.Exec(`INSERT INTO finding_events(id,finding_id,action,actor,note,created_at) VALUES(?,?,?,?,?,?)`,
		model.NewID("evt"), id, "comment", author, body, ts(model.Now()))
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return f, nil
}

func (s *Store) SaveFinding(f *model.Finding) error {
	payload, err := json.Marshal(f)
	if err != nil {
		return err
	}
	f.UpdatedAt = model.Now()
	_, err = s.db.Exec(`UPDATE findings SET status=?,assignee=?,payload=?,updated_at=? WHERE id=?`, f.Status, f.Assignee, string(payload), ts(f.UpdatedAt), f.ID)
	return err
}

func (s *Store) FindingEvents(id string) ([]model.FindingEvent, error) {
	rows, err := s.db.Query(`SELECT id,finding_id,action,COALESCE(actor,''),COALESCE(note,''),created_at FROM finding_events WHERE finding_id=? ORDER BY created_at ASC`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.FindingEvent
	for rows.Next() {
		var e model.FindingEvent
		var ca string
		if err := rows.Scan(&e.ID, &e.FindingID, &e.Action, &e.Actor, &e.Note, &ca); err != nil {
			return nil, err
		}
		e.CreatedAt = parseTS(ca)
		out = append(out, e)
	}
	return out, nil
}

// CountBySeverity returns open finding counts per severity for one project or
// all projects (projectID "").
func (s *Store) CountBySeverity(projectID string) (map[string]int, error) {
	q := `SELECT severity, COUNT(*) FROM findings WHERE status NOT IN ('fixed','rejected')`
	args := []any{}
	if projectID != "" {
		q += ` AND project_id=?`
		args = append(args, projectID)
	}
	q += ` GROUP BY severity`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err == nil {
			out[sev] = n
		}
	}
	return out, nil
}

// MarkMissingInScan records findings not re-seen by a scan. They are not
// auto-marked fixed (absence is not proof of resolution), but the delta is
// exposed so the UI/report can show them as not detected in the latest scan.
func (s *Store) MarkMissingInScan(projectID, scanID string) error {
	_, err := s.db.Exec(`UPDATE findings SET payload = json_set(payload, '$.baseline_delta', 'not_detected_in_latest_scan')
		WHERE project_id=? AND status NOT IN ('fixed','rejected') AND id NOT IN (SELECT finding_id FROM scan_findings WHERE scan_id=?)`,
		projectID, scanID)
	return err
}

func (s *Store) MarkFixedIfNeeded(id string) error {
	f, err := s.GetFinding(id)
	if err != nil {
		return err
	}
	if f.Status == model.StatusFixed {
		return nil
	}
	_, err = s.UpdateFindingStatus(id, model.StatusFixed, "system", "Marked fixed after verification scan")
	return err
}

// ProjectFindingCounts returns total open counts for dashboard cards.
func (s *Store) FindingCounts(projectID string) (total, confirmed, critical, high, open, resolved, rejected int) {
	q := `SELECT
		COUNT(*),
		COALESCE(SUM(CASE WHEN status='confirmed' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN severity='critical' AND status NOT IN ('fixed','rejected') THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN severity='high' AND status NOT IN ('fixed','rejected') THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status NOT IN ('fixed','rejected') THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='fixed' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='rejected' THEN 1 ELSE 0 END),0)
		FROM findings WHERE 1=1`
	args := []any{}
	if projectID != "" {
		q += ` AND project_id=?`
		args = append(args, projectID)
	}
	_ = s.db.QueryRow(q, args...).Scan(&total, &confirmed, &critical, &high, &open, &resolved, &rejected)
	return
}

var _ = time.Now
