package server

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"vulnera/internal/cve"
	"vulnera/internal/engine/tools"
	"vulnera/internal/model"
	"vulnera/internal/store"
)

func projectScope(alias string, ids []string, admin bool) (string, []any) {
	if admin {
		return "1=1", nil
	}
	if len(ids) == 0 {
		return "1=0", nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
	}
	return alias + "project_id IN (" + ph + ")", args
}

func postureLabel(score float64) string {
	switch {
	case score >= 70:
		return "critical"
	case score >= 45:
		return "high"
	case score >= 20:
		return "moderate"
	case score > 0:
		return "low"
	default:
		return "minimal"
	}
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	db := s.store.DB()
	admin := u.Role == "admin"
	var ids []string
	if !admin {
		ids, _ = s.store.ProjectIDsForUser(u)
	}
	clauseF, argsF := projectScope("f.", ids, admin)
	clauseS, argsS := projectScope("s.", ids, admin)
	// Optional per-project scoping for overview pages.
	projectFilter := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if projectFilter == "" {
		projectFilter = strings.TrimSpace(r.URL.Query().Get("project"))
	}
	if projectFilter != "" {
		if !s.canAccessProject(u, projectFilter) {
			writeError(w, http.StatusForbidden, "project access denied")
			return
		}
		clauseF = "f.project_id = ?"
		clauseS = "s.project_id = ?"
		argsF = []any{projectFilter}
		argsS = []any{projectFilter}
	}

	data := model.DashboardData{
		Severity: map[string]int{}, ByEngine: map[string]int{}, Statuses: map[string]int{},
		Categories: []model.NameCount{}, Engines: []model.EngineStat{}, Trend: []model.TrendPoint{},
		TopProjects: []model.Project{}, TopComponents: []model.NameCount{}, DepRisk: []model.NameCount{},
		ScanActivity: []model.TrendPoint{}, RecentScans: []model.Scan{},
	}
	for _, sev := range model.AllSeverities() {
		data.Severity[sev] = 0
	}
	for _, st := range model.AllStatuses() {
		data.Statuses[st] = 0
	}

	// Projects visible to the user.
	projects, _ := s.store.ListProjects()
	visible := make([]model.Project, 0, len(projects))
	for _, p := range projects {
		if admin || contains(ids, p.ID) {
			visible = append(visible, p)
		}
	}
	data.Totals.Projects = len(visible)

	// Scan count and last scan time.
	_ = db.QueryRow(`SELECT COUNT(*) FROM scans s WHERE `+clauseS, argsS...).Scan(&data.Totals.Scans)
	var lastScan *string
	var lastScanNS *string
	_ = db.QueryRow(`SELECT MAX(COALESCE(finished_at, started_at, created_at)) FROM scans s WHERE `+clauseS, argsS...).Scan(&lastScanNS)
	if lastScanNS != nil && *lastScanNS != "" {
		if t, err := time.Parse(time.RFC3339Nano, *lastScanNS); err == nil {
			data.Totals.LastScanAt = &t
		} else if t, err := time.Parse(time.RFC3339, *lastScanNS); err == nil {
			data.Totals.LastScanAt = &t
		}
	}
	_ = lastScan

	// Finding totals.
	var total, confirmed, critical, high, open, fixed, rejected int
	_ = db.QueryRow(`SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN f.status='confirmed' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN f.severity='critical' AND f.status NOT IN ('fixed','rejected') THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN f.severity='high' AND f.status NOT IN ('fixed','rejected') THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN f.status NOT IN ('fixed','rejected') THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN f.status='fixed' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN f.status='rejected' THEN 1 ELSE 0 END),0)
		FROM findings f WHERE `+clauseF, argsF...).Scan(&total, &confirmed, &critical, &high, &open, &fixed, &rejected)
	data.Totals.Findings = total
	data.Totals.Confirmed = confirmed
	data.Totals.Critical = critical
	data.Totals.High = high
	data.Totals.Open = open
	data.Totals.Resolved = fixed
	data.Totals.Rejected = rejected

	// Severity from open findings.
	if rows, err := db.Query(`SELECT f.severity, COUNT(*) FROM findings f WHERE f.status NOT IN ('fixed','rejected') AND `+clauseF+` GROUP BY f.severity`, argsF...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var sev string
			var n int
			if rows.Scan(&sev, &n) == nil {
				data.Severity[sev] = n
			}
		}
	}
	// Status counts.
	if rows, err := db.Query(`SELECT f.status, COUNT(*) FROM findings f WHERE `+clauseF+` GROUP BY f.status`, argsF...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var st string
			var n int
			if rows.Scan(&st, &n) == nil {
				data.Statuses[st] = n
			}
		}
	}
	// Categories.
	if rows, err := db.Query(`SELECT COALESCE(NULLIF(f.category,''),'other') AS cat, COUNT(*) AS n FROM findings f WHERE f.status NOT IN ('fixed','rejected') AND `+clauseF+` GROUP BY cat ORDER BY n DESC LIMIT 10`, argsF...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var nc model.NameCount
			if rows.Scan(&nc.Name, &nc.Count) == nil {
				data.Categories = append(data.Categories, nc)
			}
		}
	}
	// Engine breakdown.
	engMap := map[string]*model.EngineStat{}
	if rows, err := db.Query(`SELECT COALESCE(f.engine,'unknown'), COUNT(*), COALESCE(SUM(CASE WHEN f.status='confirmed' THEN 1 ELSE 0 END),0) FROM findings f WHERE `+clauseF+` GROUP BY f.engine`, argsF...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var eng string
			var n, c int
			if rows.Scan(&eng, &n, &c) == nil {
				engMap[eng] = &model.EngineStat{Engine: eng, Findings: n, Confirmed: c}
				data.ByEngine[eng] = n
			}
		}
	}
	// Scans completed per engine, from the scan type lists.
	if rows, err := db.Query(`SELECT je.value, COUNT(DISTINCT s.id) FROM scans s, json_each(s.types) je WHERE s.status='completed' AND `+clauseS+` GROUP BY je.value`, argsS...); err == nil {
		for rows.Next() {
			var eng string
			var n int
			if rows.Scan(&eng, &n) == nil {
				es, ok := engMap[eng]
				if !ok {
					es = &model.EngineStat{Engine: eng}
					engMap[eng] = es
				}
				es.Scans = n
			}
		}
		rows.Close()
	}
	for _, es := range engMap {
		data.Engines = append(data.Engines, *es)
	}
	sort.Slice(data.Engines, func(i, j int) bool {
		if data.Engines[i].Findings != data.Engines[j].Findings {
			return data.Engines[i].Findings > data.Engines[j].Findings
		}
		return data.Engines[i].Engine < data.Engines[j].Engine
	})

	// Current risk from all open findings, weighted by severity. This is the
	// same formula each scan summary uses, applied to the live finding set, so
	// the KPI always matches the severity breakdown on this page.
	sumForRisk := model.Summary{BySeverity: data.Severity}
	riskScore := sumForRisk.ComputeRiskScore()
	data.Totals.RiskScore = riskScore
	data.Totals.PostureLabel = postureLabel(riskScore)

	// 14 day trend.
	today := time.Now().UTC().Truncate(24 * time.Hour)
	start := today.AddDate(0, 0, -13)
	found := map[string]int{}
	resolved := map[string]int{}
	scansPerDay := map[string]int{}
	riskPerDay := map[string]float64{}
	if rows, err := db.Query(`SELECT date(f.first_seen), COUNT(*) FROM findings f WHERE f.first_seen >= ? AND `+clauseF+` GROUP BY date(f.first_seen)`, append([]any{start.Format(time.RFC3339)}, argsF...)...); err == nil {
		for rows.Next() {
			var d string
			var n int
			if rows.Scan(&d, &n) == nil {
				found[d] = n
			}
		}
		rows.Close()
	}
	if rows, err := db.Query(`SELECT date(f.updated_at), COUNT(*) FROM findings f WHERE f.status='fixed' AND f.updated_at >= ? AND `+clauseF+` GROUP BY date(f.updated_at)`, append([]any{start.Format(time.RFC3339)}, argsF...)...); err == nil {
		for rows.Next() {
			var d string
			var n int
			if rows.Scan(&d, &n) == nil {
				resolved[d] = n
			}
		}
		rows.Close()
	}
	if rows, err := db.Query(`SELECT date(s.created_at), COUNT(*) FROM scans s WHERE s.created_at >= ? AND `+clauseS+` GROUP BY date(s.created_at)`, append([]any{start.Format(time.RFC3339)}, argsS...)...); err == nil {
		for rows.Next() {
			var d string
			var n int
			if rows.Scan(&d, &n) == nil {
				scansPerDay[d] = n
			}
		}
		rows.Close()
	}
	if rows, err := db.Query(`SELECT date(COALESCE(s.finished_at,s.created_at)), AVG(COALESCE(json_extract(s.summary,'$.risk_score'),0)) FROM scans s WHERE s.status='completed' AND s.created_at >= ? AND `+clauseS+` GROUP BY date(COALESCE(s.finished_at,s.created_at))`, append([]any{start.Format(time.RFC3339)}, argsS...)...); err == nil {
		for rows.Next() {
			var d string
			var r float64
			if rows.Scan(&d, &r) == nil {
				riskPerDay[d] = r
			}
		}
		rows.Close()
	}
	for i := 0; i < 14; i++ {
		d := start.AddDate(0, 0, i).Format("2006-01-02")
		tp := model.TrendPoint{Date: d, Found: found[d], Resolved: resolved[d], Scans: scansPerDay[d], Risk: riskPerDay[d]}
		data.Trend = append(data.Trend, tp)
		data.ScanActivity = append(data.ScanActivity, tp)
	}

	// Top components from SCA package fields.
	if rows, err := db.Query(`SELECT COALESCE(json_extract(f.payload,'$.package.name'),'') AS pkg, COUNT(*) AS n FROM findings f WHERE f.engine='sca' AND f.status NOT IN ('fixed','rejected') AND pkg <> '' AND `+clauseF+` GROUP BY pkg ORDER BY n DESC LIMIT 10`, argsF...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var nc model.NameCount
			if rows.Scan(&nc.Name, &nc.Count) == nil {
				data.TopComponents = append(data.TopComponents, nc)
			}
		}
	}
	if rows, err := db.Query(`SELECT f.severity, COUNT(*) FROM findings f WHERE f.engine='sca' AND f.status NOT IN ('fixed','rejected') AND `+clauseF+` GROUP BY f.severity ORDER BY COUNT(*) DESC`, argsF...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var nc model.NameCount
			var sev string
			if rows.Scan(&sev, &nc.Count) == nil {
				nc.Name = sev
				data.DepRisk = append(data.DepRisk, nc)
			}
		}
	}

	// Top projects by risk score.
	sort.SliceStable(visible, func(i, j int) bool {
		if visible[i].RiskScore != visible[j].RiskScore {
			return visible[i].RiskScore > visible[j].RiskScore
		}
		if visible[i].OpenFindings != visible[j].OpenFindings {
			return visible[i].OpenFindings > visible[j].OpenFindings
		}
		return visible[i].Name < visible[j].Name
	})
	if len(visible) > 5 {
		visible = visible[:5]
	}
	data.TopProjects = visible

	// Recent scans.
	scans, _ := s.store.ListScans("", 200)
	recent := []model.Scan{}
	for _, sc := range scans {
		if admin || contains(ids, sc.ProjectID) {
			recent = append(recent, sc)
			if len(recent) >= 10 {
				break
			}
		}
	}
	data.RecentScans = recent

	if benches, err := s.store.ListBenchmarks(1); err == nil && len(benches) > 0 {
		b := benches[0]
		data.Benchmark = &b
	}

	cfg := s.config()
	aiMode := model.AIMode{
		Enabled:             s.router.HasUsableProvider(),
		ExternalEnabled:     cfg.AI.ExternalProvidersEnabled,
		DataSharingApproved: cfg.AI.DataSharingApproved,
		DefaultProvider:     cfg.AI.DefaultProvider,
		Providers:           s.router.UsableProviders(),
		Available:           s.router.HasUsableProvider(),
	}
	if pcfg, ok := cfg.AI.Providers[cfg.AI.DefaultProvider]; ok {
		aiMode.DefaultModel = pcfg.Model
	}
	data.AIMode = aiMode
	statuses := tools.Detect()
	for i := range statuses {
		statuses[i].Enabled = cfg.Scan.UseTools && statuses[i].Installed
	}
	data.ToolStatus = statuses

	if data.Categories == nil {
		data.Categories = []model.NameCount{}
	}
	if data.TopProjects == nil {
		data.TopProjects = []model.Project{}
	}
	if data.TopComponents == nil {
		data.TopComponents = []model.NameCount{}
	}
	if data.DepRisk == nil {
		data.DepRisk = []model.NameCount{}
	}
	if data.RecentScans == nil {
		data.RecentScans = []model.Scan{}
	}
	// CVE exposure: aggregate open dependency findings into CVE-centric rows
	// enriched with advisory intel and CISA KEV data.
	cveFilter := store.FindingFilter{Limit: 5000, Sort: "severity"}
	if projectFilter != "" {
		cveFilter.ProjectID = projectFilter
	} else if !admin {
		cveFilter.ProjectIDs = ids
	}
	cveFindings, _, _ := s.store.ListFindings(cveFilter)
	projectNames := map[string]string{}
	for _, p := range projects {
		if admin || contains(ids, p.ID) {
			projectNames[p.ID] = p.Name
		}
	}
	advisories, _ := s.store.ListAdvisories(5000)
	kevList, _ := s.store.KEVList(5000)
	exposure := cve.Aggregate(cveFindings, cve.Options{
		ProjectNames: projectNames,
		Advisories:   advisories,
		KEV:          kevList,
	})
	data.CVE = &exposure
	writeJSON(w, http.StatusOK, data)
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
