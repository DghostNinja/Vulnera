package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vulnera/internal/model"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestProjectScanAndFindingDedupe(t *testing.T) {
	st := openTestStore(t)
	p, err := st.FindOrCreateProject("demo", "/tmp/demo")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.FindOrCreateProject("demo", "/tmp/demo"); err != nil {
		t.Fatal(err)
	}
	projects, err := st.ListProjects()
	if err != nil || len(projects) != 1 {
		t.Fatalf("projects = %v err=%v", projects, err)
	}
	sc := &model.Scan{ProjectID: p.ID, Types: []string{"sast"}, Status: "running", Path: "/tmp/demo"}
	if err := st.CreateScan(sc); err != nil {
		t.Fatal(err)
	}
	sc.Status = "completed"
	sc.Summary = &model.Summary{Total: 1, BySeverity: map[string]int{"high": 1}}
	if err := st.UpdateScan(sc); err != nil {
		t.Fatal(err)
	}
	gotScan, err := st.GetScan(sc.ID)
	if err != nil || gotScan.Status != "completed" || gotScan.Summary == nil {
		t.Fatalf("scan = %+v err=%v", gotScan, err)
	}
	f := model.Finding{
		Engine: model.EngineSAST, RuleID: "SAST-SQLI", Category: "sql_injection",
		Title: "SQL injection", Severity: model.SeverityHigh, Status: model.StatusPotential,
		Location: model.Location{File: "app.py", Line: 10},
	}
	f.Fingerprint = model.ComputeFingerprint(f.Engine, f.RuleID, f.Location.File, f.Source, f.Sink)
	if _, err := st.UpsertFindings(p.ID, sc.ID, []model.Finding{f}); err != nil {
		t.Fatal(err)
	}
	f2 := f
	f2.Status = model.StatusPotential
	if _, err := st.UpsertFindings(p.ID, sc.ID, []model.Finding{f2}); err != nil {
		t.Fatal(err)
	}
	list, total, err := st.ListFindings(FindingFilter{ProjectID: p.ID})
	if err != nil || total != 1 || len(list) != 1 {
		t.Fatalf("findings total=%d list=%d err=%v", total, len(list), err)
	}
	id := list[0].ID
	if _, err := st.UpdateFindingStatus(id, model.StatusConfirmed, "tester", "verified"); err != nil {
		t.Fatal(err)
	}
	f3 := f
	f3.Status = model.StatusPotential
	if _, err := st.UpsertFindings(p.ID, sc.ID, []model.Finding{f3}); err != nil {
		t.Fatal(err)
	}
	after, err := st.GetFinding(id)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != model.StatusConfirmed {
		t.Fatalf("dedupe scan overwrote user-managed status: %s", after.Status)
	}
	events, err := st.FindingEvents(id)
	if err != nil || len(events) < 2 {
		t.Fatalf("events = %d err=%v", len(events), err)
	}
}

func TestIngestSameFindingsTwiceDoesNotDuplicate(t *testing.T) {
	st := openTestStore(t)
	p, err := st.FindOrCreateProject("ci-project", "")
	if err != nil {
		t.Fatal(err)
	}
	finding := model.Finding{
		Engine: model.EngineSAST, RuleID: "SAST-SQLI", Category: "sql_injection",
		Title: "SQL injection", Severity: model.SeverityHigh, Status: model.StatusPotential,
		Location: model.Location{File: "app.py", Line: 10},
	}
	finding.Fingerprint = model.ComputeFingerprint(finding.Engine, finding.RuleID, finding.Location.File, finding.Source, finding.Sink)

	ingest := func(clientScanID string) []FindingDelta {
		t.Helper()
		sc := &model.Scan{
			ProjectID: p.ID, Types: []string{"sast"}, Status: "completed",
			Trigger: "ci", Origin: "upload:" + clientScanID,
		}
		if err := st.CreateScan(sc); err != nil {
			t.Fatal(err)
		}
		deltas, err := st.UpsertFindings(p.ID, sc.ID, []model.Finding{finding})
		if err != nil {
			t.Fatal(err)
		}
		found, err := st.ScanFindings(sc.ID)
		if err != nil || len(found) != 1 {
			t.Fatalf("scan findings = %d err=%v", len(found), err)
		}
		return deltas
	}

	first := ingest("scan-1")
	if len(first) != 1 || first[0].Delta != "new" {
		t.Fatalf("first ingest deltas = %+v, want one new", first)
	}
	second := ingest("scan-2")
	if len(second) != 1 || second[0].Delta != "existing" {
		t.Fatalf("second ingest deltas = %+v, want one existing", second)
	}
	list, total, err := st.ListFindings(FindingFilter{ProjectID: p.ID})
	if err != nil || total != 1 || len(list) != 1 {
		t.Fatalf("findings after two ingests total=%d list=%d err=%v", total, len(list), err)
	}
	if first[0].FindingID != second[0].FindingID || list[0].ID != first[0].FindingID {
		t.Fatalf("finding ids changed across ingest: first=%+v second=%+v list=%s", first, second, list[0].ID)
	}
}

func TestExtendedPersistence(t *testing.T) {
	st := openTestStore(t)
	p, _ := st.FindOrCreateProject("demo", "")
	sc := &model.Scan{ProjectID: p.ID, Types: []string{"sca"}, Status: "completed"}
	if err := st.CreateScan(sc); err != nil {
		t.Fatal(err)
	}

	adv := &model.Advisory{
		ID: "GHSA-test", Ecosystem: "PyPI", Package: "requests", Summary: "test advisory",
		Severity: "high", FixedVersion: "2.31.0", Affected: []model.AffectedRange{{Introduced: "0", Fixed: "2.31.0"}},
		Aliases: []string{"CVE-2024-0001"}, Source: "offline",
	}
	if err := st.UpsertAdvisory(adv); err != nil {
		t.Fatal(err)
	}
	gotAdv, err := st.GetAdvisory("GHSA-test")
	if err != nil || gotAdv.Package != "requests" || gotAdv.FixedVersion != "2.31.0" {
		t.Fatalf("advisory = %+v err=%v", gotAdv, err)
	}
	byPkg, err := st.AdvisoriesForPackage("pypi", "REQUESTS")
	if err != nil || len(byPkg) != 1 {
		t.Fatalf("package advisories = %+v err=%v", byPkg, err)
	}
	if st.CountAdvisories() != 1 {
		t.Fatalf("advisory count = %d", st.CountAdvisories())
	}
	if err := st.SetPackageCache("PyPI", "requests", "2.19.0", "offline", []string{"GHSA-test"}); err != nil {
		t.Fatal(err)
	}
	ids, _, ok := st.PackageCache("PyPI", "requests", "2.19.0")
	if !ok || len(ids) != 1 || ids[0] != "GHSA-test" {
		t.Fatalf("package cache ids=%v ok=%v", ids, ok)
	}
	if err := st.UpsertKEV(&model.KEVEntry{CVEID: "CVE-2024-0001", Vendor: "acme", Product: "app"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.GetKEV("CVE-2024-0001"); !ok || st.CountKEV() != 1 {
		t.Fatalf("KEV persistence failed")
	}
	if err := st.RecordIntelSync("kev", 1, ""); err != nil {
		t.Fatal(err)
	}
	state, ok := st.IntelSyncState("kev")
	if !ok || state.Items != 1 || state.LastSync == "" {
		t.Fatalf("intel sync state = %+v ok=%v", state, ok)
	}

	inv := &model.Investigation{ScanID: sc.ID, ProjectID: p.ID, Status: "complete", Budget: 5,
		Hypotheses: []model.Hypothesis{{ID: "hyp_1", Statement: "test"}}}
	if err := st.SaveInvestigation(inv); err != nil {
		t.Fatal(err)
	}
	gotInv, err := st.GetInvestigationByScan(sc.ID)
	if err != nil || gotInv.Status != "complete" || len(gotInv.Hypotheses) != 1 {
		t.Fatalf("investigation = %+v err=%v", gotInv, err)
	}

	rep := &model.ReportRecord{ScanID: sc.ID, ProjectID: p.ID, Kind: "technical", Format: "json", File: "out.json", Size: 12}
	if err := st.SaveReport(rep); err != nil {
		t.Fatal(err)
	}
	gotRep, err := st.GetReport(rep.ID)
	if err != nil || gotRep.File != "out.json" {
		t.Fatalf("report = %+v err=%v", gotRep, err)
	}

	bench := &model.BenchmarkRun{Version: "1.0.0", Suite: "all", Metrics: model.BenchmarkMetric{TP: 3, F1: 0.9}}
	if err := st.SaveBenchmark(bench); err != nil {
		t.Fatal(err)
	}
	gotBench, err := st.GetBenchmark(bench.ID)
	if err != nil || gotBench.Metrics.TP != 3 {
		t.Fatalf("benchmark = %+v err=%v", gotBench, err)
	}
	list, err := st.ListBenchmarks(10)
	if err != nil || len(list) != 1 {
		t.Fatalf("benchmark list = %d err=%v", len(list), err)
	}

	if err := st.SetSetting("branding.org", "Acme"); err != nil {
		t.Fatal(err)
	}
	if v, ok := st.GetSetting("branding.org"); !ok || v != "Acme" {
		t.Fatalf("setting = %q ok=%v", v, ok)
	}

	// Delete project cleans child rows.
	if err := st.DeleteProject(p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetProject(p.ID); err == nil {
		t.Fatalf("project should be deleted")
	}
}

func TestDefaultDataDirLayout(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if st.Path != filepath.Join(dir, "vulnera.db") {
		t.Fatalf("db path = %s", st.Path)
	}
}

func TestSchemaHasEnterpriseTables(t *testing.T) {
	st := openTestStore(t)
	for _, table := range []string{"projects", "scans", "findings", "advisories", "kev", "investigations", "benchmarks", "reports", "settings"} {
		var n int
		if err := st.DB().QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n); err != nil || n != 1 {
			t.Errorf("missing table %s (err=%v)", table, err)
		}
	}
	// Ensure schema is queryable.
	var one int
	if err := st.DB().QueryRow("SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("database not usable: %v", err)
	}
	_ = json.Marshal
	_ = os.ErrNotExist
	_ = strings.Contains
}

func TestDeleteProjectRemovesChats(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := &model.Project{ID: model.NewID("prj"), Name: "chat-cleanup", Path: t.TempDir()}
	if err := st.CreateProject(p); err != nil {
		t.Fatal(err)
	}
	sess := &model.ChatSession{UserID: "usr_admin", ProjectID: p.ID, Title: "about project", Provider: "opencode-go", Model: "deepseek"}
	if err := st.CreateChatSession(sess); err != nil {
		t.Fatal(err)
	}
	if err := st.AddChatMessage(&model.ChatMessage{ID: model.NewID("msg"), SessionID: sess.ID, Role: "user", Content: "hello"}); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteProject(p.ID); err != nil {
		t.Fatalf("delete project: %v", err)
	}
	if _, err := st.GetChatSession(sess.ID); err == nil {
		t.Fatalf("chat session for deleted project still exists")
	}
	msgs, err := st.ListChatMessages(sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 0 {
		t.Fatalf("chat messages for deleted project still exist: %d", len(msgs))
	}
}
