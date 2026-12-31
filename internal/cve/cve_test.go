package cve

import (
	"strings"
	"testing"

	"vulnera/internal/model"
)

func pkgFinding(id, project, sev, name, version, fixed string, advisories []string, exploit bool) model.Finding {
	return model.Finding{
		ID: id, ProjectID: project, Engine: model.EngineSCA, RuleID: "SCA-VULN",
		Title: "Vulnerable dependency " + name, Severity: sev, Status: model.StatusConfirmed,
		Category: "vulnerable_dependency",
		Package:  &model.PackageRef{Ecosystem: "PyPI", Name: name, Version: version, FixedVersion: fixed, AdvisoryIDs: advisories, ExploitKnown: exploit},
	}
}

func TestAggregateEnrichesCVEIntel(t *testing.T) {
	fs := []model.Finding{
		pkgFinding("f1", "prj_a", "high", "requests", "2.19.0", "2.31.0", []string{"GHSA-vuln-requests-0001", "CVE-2024-0001"}, false),
		pkgFinding("f2", "prj_b", "critical", "requests", "2.19.0", "2.31.0", []string{"CVE-2024-0001"}, true),
	}
	advs := []model.Advisory{{ID: "GHSA-vuln-requests-0001", Aliases: []string{"CVE-2024-0001"}, Summary: "Requests HTTP request smuggling and information disclosure", Severity: "critical", Source: "osv", FixedVersion: "2.31.0"}}
	kev := []model.KEVEntry{{CVEID: "CVE-2024-0001", RequiredAction: "Apply updates per vendor instructions.", KnownRansomware: "Known"}}
	exp := Aggregate(fs, Options{
		ProjectNames: map[string]string{"prj_a": "alpha", "prj_b": "beta"},
		Advisories:   advs, KEV: kev,
	})
	if exp.Totals.Unique != 1 || exp.Totals.Projects != 2 {
		t.Fatalf("totals = %+v", exp.Totals)
	}
	if len(exp.Items) != 1 {
		t.Fatalf("items = %+v", exp.Items)
	}
	it := exp.Items[0]
	if it.CVE != "CVE-2024-0001" {
		t.Fatalf("canonical cve = %s", it.CVE)
	}
	if len(it.Aliases) != 1 || it.Aliases[0] != "GHSA-vuln-requests-0001" {
		t.Fatalf("aliases = %v", it.Aliases)
	}
	if it.Severity != "critical" || !it.KEV || !it.Exploited || !it.Ransomware {
		t.Fatalf("enrichment flags wrong: %+v", it)
	}
	if !strings.Contains(strings.Join(it.Sources, ","), "OSV") || !strings.Contains(strings.Join(it.Sources, ","), "CISA KEV") {
		t.Fatalf("sources missing: %v", it.Sources)
	}
	if it.ProjectCount != 2 || len(exp.ByProject) != 2 {
		t.Fatalf("project stats: count=%d rows=%d", it.ProjectCount, len(exp.ByProject))
	}
	if !strings.Contains(it.Remediation, "Upgrade requests 2.19.0 to 2.31.0") || !strings.Contains(it.Remediation, "CISA KEV required action") {
		t.Fatalf("remediation = %q", it.Remediation)
	}
	if it.Type != "Information disclosure" && it.Type != "Vulnerable dependency" && it.Type != "HTTP request smuggling" {
		t.Fatalf("type = %s", it.Type)
	}
	// TSV/UI source counts must include advisory, engine and KEV labels.
	found := map[string]bool{}
	for _, s := range exp.Sources {
		found[s.Name] = true
	}
	for _, want := range []string{"OSV", "CISA KEV", "Built-in SCA", "GitHub Advisory"} {
		if !found[want] {
			t.Fatalf("source %q missing from %+v", want, exp.Sources)
		}
	}
}

func TestAggregateGHSAOnlyAndTypeClassification(t *testing.T) {
	fs := []model.Finding{pkgFinding("f3", "p", "medium", "flask", "0.12.0", "", []string{"GHSA-xxxx"}, false)}
	exp := Aggregate(fs, Options{ProjectNames: map[string]string{"p": "proj"}})
	if len(exp.Items) != 1 || exp.Items[0].CVE != "GHSA-XXXX" {
		t.Fatalf("expected GHSA canonical key, got %+v", exp.Items)
	}
	cases := map[string]string{
		"Remote code execution in parser":   "Remote code execution",
		"SQL injection in login":            "SQL injection",
		"Denial of service via crafted XML": "Denial of service",
		"Path traversal in file handler":    "Path traversal",
	}
	for text, want := range cases {
		if got := ClassifyType(text); got != want {
			t.Fatalf("ClassifyType(%q) = %q want %q", text, got, want)
		}
	}
}
