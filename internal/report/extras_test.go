package report

import (
	"encoding/json"
	"strings"
	"testing"

	"vulnera/internal/model"
)

func TestComplianceMappingAndSBOM(t *testing.T) {
	in := sampleInput()
	in.Findings = append(in.Findings, sampleInput().Findings...)
	doc := prepareDocument(KindTechnical, in)
	if len(doc.Compliance) != 10 {
		t.Fatalf("expected 10 OWASP rows, got %d", len(doc.Compliance))
	}
	found := false
	for _, row := range doc.Compliance {
		if row.Findings > 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("no findings mapped to compliance rows: %+v", doc.Compliance)
	}
	data, err := Build(KindExecutive, FormatSBOM, in)
	if err != nil {
		t.Fatalf("sbom build: %v", err)
	}
	var bom map[string]any
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatalf("sbom is not valid json: %v", err)
	}
	if bom["bomFormat"] != "CycloneDX" || bom["specVersion"] != "1.5" {
		t.Fatalf("unexpected sbom header: %v %v", bom["bomFormat"], bom["specVersion"])
	}
	if !strings.Contains(string(data), "components") {
		t.Fatalf("sbom missing components")
	}
	// A finding carrying a package should become a CycloneDX vulnerability.
	in2 := sampleInput()
	in2.Findings = []model.Finding{{
		ID: "f1", Engine: "sca", RuleID: "SCA-VULN", Title: "Vulnerable dependency", Severity: "high",
		Status: "confirmed", Category: "vulnerable_dependency",
		Package: &model.PackageRef{Ecosystem: "PyPI", Name: "requests", Version: "2.19.0", FixedVersion: "2.31.0", Manifest: "requirements.txt", AdvisoryIDs: []string{"CVE-2024-0001"}, Direct: true},
	}}
	data2, err := Build(KindTechnical, FormatSBOM, in2)
	if err != nil {
		t.Fatalf("sbom2 build: %v", err)
	}
	var bom2 struct {
		Vulnerabilities []struct {
			ID      string `json:"id"`
			Affects []struct {
				Ref string `json:"ref"`
			} `json:"affects"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data2, &bom2); err != nil {
		t.Fatalf("sbom2 json: %v", err)
	}
	if len(bom2.Vulnerabilities) != 1 || bom2.Vulnerabilities[0].ID != "CVE-2024-0001" || len(bom2.Vulnerabilities[0].Affects) != 1 {
		t.Fatalf("expected 1 vulnerability with affect ref, got %+v", bom2.Vulnerabilities)
	}
	if !strings.Contains(bom2.Vulnerabilities[0].Affects[0].Ref, "pkg:pypi/requests@2.19.0") {
		t.Fatalf("bad purl ref: %s", bom2.Vulnerabilities[0].Affects[0].Ref)
	}
}

func TestReportIncludesCVEExposure(t *testing.T) {
	in := sampleInput()
	in.Project = &model.Project{ID: "prj_1", Name: "shop"}
	in.Findings = []model.Finding{{
		ID: "f-cve", ScanID: "scan_1", ProjectID: "prj_1", Engine: "sca", RuleID: "SCA-VULN",
		Title: "Vulnerable dependency requests", Severity: "high", Status: model.StatusConfirmed,
		Category:    "vulnerable_dependency",
		Package:     &model.PackageRef{Ecosystem: "PyPI", Name: "requests", Version: "2.19.0", FixedVersion: "2.31.0", AdvisoryIDs: []string{"CVE-2024-0001", "GHSA-test"}, ExploitKnown: true},
		Remediation: "Upgrade requests to 2.31.0 or later.",
	}}
	htmlData, err := Build(KindTechnical, FormatHTML, in)
	if err != nil {
		t.Fatal(err)
	}
	h := string(htmlData)
	for _, want := range []string{"CVE exposure", "CVE-2024-0001", "Upgrade requests 2.19.0 to 2.31.0", "Exploited"} {
		if !strings.Contains(h, want) {
			t.Fatalf("html report missing %q", want)
		}
	}
	md, err := Build(KindExecutive, FormatMarkdown, in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "## CVE exposure") || !strings.Contains(string(md), "CVE-2024-0001") {
		t.Fatalf("markdown missing CVE section: %s", string(md)[:300])
	}
	pdf, err := Build(KindExecutive, FormatPDF, in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pdf), "CVE EXPOSURE") || !strings.Contains(string(pdf), "CVE-2024-0001") {
		t.Fatalf("pdf missing CVE exposure")
	}
}
