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
