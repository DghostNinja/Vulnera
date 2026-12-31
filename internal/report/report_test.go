package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"vulnera/internal/model"
)

func sampleInput() Input {
	finished := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return Input{
		Scan: model.Scan{
			ID: "scan_test", ProjectID: "prj_test", Types: []string{"sast", "secrets"},
			Status: "completed", Path: "/repo", FinishedAt: &finished, DurationMS: 1240,
			Summary: &model.Summary{
				Total: 2, Open: 2, Confirmed: 1, BySeverity: map[string]int{"critical": 1, "high": 1},
				ByStatus:  map[string]int{"confirmed": 1, "potential": 1},
				ByEngine:  map[string]int{"sast": 1, "secrets": 1},
				RiskScore: 55.5, FilesScanned: 12, LinesScanned: 340, DurationMS: 1240,
			},
		},
		Project: &model.Project{ID: "prj_test", Name: "demo"},
		Findings: []model.Finding{
			{
				ID: "fnd_1", Fingerprint: "fp1", Engine: model.EngineSAST, RuleID: "SAST-SQLI",
				Category: "sql_injection", Title: "SQL injection", Severity: model.SeverityCritical,
				Status: model.StatusConfirmed, Confidence: 90, CWEs: []string{"CWE-89"},
				Location:    model.Location{File: "app.py", Line: 12, EndLine: 12},
				Description: "Bad query with <script>", Remediation: "Use parameters", Code: "cursor.execute(q)",
				Evidence: []model.Evidence{{Kind: "code", Content: "cursor.execute(q)", File: "app.py", Line: 12}},
				Verification: &model.Verification{Method: "deterministic", IndependentStatus: model.StatusConfirmed,
					Checks: []model.VerifyCheck{{Name: "pattern_present", Passed: true}}, VerifiedAt: finished},
			},
			{
				ID: "fnd_2", Fingerprint: "fp2", Engine: model.EngineSecrets, RuleID: "SEC-AWS-AK",
				Category: "hardcoded_secret", Title: "AWS key \u2014 exposed", Severity: model.SeverityHigh,
				Status: model.StatusPotential, Confidence: 55, CWEs: []string{"CWE-798"},
				Location:    model.Location{File: "config.py", Line: 3},
				Description: "Hardcoded key", Evidence: []model.Evidence{{Kind: "code", Content: "KEY = AKIA****ZZ", Redacted: true}},
			},
		},
		Branding:    Branding{OrgName: "Acme", Color: "#4F8CFF"},
		GeneratedAt: finished,
	}
}

func TestAllFormatsAreDeterministicAndEndWithNewline(t *testing.T) {
	formats := []string{"json", "sarif", "csv", "markdown", "html", "xml", "pdf"}
	for _, format := range formats {
		for _, kind := range []string{KindExecutive, KindTechnical} {
			a, err := Build(kind, format, sampleInput())
			if err != nil {
				t.Fatalf("%s/%s build: %v", kind, format, err)
			}
			b, err := Build(kind, format, sampleInput())
			if err != nil {
				t.Fatalf("%s/%s build second: %v", kind, format, err)
			}
			if !bytes.Equal(a, b) {
				t.Errorf("%s/%s output is not deterministic", kind, format)
			}
			if len(a) == 0 || a[len(a)-1] != '\n' {
				t.Errorf("%s/%s output missing trailing newline", kind, format)
			}
			if format != FormatPDF {
				text := string(a)
				if strings.Contains(text, "\u2014") || strings.Contains(text, "\u2013") {
					t.Errorf("%s/%s contains em or en dash", kind, format)
				}
			}
		}
	}
}

func TestJSONCSVXMLAndSARIFContent(t *testing.T) {
	data, err := Build(KindTechnical, FormatJSON, sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("json: %v", err)
	}
	if doc.Kind != KindTechnical || len(doc.Findings) != 2 || doc.Findings[0].Severity != model.SeverityCritical {
		t.Fatalf("unexpected json doc: kind=%s findings=%d", doc.Kind, len(doc.Findings))
	}
	if strings.Contains(string(data), "\u2014") {
		t.Errorf("json contains em dash")
	}

	exec, err := Build(KindExecutive, FormatJSON, sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	var execDoc Document
	if err := json.Unmarshal(exec, &execDoc); err != nil {
		t.Fatal(err)
	}
	if len(execDoc.Findings) != 0 || len(execDoc.TopFindings) != 2 {
		t.Fatalf("executive json should contain top findings only, got findings=%d top=%d", len(execDoc.Findings), len(execDoc.TopFindings))
	}

	csvData, err := Build(KindTechnical, FormatCSV, sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(csvData)).ReadAll()
	if err != nil {
		t.Fatalf("csv: %v", err)
	}
	if len(rows) != 3 || rows[0][0] != "id" || rows[1][2] != "SAST-SQLI" {
		t.Fatalf("unexpected csv rows: %v", rows)
	}

	xmlData, err := Build(KindTechnical, FormatXML, sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	var xr struct {
		Kind     string `xml:"kind,attr"`
		Findings []struct {
			RuleID string `xml:"rule_id"`
		} `xml:"findings>finding"`
	}
	if err := xml.Unmarshal(xmlData, &xr); err != nil {
		t.Fatalf("xml: %v", err)
	}
	if xr.Kind != KindTechnical || len(xr.Findings) != 2 || xr.Findings[0].RuleID != "SAST-SQLI" {
		t.Fatalf("unexpected xml: %+v", xr)
	}

	sarifData, err := Build(KindTechnical, FormatSARIF, sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	var sarif sarifReport
	if err := json.Unmarshal(sarifData, &sarif); err != nil {
		t.Fatalf("sarif json: %v", err)
	}
	if sarif.Version != "2.1.0" || sarif.Schema == "" || len(sarif.Runs) != 1 {
		t.Fatalf("unexpected sarif root: %+v", sarif)
	}
	run := sarif.Runs[0]
	if run.Tool.Driver.Name != "Vulnera" || len(run.Results) != 2 || len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("unexpected sarif run: %+v", run)
	}
	if run.Results[0].Level != "error" || len(run.Results[0].Locations) != 1 {
		t.Fatalf("unexpected sarif result: %+v", run.Results[0])
	}
	loc := run.Results[0].Locations[0].PhysicalLocation
	if loc.ArtifactLocation["uri"] != "app.py" || loc.Region["startLine"] != 12 {
		t.Fatalf("unexpected sarif location: %+v", loc)
	}
}

func TestHTMLMarkdownAndPDF(t *testing.T) {
	htmlData, err := Build(KindTechnical, FormatHTML, sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	htmlText := string(htmlData)
	if !strings.Contains(htmlText, "<!DOCTYPE html>") || !strings.Contains(htmlText, "SQL injection") {
		t.Fatalf("html missing expected content")
	}
	if strings.Contains(htmlText, "<script>") || !strings.Contains(htmlText, "&lt;script&gt;") {
		t.Fatalf("html did not escape finding content")
	}
	if strings.Contains(htmlText, "http://") || strings.Contains(htmlText, "https://cdn") {
		t.Fatalf("html must be standalone without external assets")
	}

	md, err := Build(KindTechnical, FormatMarkdown, sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	mdText := string(md)
	if !strings.Contains(mdText, "# Acme security report") || !strings.Contains(mdText, "Evidence") || !strings.Contains(mdText, "Remediation") {
		t.Fatalf("markdown missing technical sections")
	}

	pdf, err := Build(KindExecutive, FormatPDF, sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	pdfText := string(pdf)
	if !strings.HasPrefix(pdfText, "%PDF-1.4\n") || !strings.Contains(pdfText, "/Type /Catalog") || !strings.Contains(pdfText, "xref") || !strings.HasSuffix(pdfText, "%%EOF\n") {
		t.Fatalf("invalid pdf structure")
	}
	if !strings.Contains(pdfText, "Security Assessment Report") || !strings.Contains(pdfText, "Acme") {
		t.Fatalf("pdf missing title or organization")
	}
}

func TestNormalizeFormatAndKind(t *testing.T) {
	if k, err := NormalizeKind("tech"); err != nil || k != KindTechnical {
		t.Fatalf("kind tech -> %s %v", k, err)
	}
	if f, err := NormalizeFormat("md"); err != nil || f != FormatMarkdown {
		t.Fatalf("format md -> %s %v", f, err)
	}
	if _, err := NormalizeFormat("docx"); err == nil {
		t.Fatalf("expected unsupported format error")
	}
	if _, err := NormalizeKind("weird"); err == nil {
		t.Fatalf("expected unsupported kind error")
	}
}

func TestRemediationFormattingAndStyledReports(t *testing.T) {
	blocks := parseStructured("What is wrong: concat\n- one item\n1. step one\n\n```python\ncursor.execute(q)\n```\nRefs: `CWE-89`")
	kinds := []string{}
	for _, b := range blocks {
		kinds = append(kinds, b.Kind)
	}
	joined := strings.Join(kinds, ",")
	for _, want := range []string{"label", "bullet", "step", "code"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing block kind %s in %s", want, joined)
		}
	}
	for _, b := range blocks {
		if b.Kind != "code" && strings.Contains(b.Text, "`") {
			t.Fatalf("inline backtick not stripped: %+v", b)
		}
	}
	if got := extractFences("```python\nprint(1)\n```"); got != "print(1)" {
		t.Fatalf("extractFences = %q", got)
	}
	htmlData, err := Build(KindTechnical, FormatHTML, sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	h := string(htmlData)
	if !strings.Contains(h, "Security Assessment Report") || !strings.Contains(h, "Severity distribution") {
		t.Fatalf("styled html missing cover or summary blocks")
	}
	pdf, err := Build(KindTechnical, FormatPDF, sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pdf), "Security Assessment Report") || !strings.Contains(string(pdf), "Executive Summary") {
		t.Fatalf("styled pdf missing cover or summary text")
	}
}
