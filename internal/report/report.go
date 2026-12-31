package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"vulnera/internal/cve"
	"vulnera/internal/model"
)

const (
	KindExecutive = "executive"
	KindTechnical = "technical"

	FormatJSON     = "json"
	FormatSARIF    = "sarif"
	FormatCSV      = "csv"
	FormatMarkdown = "markdown"
	FormatHTML     = "html"
	FormatXML      = "xml"
	FormatPDF      = "pdf"
	FormatSBOM     = "sbom"
)

type Branding struct {
	OrgName string
	Color   string
}

type Input struct {
	Scan        model.Scan
	Project     *model.Project
	Findings    []model.Finding
	GeneratedAt time.Time
	Branding    Branding
	Baseline    *model.Scan
}

func NormalizeKind(k string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "", "exec", "executive":
		return KindExecutive, nil
	case "tech", "technical":
		return KindTechnical, nil
	}
	return "", fmt.Errorf("unsupported report kind %q (use exec or tech)", k)
}

func NormalizeFormat(f string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "json":
		return FormatJSON, nil
	case "sarif":
		return FormatSARIF, nil
	case "csv":
		return FormatCSV, nil
	case "md", "markdown":
		return FormatMarkdown, nil
	case "html", "htm":
		return FormatHTML, nil
	case "xml":
		return FormatXML, nil
	case "pdf":
		return FormatPDF, nil
	case "sbom", "cyclonedx", "cdx":
		return FormatSBOM, nil
	case "":
		return FormatJSON, nil
	}
	return "", fmt.Errorf("unsupported report format %q", f)
}

// Build renders a report in the requested format and kind. Output is
// deterministic, uses plain technical English, and ends with a trailing
// newline.
func Build(kind, format string, in Input) ([]byte, error) {
	k, err := NormalizeKind(kind)
	if err != nil {
		return nil, err
	}
	f, err := NormalizeFormat(format)
	if err != nil {
		return nil, err
	}
	doc := prepareDocument(k, in)
	switch f {
	case FormatJSON:
		return buildJSON(doc)
	case FormatSARIF:
		return buildSARIF(doc)
	case FormatCSV:
		return buildCSV(doc)
	case FormatMarkdown:
		return buildMarkdown(doc)
	case FormatHTML:
		return buildHTML(doc)
	case FormatXML:
		return buildXML(doc)
	case FormatPDF:
		return buildPDF(doc)
	case FormatSBOM:
		return buildSBOM(doc, in)
	}
	return nil, fmt.Errorf("unsupported report format %q", f)
}

func WriteFile(path, kind, format string, in Input) (int64, error) {
	data, err := Build(kind, format, in)
	if err != nil {
		return 0, err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return 0, err
		}
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return 0, err
	}
	return int64(len(data)), nil
}

type Document struct {
	Kind        string          `json:"kind"`
	GeneratedAt time.Time       `json:"generated_at"`
	Branding    Branding        `json:"branding"`
	Project     *model.Project  `json:"project,omitempty"`
	Scan        model.Scan      `json:"scan"`
	Summary     model.Summary   `json:"summary"`
	Findings    []model.Finding `json:"findings,omitempty"`
	TopFindings []model.Finding `json:"top_findings,omitempty"`
	Priorities  []CategoryCount `json:"remediation_priorities,omitempty"`
	Posture     string          `json:"posture"`
	Baseline    *model.Scan     `json:"baseline,omitempty"`
	Compliance  []ComplianceRow `json:"compliance,omitempty"`
	CVEs        []model.CVEInfo `json:"cves,omitempty"`
}

type ComplianceRow struct {
	Framework string `json:"framework"`
	Control   string `json:"control"`
	Name      string `json:"name"`
	Findings  int    `json:"findings"`
	Open      int    `json:"open"`
	Highest   string `json:"highest,omitempty"`
}

type CategoryCount struct {
	Category string `json:"category"`
	Count    int    `json:"count"`
}

func prepareDocument(kind string, in Input) *Document {
	findings := make([]model.Finding, len(in.Findings))
	for i := range in.Findings {
		findings[i] = cleanFinding(in.Findings[i])
	}
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := model.SeverityRank(findings[i].Severity), model.SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Location.File != findings[j].Location.File {
			return findings[i].Location.File < findings[j].Location.File
		}
		if findings[i].Location.Line != findings[j].Location.Line {
			return findings[i].Location.Line < findings[j].Location.Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	summary := computeSummary(findings)
	if in.Scan.Summary != nil {
		// Prefer stored summary counts when present, but keep final finding list consistent.
		summary = *in.Scan.Summary
		if summary.Total == 0 && len(findings) > 0 {
			summary = computeSummary(findings)
		}
	}
	gen := in.GeneratedAt
	if gen.IsZero() {
		if in.Scan.FinishedAt != nil && !in.Scan.FinishedAt.IsZero() {
			gen = *in.Scan.FinishedAt
		} else if !in.Scan.CreatedAt.IsZero() {
			gen = in.Scan.CreatedAt
		} else {
			gen = time.Unix(0, 0).UTC()
		}
	}
	scan := in.Scan
	scan.Summary = &summary
	doc := &Document{
		Kind:        kind,
		GeneratedAt: gen.UTC(),
		Branding:    in.Branding,
		Project:     cleanProject(in.Project),
		Scan:        scan,
		Summary:     summary,
		Posture:     postureLabel(summary.RiskScore),
		Baseline:    in.Baseline,
	}
	if kind == KindTechnical {
		doc.Findings = findings
	} else {
		doc.TopFindings = findings
		if len(doc.TopFindings) > 15 {
			doc.TopFindings = doc.TopFindings[:15]
		}
	}
	counts := map[string]int{}
	for _, f := range findings {
		if f.Status == model.StatusRejected || f.Status == model.StatusFixed {
			continue
		}
		cat := f.Category
		if cat == "" {
			cat = "other"
		}
		counts[cat]++
	}
	for cat, n := range counts {
		doc.Priorities = append(doc.Priorities, CategoryCount{Category: cat, Count: n})
	}
	sort.Slice(doc.Priorities, func(i, j int) bool {
		if doc.Priorities[i].Count != doc.Priorities[j].Count {
			return doc.Priorities[i].Count > doc.Priorities[j].Count
		}
		return doc.Priorities[i].Category < doc.Priorities[j].Category
	})
	doc.Compliance = buildCompliance(findings)
	cveNames := map[string]string{}
	if doc.Project != nil && doc.Project.ID != "" {
		cveNames[doc.Project.ID] = doc.Project.Name
	}
	exposure := cve.Aggregate(findings, cve.Options{ProjectNames: cveNames})
	doc.CVEs = exposure.Items
	return doc
}

func computeSummary(findings []model.Finding) model.Summary {
	s := model.Summary{
		Total:      len(findings),
		BySeverity: map[string]int{},
		ByStatus:   map[string]int{},
		ByEngine:   map[string]int{},
	}
	for _, f := range findings {
		s.BySeverity[f.Severity]++
		s.ByStatus[f.Status]++
		s.ByEngine[f.Engine]++
		if f.Status == model.StatusConfirmed || f.Status == model.StatusHighConfidence || f.Status == model.StatusPotential || f.Status == model.StatusNeedsInvestigation {
			s.Open++
		}
		if f.Status == model.StatusConfirmed {
			s.Confirmed++
		}
	}
	s.RiskScore = s.ComputeRiskScore()
	return s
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

func cleanFinding(f model.Finding) model.Finding {
	f.Title = cleanText(f.Title)
	f.Description = cleanText(f.Description)
	f.Impact = cleanText(f.Impact)
	f.Remediation = cleanText(f.Remediation)
	f.FixExample = extractFences(cleanText(f.FixExample))
	f.Code = cleanText(f.Code)
	f.Source = cleanText(f.Source)
	f.Sink = cleanText(f.Sink)
	if f.Patch != nil {
		p := *f.Patch
		p.Diff = cleanText(p.Diff)
		p.Summary = cleanText(p.Summary)
		f.Patch = &p
	}
	for i := range f.Evidence {
		f.Evidence[i].Content = cleanText(f.Evidence[i].Content)
	}
	return f
}

func cleanProject(p *model.Project) *model.Project {
	if p == nil {
		return nil
	}
	cp := *p
	cp.Description = cleanText(cp.Description)
	cp.Name = cleanText(cp.Name)
	return &cp
}

func cleanText(s string) string {
	if s == "" {
		return s
	}
	s = strings.ReplaceAll(s, "\u2014", "-")
	s = strings.ReplaceAll(s, "\u2013", "-")
	return s
}

func ensureNewline(b []byte) []byte {
	if len(b) == 0 {
		return []byte("\n")
	}
	if b[len(b)-1] != '\n' {
		b = append(b, '\n')
	}
	return b
}

func formatInt(n int) string {
	s := fmt.Sprintf("%d", n)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	var out []byte
	for i, c := range []byte(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, c)
	}
	if neg {
		return "-" + string(out)
	}
	return string(out)
}

func formatPercent(v float64) string { return fmt.Sprintf("%.1f%%", v*100) }

func formatDurationMS(ms int64) string {
	if ms < 0 {
		ms = 0
	}
	if ms < 60000 {
		return fmt.Sprintf("%.2fs", float64(ms)/1000)
	}
	totalSec := ms / 1000
	return fmt.Sprintf("%dm %ds", totalSec/60, totalSec%60)
}

func firstCWE(f model.Finding) string {
	if len(f.CWEs) > 0 {
		return f.CWEs[0]
	}
	return ""
}

func locationLabel(f model.Finding) string {
	if f.Location.File == "" {
		return "n/a"
	}
	if f.Location.Line > 0 {
		return fmt.Sprintf("%s:%d", f.Location.File, f.Location.Line)
	}
	return f.Location.File
}

func buildJSON(doc *Document) ([]byte, error) {
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return ensureNewline(b), nil
}

func execSummaryLines(doc *Document) []string {
	s := doc.Summary
	name := projectName(doc)
	lines := []string{
		fmt.Sprintf("Vulnera %s report", doc.Kind),
		"",
		fmt.Sprintf("Project: %s", name),
		fmt.Sprintf("Scan: %s", doc.Scan.ID),
		fmt.Sprintf("Generated: %s", doc.GeneratedAt.Format(time.RFC3339)),
		fmt.Sprintf("Posture: %s (risk score %.1f)", doc.Posture, s.RiskScore),
		"",
		"Summary",
		fmt.Sprintf("Total findings: %s", formatInt(s.Total)),
		fmt.Sprintf("Open findings: %s", formatInt(s.Open)),
		fmt.Sprintf("Confirmed: %s", formatInt(s.Confirmed)),
		fmt.Sprintf("Files scanned: %s", formatInt(s.FilesScanned)),
		fmt.Sprintf("Lines scanned: %s", formatInt(s.LinesScanned)),
		fmt.Sprintf("Duration: %s", formatDurationMS(s.DurationMS)),
		"",
		"Severity",
		fmt.Sprintf("critical %d  high %d  medium %d  low %d  info %d",
			s.BySeverity[model.SeverityCritical], s.BySeverity[model.SeverityHigh],
			s.BySeverity[model.SeverityMedium], s.BySeverity[model.SeverityLow], s.BySeverity[model.SeverityInfo]),
		"",
		"Status",
		fmt.Sprintf("confirmed %d  high_confidence %d  potential %d  needs_investigation %d  rejected %d  fixed %d",
			s.ByStatus[model.StatusConfirmed], s.ByStatus[model.StatusHighConfidence],
			s.ByStatus[model.StatusPotential], s.ByStatus[model.StatusNeedsInvestigation],
			s.ByStatus[model.StatusRejected], s.ByStatus[model.StatusFixed]),
		"",
		"Remediation priorities",
	}
	if len(doc.Priorities) == 0 {
		lines = append(lines, "No open findings.")
	} else {
		for i, p := range doc.Priorities {
			if i >= 10 {
				break
			}
			lines = append(lines, fmt.Sprintf("%d. %s (%d)", i+1, p.Category, p.Count))
		}
	}
	lines = append(lines, "", "Top concerns")
	if len(doc.TopFindings) == 0 {
		lines = append(lines, "No findings.")
	} else {
		for i, f := range doc.TopFindings {
			if i >= 10 {
				break
			}
			lines = append(lines, fmt.Sprintf("%s  %s  %s  %s  %s", strings.ToUpper(f.Severity), f.RuleID, locationLabel(f), firstCWE(f), f.Title))
		}
	}
	return lines
}

// codebaseRepository returns the repository URL when available, otherwise a
// plain description of where the scanned code came from.
func codebaseRepository(doc *Document) string {
	if doc.Project == nil {
		return "n/a"
	}
	p := doc.Project
	if v := strings.TrimSpace(p.RepoURL); v != "" {
		return v
	}
	switch strings.ToLower(strings.TrimSpace(p.SourceType)) {
	case "upload":
		if v := strings.TrimSpace(p.SourceRef); v != "" {
			return "Uploaded archive: " + v
		}
		return "Uploaded archive"
	case "git":
		return "Git repository (URL not recorded)"
	default:
		return "Local codebase"
	}
}

// codebaseLocation returns the filesystem path or archived source reference
// for the scanned codebase.
func codebaseLocation(doc *Document) string {
	if doc.Project == nil {
		return "n/a"
	}
	if v := strings.TrimSpace(doc.Project.Path); v != "" {
		return v
	}
	if v := strings.TrimSpace(doc.Project.SourceRef); v != "" {
		return v
	}
	return "n/a"
}

// codebaseRevision returns the branch/commit/archive reference when recorded.
func codebaseRevision(doc *Document) string {
	if doc.Project != nil {
		if v := strings.TrimSpace(doc.Project.SourceRef); v != "" {
			return v
		}
	}
	return "n/a"
}

// scanDoneAt is the best available scan completion timestamp.
func scanDoneAt(doc *Document) time.Time {
	if doc.Scan.FinishedAt != nil && !doc.Scan.FinishedAt.IsZero() {
		return *doc.Scan.FinishedAt
	}
	if doc.Scan.StartedAt != nil && !doc.Scan.StartedAt.IsZero() {
		return *doc.Scan.StartedAt
	}
	return doc.Scan.CreatedAt
}

// scanDateLabel formats when the scan itself was run (not when the report was
// generated).
func scanDateLabel(doc *Document) string {
	t := scanDoneAt(doc)
	if t.IsZero() {
		return "n/a"
	}
	return t.Format("02 Jan 2006 15:04 UTC")
}

// scanDurationLabel formats how long the scan took.
func scanDurationLabel(doc *Document) string {
	if doc.Scan.DurationMS <= 0 {
		return "n/a"
	}
	return formatDurationMS(doc.Scan.DurationMS)
}

func projectName(doc *Document) string {
	if doc.Project != nil && doc.Project.Name != "" {
		return doc.Project.Name
	}
	if doc.Branding.OrgName != "" {
		return doc.Branding.OrgName
	}
	if doc.Scan.ProjectID != "" {
		return doc.Scan.ProjectID
	}
	return "n/a"
}

func randMissing() string { return "n/a" }

var _ = utf8.RuneCountInString
