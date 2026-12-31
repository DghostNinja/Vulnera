package report

import (
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"strings"

	"vulnera/internal/model"
)

func buildCSV(doc *Document) ([]byte, error) {
	findings := doc.Findings
	if len(findings) == 0 && len(doc.TopFindings) > 0 {
		findings = doc.TopFindings
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{
		"id", "engine", "rule_id", "category", "title", "severity", "status", "confidence",
		"file", "line", "end_line", "cwe", "owasp", "package", "version", "fixed_version",
		"description", "remediation", "source", "sink", "fingerprint",
	})
	for _, f := range findings {
		pkg, ver, fixed := "", "", ""
		if f.Package != nil {
			pkg, ver, fixed = f.Package.Name, f.Package.Version, f.Package.FixedVersion
		}
		_ = w.Write([]string{
			f.ID, f.Engine, f.RuleID, f.Category, f.Title, f.Severity, f.Status, fmt.Sprintf("%d", f.Confidence),
			f.Location.File, intStr(f.Location.Line), intStr(f.Location.EndLine),
			strings.Join(f.CWEs, " "), f.OWASP, pkg, ver, fixed,
			f.Description, f.Remediation, f.Source, f.Sink, f.Fingerprint,
		})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return ensureNewline(buf.Bytes()), nil
}

func intStr(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%d", n)
}

func markdownCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func buildMarkdown(doc *Document) ([]byte, error) {
	var b strings.Builder
	org := doc.Branding.OrgName
	if org == "" {
		org = "Vulnera"
	}
	fmt.Fprintf(&b, "# %s security report\n\n", org)
	fmt.Fprintf(&b, "- Kind: %s\n", doc.Kind)
	fmt.Fprintf(&b, "- Project: %s\n", markdownCell(projectName(doc)))
	fmt.Fprintf(&b, "- Repository: %s\n", markdownCell(codebaseRepository(doc)))
	fmt.Fprintf(&b, "- Codebase location: %s\n", markdownCell(codebaseLocation(doc)))
	fmt.Fprintf(&b, "- Branch / source ref: %s\n", markdownCell(codebaseRevision(doc)))
	fmt.Fprintf(&b, "- Scan: %s\n", doc.Scan.ID)
	fmt.Fprintf(&b, "- Scan date: %s\n", scanDateLabel(doc))
	fmt.Fprintf(&b, "- Scan duration: %s\n", scanDurationLabel(doc))
	fmt.Fprintf(&b, "- Report generated: %s\n", doc.GeneratedAt.Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(&b, "- Posture: %s (risk score %.1f)\n\n", doc.Posture, doc.Summary.RiskScore)

	s := doc.Summary
	b.WriteString("## Summary\n\n")
	b.WriteString("| Metric | Value |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| Total findings | %s |\n", formatInt(s.Total))
	fmt.Fprintf(&b, "| Open findings | %s |\n", formatInt(s.Open))
	fmt.Fprintf(&b, "| Confirmed | %s |\n", formatInt(s.Confirmed))
	fmt.Fprintf(&b, "| Files scanned | %s |\n", formatInt(s.FilesScanned))
	fmt.Fprintf(&b, "| Lines scanned | %s |\n", formatInt(s.LinesScanned))
	fmt.Fprintf(&b, "| Duration | %s |\n\n", formatDurationMS(s.DurationMS))

	b.WriteString("### Severity\n\n")
	b.WriteString("| Severity | Count |\n| --- | --- |\n")
	for _, sev := range model.AllSeverities() {
		fmt.Fprintf(&b, "| %s | %d |\n", sev, s.BySeverity[sev])
	}
	b.WriteString("\n### Status\n\n")
	b.WriteString("| Status | Count |\n| --- | --- |\n")
	for _, st := range model.AllStatuses() {
		fmt.Fprintf(&b, "| %s | %d |\n", st, s.ByStatus[st])
	}
	b.WriteString("\n### Remediation priorities\n\n")
	if len(doc.Priorities) == 0 {
		b.WriteString("No open findings.\n")
	} else {
		b.WriteString("| Category | Open findings |\n| --- | --- |\n")
		for i, p := range doc.Priorities {
			if i >= 10 {
				break
			}
			fmt.Fprintf(&b, "| %s | %d |\n", markdownCell(p.Category), p.Count)
		}
	}
	b.WriteString("\n")

	if len(doc.CVEs) > 0 {
		b.WriteString("## CVE exposure\n\n")
		b.WriteString("| CVE | Name | Type | Severity | Package | Fixed | Exploited | Remediation |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, c := range doc.CVEs {
			var pkgs []string
			for _, p := range c.Packages {
				pkgs = append(pkgs, p.Name+" "+p.Version)
			}
			expl := "no"
			if c.Exploited || c.KEV {
				expl = "yes"
			}
			aliases := ""
			if len(c.Aliases) > 0 {
				aliases = " (" + strings.Join(c.Aliases, ", ") + ")"
			}
			fmt.Fprintf(&b, "| %s%s | %s | %s | %s | %s | %s | %s | %s |\n",
				markdownCell(c.CVE), markdownCell(aliases), markdownCell(c.Title), markdownCell(c.Type), markdownCell(c.Severity),
				markdownCell(strings.Join(pkgs, ", ")), markdownCell(c.FixedVersion), expl, markdownCell(c.Remediation))
		}
		b.WriteString("\n")
	}

	findings := doc.Findings
	if doc.Kind != KindTechnical {
		findings = doc.TopFindings
		b.WriteString("## Top concerns\n\n")
	} else {
		b.WriteString("## Findings\n\n")
	}
	if len(findings) == 0 {
		b.WriteString("No findings.\n")
		return ensureNewline([]byte(b.String())), nil
	}
	b.WriteString("| Severity | Status | Rule | Location | CWE | Title |\n| --- | --- | --- | --- | --- | --- |\n")
	for _, f := range findings {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
			f.Severity, f.Status, markdownCell(f.RuleID), markdownCell(locationLabel(f)),
			markdownCell(firstCWE(f)), markdownCell(f.Title))
	}
	b.WriteString("\n")
	if doc.Kind == KindTechnical {
		for _, f := range findings {
			fmt.Fprintf(&b, "### %s: %s\n\n", strings.ToUpper(f.Severity), f.Title)
			fmt.Fprintf(&b, "- Rule: %s\n", f.RuleID)
			fmt.Fprintf(&b, "- Engine: %s\n", f.Engine)
			fmt.Fprintf(&b, "- Category: %s\n", f.Category)
			fmt.Fprintf(&b, "- Location: %s\n", locationLabel(f))
			fmt.Fprintf(&b, "- Status: %s (confidence %d)\n", f.Status, f.Confidence)
			if len(f.CWEs) > 0 {
				fmt.Fprintf(&b, "- CWE: %s\n", strings.Join(f.CWEs, ", "))
			}
			if f.OWASP != "" {
				fmt.Fprintf(&b, "- OWASP: %s\n", f.OWASP)
			}
			fmt.Fprintf(&b, "- Fingerprint: %s\n\n", f.Fingerprint)
			if f.Description != "" {
				fmt.Fprintf(&b, "%s\n\n", f.Description)
			}
			if f.Impact != "" {
				fmt.Fprintf(&b, "**Impact:** %s\n\n", f.Impact)
			}
			if f.Source != "" || f.Sink != "" {
				fmt.Fprintf(&b, "**Source:** %s  \n**Sink:** %s\n\n", f.Source, f.Sink)
			}
			if len(f.ExecutionPath) > 0 {
				fmt.Fprintf(&b, "**Execution path:** %s\n\n", strings.Join(f.ExecutionPath, " -> "))
			}
			if f.Code != "" {
				fmt.Fprintf(&b, "```\n%s\n```\n\n", f.Code)
			}
			for _, ev := range f.Evidence {
				fmt.Fprintf(&b, "**Evidence (%s):** %s\n\n", ev.Kind, mdCodeFence(ev.Content))
			}
			if f.Package != nil {
				fmt.Fprintf(&b, "**Package:** %s %s (%s), fixed: %s\n\n", f.Package.Name, f.Package.Version, f.Package.Ecosystem, nonEmpty(f.Package.FixedVersion, "n/a"))
			}
			if f.Remediation != "" {
				fmt.Fprintf(&b, "**Remediation:**\n\n%s\n\n", f.Remediation)
			}
			if f.FixExample != "" {
				fmt.Fprintf(&b, "**Fix example:**\n\n```\n%s\n```\n\n", f.FixExample)
			}
			if f.Verification != nil {
				fmt.Fprintf(&b, "**Verification:** %s (method %s)\n\n", nonEmpty(f.Verification.IndependentStatus, "n/a"), f.Verification.Method)
				for _, ch := range f.Verification.Checks {
					state := "failed"
					if ch.Passed {
						state = "passed"
					}
					fmt.Fprintf(&b, "- %s: %s%s\n", ch.Name, state, optDetail(ch.Detail))
				}
				b.WriteString("\n")
			}
			if len(f.References) > 0 {
				b.WriteString("**References:**\n\n")
				for _, r := range f.References {
					fmt.Fprintf(&b, "- %s\n", r)
				}
				b.WriteString("\n")
			}
		}
	}
	if doc.Baseline != nil {
		fmt.Fprintf(&b, "## Baseline comparison\n\nBaseline scan: %s\n\n", doc.Baseline.ID)
		fixed := 0
		existing := 0
		for _, f := range findings {
			switch f.BaselineDelta {
			case "fixed":
				fixed++
			case "existing":
				existing++
			}
		}
		fmt.Fprintf(&b, "- Existing findings: %d\n- Fixed findings: %d\n\n", existing, fixed)
	}
	return ensureNewline([]byte(b.String())), nil
}

func mdCodeFence(s string) string {
	if strings.Contains(s, "```") {
		return strings.ReplaceAll(s, "```", "'''")
	}
	return s
}

func optDetail(d string) string {
	if d == "" {
		return ""
	}
	return " (" + d + ")"
}

func buildHTML(doc *Document) ([]byte, error) {
	return buildStyledHTML(doc)
}

func owaspSuffix(owasp string) string {
	if owasp == "" {
		return ""
	}
	return " | OWASP " + owasp
}

type xmlFinding struct {
	ID          string        `xml:"id,attr"`
	Engine      string        `xml:"engine"`
	RuleID      string        `xml:"rule_id"`
	Category    string        `xml:"category"`
	Title       string        `xml:"title"`
	Severity    string        `xml:"severity"`
	Status      string        `xml:"status"`
	Confidence  int           `xml:"confidence"`
	File        string        `xml:"location>file,omitempty"`
	Line        int           `xml:"location>line,omitempty"`
	EndLine     int           `xml:"location>end_line,omitempty"`
	CWEs        []string      `xml:"cwes>cwe,omitempty"`
	OWASP       string        `xml:"owasp,omitempty"`
	Description string        `xml:"description,omitempty"`
	Impact      string        `xml:"impact,omitempty"`
	Remediation string        `xml:"remediation,omitempty"`
	FixExample  string        `xml:"fix_example,omitempty"`
	Source      string        `xml:"source,omitempty"`
	Sink        string        `xml:"sink,omitempty"`
	Code        string        `xml:"code,omitempty"`
	Fingerprint string        `xml:"fingerprint"`
	Evidence    []xmlEvidence `xml:"evidence>item,omitempty"`
	References  []string      `xml:"references>reference,omitempty"`
	PackageName string        `xml:"package>name,omitempty"`
	PackageVer  string        `xml:"package>version,omitempty"`
	Ecosystem   string        `xml:"package>ecosystem,omitempty"`
	Fixed       string        `xml:"package>fixed_version,omitempty"`
}

type xmlEvidence struct {
	Kind    string `xml:"kind,attr"`
	Label   string `xml:"label,omitempty"`
	File    string `xml:"file,omitempty"`
	Line    int    `xml:"line,omitempty"`
	Content string `xml:"content,omitempty"`
}

type xmlReport struct {
	XMLName   xml.Name     `xml:"vulneraReport"`
	Kind      string       `xml:"kind,attr"`
	Generated string       `xml:"generated_at,attr"`
	ScanDate  string       `xml:"scan_date,attr,omitempty"`
	Project   string       `xml:"project"`
	ScanID    string       `xml:"scan>id"`
	Posture   string       `xml:"posture"`
	RiskScore float64      `xml:"risk_score"`
	Summary   xmlSummary   `xml:"summary"`
	Findings  []xmlFinding `xml:"findings>finding,omitempty"`
}

type xmlSummary struct {
	Total      int           `xml:"total,attr"`
	Open       int           `xml:"open,attr"`
	Confirmed  int           `xml:"confirmed,attr"`
	BySeverity xmlSeverity   `xml:"severity"`
	ByStatus   []xmlKeyCount `xml:"status>item"`
}

type xmlSeverity struct {
	Critical int `xml:"critical,attr"`
	High     int `xml:"high,attr"`
	Medium   int `xml:"medium,attr"`
	Low      int `xml:"low,attr"`
	Info     int `xml:"info,attr"`
}

type xmlKeyCount struct {
	Name  string `xml:"name,attr"`
	Count int    `xml:"count,attr"`
}

func buildXML(doc *Document) ([]byte, error) {
	findings := doc.Findings
	if len(findings) == 0 && len(doc.TopFindings) > 0 {
		findings = doc.TopFindings
	}
	rep := xmlReport{
		Kind: doc.Kind, Generated: doc.GeneratedAt.Format("2006-01-02T15:04:05Z"),
		ScanDate: scanDateLabel(doc),
		Project:  projectName(doc), ScanID: doc.Scan.ID, Posture: doc.Posture,
		RiskScore: doc.Summary.RiskScore,
		Summary: xmlSummary{
			Total: doc.Summary.Total, Open: doc.Summary.Open, Confirmed: doc.Summary.Confirmed,
			BySeverity: xmlSeverity{
				Critical: doc.Summary.BySeverity[model.SeverityCritical],
				High:     doc.Summary.BySeverity[model.SeverityHigh],
				Medium:   doc.Summary.BySeverity[model.SeverityMedium],
				Low:      doc.Summary.BySeverity[model.SeverityLow],
				Info:     doc.Summary.BySeverity[model.SeverityInfo],
			},
		},
	}
	for _, st := range model.AllStatuses() {
		rep.Summary.ByStatus = append(rep.Summary.ByStatus, xmlKeyCount{Name: st, Count: doc.Summary.ByStatus[st]})
	}
	for _, f := range findings {
		xf := xmlFinding{
			ID: f.ID, Engine: f.Engine, RuleID: f.RuleID, Category: f.Category, Title: f.Title,
			Severity: f.Severity, Status: f.Status, Confidence: f.Confidence,
			File: f.Location.File, Line: f.Location.Line, EndLine: f.Location.EndLine,
			CWEs: f.CWEs, OWASP: f.OWASP, Description: f.Description, Impact: f.Impact,
			Remediation: f.Remediation, FixExample: f.FixExample, Source: f.Source, Sink: f.Sink,
			Code: f.Code, Fingerprint: f.Fingerprint, References: f.References,
		}
		if f.Package != nil {
			xf.PackageName, xf.PackageVer, xf.Ecosystem, xf.Fixed = f.Package.Name, f.Package.Version, f.Package.Ecosystem, f.Package.FixedVersion
		}
		for _, ev := range f.Evidence {
			xf.Evidence = append(xf.Evidence, xmlEvidence{Kind: ev.Kind, Label: ev.Label, File: ev.File, Line: ev.Line, Content: ev.Content})
		}
		rep.Findings = append(rep.Findings, xf)
	}
	data, err := xml.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	buf.Write(data)
	return ensureNewline(buf.Bytes()), nil
}
