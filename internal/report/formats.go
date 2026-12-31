package report

import (
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"html"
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
	fmt.Fprintf(&b, "- Scan: %s\n", doc.Scan.ID)
	fmt.Fprintf(&b, "- Generated: %s\n", doc.GeneratedAt.Format("2006-01-02T15:04:05Z"))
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
	color := doc.Branding.Color
	if color == "" {
		color = "#4F8CFF"
	}
	org := doc.Branding.OrgName
	if org == "" {
		org = "Vulnera"
	}
	s := doc.Summary
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	fmt.Fprintf(&b, "<title>%s security report</title>\n", html.EscapeString(org))
	b.WriteString("<style>\n")
	fmt.Fprintf(&b, ":root{--accent:%s;--bg:#0b0d10;--surface:#11141a;--border:#222833;--text:#e7eaf0;--muted:#9aa3b2;--critical:#e5484d;--high:#d9822b;--medium:#d4a72c;--low:#5c7c99;--info:#6b7280;--success:#3fb27f}\n", color)
	b.WriteString("*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 ui-sans-serif,system-ui,-apple-system,\"Segoe UI\",Roboto,\"Helvetica Neue\",Arial,sans-serif}main{max-width:1100px;margin:0 auto;padding:32px 24px}h1{font-size:20px;font-weight:600;margin:0 0 8px}h2{font-size:15px;font-weight:600;margin:28px 0 12px}h3{font-size:13px;font-weight:600;margin:20px 0 8px}.meta{color:var(--muted);font-size:12px}.strip{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));border:1px solid var(--border);border-radius:6px;background:var(--surface);margin:16px 0}.cell{padding:12px 16px;border-right:1px solid var(--border)}.cell:last-child{border-right:0}.cell .k{color:var(--muted);font-size:12px}.cell .v{font-size:22px;font-weight:600;font-variant-numeric:tabular-nums}table{width:100%;border-collapse:collapse;border:1px solid var(--border);background:var(--surface);font-size:13px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top}th{color:var(--muted);font-weight:600;font-size:12px}code,pre{font-family:ui-monospace,\"JetBrains Mono\",Menlo,Consolas,monospace;font-size:12.5px}pre{background:#0e1116;border:1px solid var(--border);border-radius:6px;padding:12px;overflow:auto;white-space:pre-wrap}.finding{border:1px solid var(--border);border-radius:6px;background:var(--surface);padding:16px;margin:12px 0}.sev{display:inline-block;font-size:11px;font-weight:600;letter-spacing:.03em;text-transform:uppercase;padding:2px 8px;border-radius:999px;border:1px solid currentColor}.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}.confirmed{color:var(--success)}.chips{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px}.label{color:var(--muted);font-size:12px}.link{color:var(--accent)}footer{margin-top:32px;color:var(--muted);font-size:12px}</style>\n")
	b.WriteString("</head>\n<body>\n<main>\n")
	fmt.Fprintf(&b, "<h1>%s security report</h1>\n", html.EscapeString(org))
	fmt.Fprintf(&b, "<div class=\"meta\">Kind %s | Project %s | Scan %s | Generated %s</div>\n",
		html.EscapeString(doc.Kind), html.EscapeString(projectName(doc)), html.EscapeString(doc.Scan.ID),
		html.EscapeString(doc.GeneratedAt.Format("2006-01-02T15:04:05Z")))
	b.WriteString("<div class=\"strip\">")
	htmlCell := func(k, v string) {
		fmt.Fprintf(&b, "<div class=\"cell\"><div class=\"k\">%s</div><div class=\"v\">%s</div></div>", html.EscapeString(k), html.EscapeString(v))
	}
	htmlCell("Total findings", formatInt(s.Total))
	htmlCell("Confirmed", formatInt(s.Confirmed))
	htmlCell("Critical", formatInt(s.BySeverity[model.SeverityCritical]))
	htmlCell("High", formatInt(s.BySeverity[model.SeverityHigh]))
	htmlCell("Risk score", fmt.Sprintf("%.1f", s.RiskScore))
	htmlCell("Posture", doc.Posture)
	b.WriteString("</div>\n")
	fmt.Fprintf(&b, "<p class=\"meta\">Files %s | Lines %s | Duration %s</p>\n",
		formatInt(s.FilesScanned), formatInt(s.LinesScanned), formatDurationMS(s.DurationMS))

	b.WriteString("<h2>Severity and status</h2>\n<table>\n<tr><th>Severity</th><th>Count</th><th>Status</th><th>Count</th></tr>\n")
	sevs := model.AllSeverities()
	sts := model.AllStatuses()
	for i := 0; i < len(sevs) || i < len(sts); i++ {
		b.WriteString("<tr>")
		if i < len(sevs) {
			fmt.Fprintf(&b, "<td><span class=\"sev %s\">%s</span></td><td>%d</td>", sevs[i], sevs[i], s.BySeverity[sevs[i]])
		} else {
			b.WriteString("<td></td><td></td>")
		}
		if i < len(sts) {
			fmt.Fprintf(&b, "<td>%s</td><td>%d</td>", html.EscapeString(sts[i]), s.ByStatus[sts[i]])
		} else {
			b.WriteString("<td></td><td></td>")
		}
		b.WriteString("</tr>\n")
	}
	b.WriteString("</table>\n")

	b.WriteString("<h2>Remediation priorities</h2>\n")
	if len(doc.Priorities) == 0 {
		b.WriteString("<p>No open findings.</p>\n")
	} else {
		b.WriteString("<table><tr><th>Category</th><th>Open findings</th></tr>\n")
		for i, p := range doc.Priorities {
			if i >= 10 {
				break
			}
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%d</td></tr>\n", html.EscapeString(p.Category), p.Count)
		}
		b.WriteString("</table>\n")
	}

	findings := doc.Findings
	heading := "Findings"
	if doc.Kind != KindTechnical {
		findings = doc.TopFindings
		heading = "Top concerns"
	}
	fmt.Fprintf(&b, "<h2>%s</h2>\n", heading)
	if len(findings) == 0 {
		b.WriteString("<p>No findings.</p>\n")
	}
	for _, f := range findings {
		b.WriteString("<article class=\"finding\">\n<div class=\"chips\">")
		fmt.Fprintf(&b, "<span class=\"sev %s\">%s</span>", html.EscapeString(f.Severity), html.EscapeString(f.Severity))
		fmt.Fprintf(&b, "<span class=\"sev %s\">%s</span>", html.EscapeString(f.Status), html.EscapeString(f.Status))
		fmt.Fprintf(&b, "<span class=\"label\">%s</span> <span class=\"label\">%s</span>", html.EscapeString(f.RuleID), html.EscapeString(locationLabel(f)))
		b.WriteString("</div>\n")
		fmt.Fprintf(&b, "<h3>%s</h3>\n", html.EscapeString(f.Title))
		if f.Description != "" {
			fmt.Fprintf(&b, "<p>%s</p>\n", html.EscapeString(f.Description))
		}
		if doc.Kind == KindTechnical {
			fmt.Fprintf(&b, "<p class=\"meta\">Engine %s | Category %s | Confidence %d | Fingerprint %s</p>\n",
				html.EscapeString(f.Engine), html.EscapeString(f.Category), f.Confidence, html.EscapeString(f.Fingerprint))
			if len(f.CWEs) > 0 {
				fmt.Fprintf(&b, "<p class=\"meta\">CWE %s%s</p>\n", html.EscapeString(strings.Join(f.CWEs, ", ")), owaspSuffix(f.OWASP))
			}
			if f.Source != "" || f.Sink != "" {
				fmt.Fprintf(&b, "<p class=\"meta\">Source %s | Sink %s</p>\n", html.EscapeString(f.Source), html.EscapeString(f.Sink))
			}
			if len(f.ExecutionPath) > 0 {
				fmt.Fprintf(&b, "<p class=\"meta\">Execution path: %s</p>\n", html.EscapeString(strings.Join(f.ExecutionPath, " -> ")))
			}
			if f.Code != "" {
				fmt.Fprintf(&b, "<pre>%s</pre>\n", html.EscapeString(f.Code))
			}
			for _, ev := range f.Evidence {
				fmt.Fprintf(&b, "<div class=\"label\">Evidence: %s</div><pre>%s</pre>\n", html.EscapeString(ev.Kind), html.EscapeString(ev.Content))
			}
			if f.Package != nil {
				fmt.Fprintf(&b, "<p class=\"meta\">Package %s %s (%s), fixed %s, advisory %s</p>\n",
					html.EscapeString(f.Package.Name), html.EscapeString(f.Package.Version),
					html.EscapeString(f.Package.Ecosystem), html.EscapeString(nonEmpty(f.Package.FixedVersion, "n/a")),
					html.EscapeString(strings.Join(f.Package.AdvisoryIDs, ", ")))
			}
			if f.Impact != "" {
				fmt.Fprintf(&b, "<p><strong>Impact:</strong> %s</p>\n", html.EscapeString(f.Impact))
			}
			if f.Remediation != "" {
				fmt.Fprintf(&b, "<p><strong>Remediation:</strong> %s</p>\n", html.EscapeString(f.Remediation))
			}
			if f.FixExample != "" {
				fmt.Fprintf(&b, "<pre>%s</pre>\n", html.EscapeString(f.FixExample))
			}
			if f.Verification != nil {
				fmt.Fprintf(&b, "<p class=\"meta\">Verification %s (%s)</p>\n", html.EscapeString(nonEmpty(f.Verification.IndependentStatus, "n/a")), html.EscapeString(f.Verification.Method))
				b.WriteString("<ul>")
				for _, ch := range f.Verification.Checks {
					state := "failed"
					if ch.Passed {
						state = "passed"
					}
					fmt.Fprintf(&b, "<li>%s: %s%s</li>", html.EscapeString(ch.Name), state, html.EscapeString(optDetail(ch.Detail)))
				}
				b.WriteString("</ul>\n")
			}
			if len(f.References) > 0 {
				b.WriteString("<p class=\"label\">References</p><ul>")
				for _, r := range f.References {
					fmt.Fprintf(&b, "<li>%s</li>", html.EscapeString(r))
				}
				b.WriteString("</ul>\n")
			}
		}
		b.WriteString("</article>\n")
	}
	if doc.Baseline != nil {
		fmt.Fprintf(&b, "<h2>Baseline comparison</h2><p>Baseline scan: %s</p>\n", html.EscapeString(doc.Baseline.ID))
	}
	b.WriteString("<footer>Generated by Vulnera. Secret values are redacted. No em dashes in report copy.</footer>\n</main>\n</body>\n</html>")
	return ensureNewline([]byte(b.String())), nil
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
		Project: projectName(doc), ScanID: doc.Scan.ID, Posture: doc.Posture,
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
