package report

import (
	"fmt"
	"html"
	"strings"

	"vulnera/internal/model"
)

// buildStyledHTML renders the report as a self-contained, print-ready document.
// It uses no external assets so the file opens the same offline and prints or
// saves to PDF cleanly from any browser.
func buildStyledHTML(doc *Document) ([]byte, error) {
	accent := brandColor(doc)
	accentSoft := mixHex(accent, 0.9)
	org := brandOrg(doc)
	esc := html.EscapeString
	s := doc.Summary
	var b strings.Builder

	b.WriteString("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	fmt.Fprintf(&b, "<title>%s | %s</title>\n", esc(org), esc(reportTitle(doc)))
	b.WriteString("<style>\n")
	// Print page setup: A4, footer with page numbers.
	fmt.Fprintf(&b, "@page{size:A4;margin:16mm 14mm 18mm 14mm;@bottom-left{content:\"%s | %s | %s\";font-family:Arial,Helvetica,sans-serif;font-size:8pt;color:#6b7280}@bottom-right{content:\"Page \" counter(page) \" of \" counter(pages);font-family:Arial,Helvetica,sans-serif;font-size:8pt;color:#6b7280}}\n",
		esc(strings.ReplaceAll(org, "\"", "")), esc(strings.ReplaceAll(projectName(doc), "\"", "")), esc(reportTitle(doc)))
	css := `:root{--accent:__X__;--accent-soft:__X__;--ink:#1b2532;--muted:#5b6676;--line:#dde3ea;--panel:#f6f8fb;--paper:#ffffff;--crit:#7f1d1d;--high:#c0392b;--med:#b45309;--low:#2f6f4f;--info:#4b5563}
*{box-sizing:border-box}
html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:#e9edf2;color:var(--ink);font:13.5px/1.55 Arial,"Helvetica Neue",Helvetica,sans-serif}
.sheet{max-width:1000px;margin:24px auto;background:var(--paper);box-shadow:0 1px 3px rgba(15,23,42,.12);border:1px solid var(--line)}
.page{padding:42px 48px}
.mono{font-family:"SFMono-Regular",Consolas,"Liberation Mono",Menlo,monospace}
.eyebrow{font-size:10px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);font-weight:700}
/* Cover */
.cover{padding:0}
.cover-band{background:var(--accent);color:#fff;padding:40px 48px 34px}
.cover-band .brand{font-size:15px;font-weight:700;letter-spacing:.04em;display:flex;align-items:center;gap:9px}
.cover-band .brand .vulnera-mark{width:22px;height:22px;display:block;flex-shrink:0}
.cover-band .conf{float:right;font-size:10px;letter-spacing:.12em;text-transform:uppercase;border:1px solid rgba(255,255,255,.55);padding:3px 9px;border-radius:2px}
.cover-body{padding:52px 48px 30px}
.cover-body h1{font-size:34px;line-height:1.15;margin:10px 0 8px;color:var(--accent);letter-spacing:-.01em}
.cover-body .subtitle{font-size:15px;color:var(--muted);margin:0 0 32px;max-width:620px}
.meta-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:0;border:1px solid var(--line);border-radius:3px;overflow:hidden;margin-bottom:28px}
.meta-grid .m{padding:12px 14px;border-right:1px solid var(--line);border-bottom:1px solid var(--line);background:#fff}
.meta-grid .m .k{font-size:9.5px;text-transform:uppercase;letter-spacing:.09em;color:var(--muted);font-weight:700;margin-bottom:4px}
.meta-grid .m .v{font-size:12.5px;font-weight:600;word-break:break-word}
.meta-grid .m.wide{grid-column:span 2}
.badge-row{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}
.badge-card{border:1px solid var(--line);border-top:3px solid var(--sev,#4b5563);padding:12px 14px;border-radius:3px;background:#fff}
.badge-card .n{font-size:26px;font-weight:700;line-height:1;color:var(--sev,#374151)}
.badge-card .l{font-size:9.5px;letter-spacing:.1em;text-transform:uppercase;color:var(--muted);font-weight:700;margin-top:5px}
.cover-foot{padding:18px 48px 28px;color:var(--muted);font-size:10.5px;border-top:1px solid var(--line)}
/* Section headings */
.chapter{margin:0 0 18px;padding-bottom:10px;border-bottom:2px solid var(--accent);display:flex;align-items:baseline;gap:12px}
.chapter .num{font-size:12px;font-weight:700;color:var(--accent);letter-spacing:.08em}
.chapter h2{font-size:20px;margin:0;color:var(--accent);letter-spacing:-.01em}
.section{margin:30px 0 0}
.section>h3{font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin:0 0 10px;font-weight:700}
p{margin:0 0 10px}
/* KPI cards */
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin:6px 0 22px}
.kpi{border:1px solid var(--line);border-radius:3px;padding:12px;background:#fff}
.kpi .v{font-size:22px;font-weight:700;color:var(--accent);line-height:1.1;font-variant-numeric:tabular-nums}
.kpi .k{font-size:9.5px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);font-weight:700;margin-top:4px}
.kpi .sub{font-size:10.5px;color:var(--muted);margin-top:2px}
.pill{display:inline-block;font-size:9.5px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;padding:2px 8px;border-radius:999px;border:1px solid currentColor}
/* Panels and two column layout */
.cols{display:grid;grid-template-columns:1fr 1fr;gap:18px}
.panel{border:1px solid var(--line);border-radius:3px;background:#fff;padding:16px 18px}
.panel.soft{background:var(--panel)}
.panel h4{margin:0 0 12px;font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--accent)}
.bar-row{display:grid;grid-template-columns:78px 1fr 42px;align-items:center;gap:10px;margin:7px 0;font-size:12px}
.bar-row .lbl{color:var(--muted);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.05em}
.bar-track{background:#edf1f6;border-radius:2px;height:9px;overflow:hidden}
.bar-fill{height:100%;border-radius:2px}
.bar-row .cnt{text-align:right;font-weight:700;font-variant-numeric:tabular-nums}
/* Tables */
table{width:100%;border-collapse:collapse;font-size:12px}
thead th{background:var(--accent);color:#fff;text-align:left;font-size:9.5px;letter-spacing:.08em;text-transform:uppercase;padding:9px 10px;font-weight:700}
tbody td{padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
tbody tr:nth-child(even) td{background:#f8fafc}
.tbl-wrap{border:1px solid var(--line);border-radius:3px;overflow:hidden}
.sev-badge{display:inline-block;font-size:9px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;padding:2px 7px;border-radius:2px;color:#fff;white-space:nowrap}
.st-chip{display:inline-block;font-size:9.5px;font-weight:700;letter-spacing:.04em;padding:2px 7px;border-radius:2px;border:1px solid var(--line);background:#f3f5f8;color:#374151;white-space:nowrap;text-transform:capitalize}
.st-confirmed{background:#e7f4ec;border-color:#a8d5b9;color:#1f5136}
.st-high{background:#eaf1fb;border-color:#b3cbed;color:#1f3f68}
.st-potential{background:#fdf3e3;border-color:#ecd0a0;color:#6b4410}
.st-closed{background:#f1f2f4;border-color:#d6dae0;color:#4b5563}
.loc{font-family:"SFMono-Regular",Consolas,"Liberation Mono",Menlo,monospace;font-size:11px;color:#334155;word-break:break-all}
.sub{color:#475569;font-size:11.5px}
.kpi.risk{border-top:3px solid var(--risk,#4b5563)}
.kpi.risk .v{color:var(--risk,#374151)}
/* Findings (technical) */
.finding{border:1px solid var(--line);border-left:4px solid var(--sev,#4b5563);border-radius:3px;margin:0 0 18px;background:#fff;page-break-inside:auto}
.finding-head{display:flex;gap:12px;align-items:flex-start;padding:14px 16px;border-bottom:1px solid var(--line);background:#fbfcfd}
.finding-num{font-size:12px;font-weight:700;color:var(--muted);min-width:26px;padding-top:2px}
.finding-head .t{flex:1}
.finding-head h3{margin:0 0 3px;font-size:15px;line-height:1.35}
.finding-head .badges{display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}
.finding-body{padding:14px 16px 16px}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px 14px;margin:0 0 14px;padding:12px;background:var(--panel);border:1px solid var(--line);border-radius:3px}
.facts .f .k{font-size:9px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);font-weight:700;margin-bottom:2px}
.facts .f .v{font-size:11.5px;font-weight:600;word-break:break-word}
.finding-body h4{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--accent);margin:16px 0 7px}
.finding-body h4:first-of-type{margin-top:4px}
pre{margin:0 0 10px;padding:12px 14px;background:#0f172a;color:#e2e8f0;border-radius:3px;overflow-x:auto;font-family:"SFMono-Regular",Consolas,"Liberation Mono",Menlo,monospace;font-size:11px;line-height:1.5;white-space:pre-wrap;word-break:break-word}
.fix pre{background:#f0f7f3;color:#173d2a;border:1px solid #cfe3d7}
.ev-block{margin:0 0 10px}
.ev-label{font-size:10px;color:var(--muted);font-weight:700;text-transform:uppercase;letter-spacing:.06em;margin-bottom:4px}
.checks{list-style:none;margin:0;padding:0}
.checks li{display:flex;gap:8px;padding:5px 0;border-bottom:1px dashed var(--line);font-size:11.5px}
.checks li:last-child{border-bottom:0}
.check-tag{font-size:8.5px;font-weight:700;letter-spacing:.06em;padding:1px 6px;border-radius:2px;min-width:34px;text-align:center}
.check-pass{background:#e7f4ec;color:#1f5136}
.check-fail{background:#fdecea;color:#8a1f17}
.remediating{border-left:3px solid var(--accent);padding-left:12px;margin-top:8px}
.callout{border:1px solid var(--line);background:var(--panel);border-left:3px solid var(--accent);padding:12px 14px;border-radius:2px;font-size:12px;margin:14px 0}
.empty{padding:26px;text-align:center;border:1px dashed var(--line);color:var(--muted);border-radius:3px}
.report-footer{margin-top:26px;padding:14px 0 0;border-top:1px solid var(--line);color:var(--muted);font-size:10px;display:flex;justify-content:space-between;gap:12px}
.rem-list{margin:6px 0 10px;padding-left:20px}
.rem-list li{margin:3px 0}
.rem-label{font-weight:700;color:var(--ink)}
.rem-line{margin:0 0 8px}
.rem-code{margin:8px 0 10px}
.rem-code pre{margin:0;background:#f6f8fb;color:#1c2430;border:1px solid var(--line)}
/* Print */
.page-break{page-break-before:always;break-before:page}
@media print{
  body{background:#fff}
  .sheet{max-width:none;margin:0;border:0;box-shadow:none}
  .page{padding:0}
  .cover-band{padding:30px 0 26px}
  .cover-body{padding:38px 0 0}
  .cover{padding:0}
  .cover-foot{padding:14px 0 0}
  .chapter{margin-top:0}
  .finding,.panel,.kpi,.facts,table,pre{break-inside:avoid}
  h2,h3,h4{break-after:avoid}
}
@media (max-width:760px){
  .page,.cover-band,.cover-body,.cover-foot{padding-left:20px;padding-right:20px}
  .meta-grid,.kpis,.facts{grid-template-columns:repeat(2,1fr)}
  .badge-row{grid-template-columns:repeat(3,1fr)}
  .cols{grid-template-columns:1fr}
  .cover-band .conf{float:none;display:inline-block;margin-top:8px}
}
`
	css = strings.Replace(css, "__X__", accent, 1)
	css = strings.Replace(css, "__X__", accentSoft, 1)
	b.WriteString(css)
	b.WriteString("</style>\n</head>\n<body>\n<div class=\"sheet\">\n")

	// ---------------- Cover ----------------
	b.WriteString("<section class=\"cover\">\n")
	b.WriteString("<div class=\"cover-band\">")
	fmt.Fprintf(&b, "<span class=\"brand\">%s<span>%s</span></span><span class=\"conf\">Confidential</span>", vulneraMarkSVG("vulnera-mark"), esc(org))
	b.WriteString("</div>\n<div class=\"cover-body\">\n")
	b.WriteString("<div class=\"eyebrow\">Application Security Assessment</div>\n")
	b.WriteString("<h1>Security Assessment Report</h1>\n")
	fmt.Fprintf(&b, "<p class=\"subtitle\">%s. %s</p>\n", esc(reportTitle(doc)), esc(reportSubtitle(doc)))
	b.WriteString("<div class=\"meta-grid\">\n")
	meta := func(k, v string, wide bool) {
		cls := "m"
		if wide {
			cls += " wide"
		}
		fmt.Fprintf(&b, "<div class=\"%s\"><div class=\"k\">%s</div><div class=\"v\">%s</div></div>\n", cls, esc(k), esc(v))
	}
	meta("Project / codebase", projectName(doc), false)
	meta("Repository", codebaseRepository(doc), false)
	meta("Codebase location", codebaseLocation(doc), false)
	meta("Branch / source ref", codebaseRevision(doc), false)
	meta("Report type", reportTitle(doc), false)
	meta("Scan ID", doc.Scan.ID, false)
	meta("Scan date", scanDateLabel(doc), false)
	meta("Scan duration", scanDurationLabel(doc), false)
	meta("Report generated", doc.GeneratedAt.Format("02 Jan 2006 15:04 UTC"), false)
	meta("Scan scope", strings.Join(doc.Scan.Types, ", "), false)
	meta("Security posture", fmt.Sprintf("%s (risk score %.1f)", strings.ToUpper(doc.Posture), s.RiskScore), false)
	meta("Findings", fmt.Sprintf("%s total, %s open, %s confirmed", formatInt(s.Total), formatInt(s.Open), formatInt(s.Confirmed)), false)
	b.WriteString("</div>\n")

	b.WriteString("<div class=\"badge-row\">\n")
	for _, sev := range []string{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo} {
		fmt.Fprintf(&b, "<div class=\"badge-card\" style=\"--sev:%s\"><div class=\"n\">%d</div><div class=\"l\">%s</div></div>\n",
			severityColor(sev), s.BySeverity[sev], esc(sev))
	}
	b.WriteString("</div>\n")
	b.WriteString("</div>\n<div class=\"cover-foot\">\n")
	fmt.Fprintf(&b, "%s | Confidential security assessment generated with Vulnera AppSec Platform. Distribution is limited to authorized personnel. Findings combine automated static analysis, independent verification and optional AI review, and should be validated by qualified security staff before wider distribution.\n", esc(org))
	b.WriteString("</div>\n</section>\n")

	// ---------------- Executive summary ----------------
	b.WriteString("<div class=\"page page-break\">\n")
	chapter(&b, "01", "Executive Summary")
	// KPI strip
	b.WriteString("<div class=\"kpis\">\n")
	kpi := func(v, k, sub string) {
		fmt.Fprintf(&b, "<div class=\"kpi\"><div class=\"v\">%s</div><div class=\"k\">%s</div>", esc(v), esc(k))
		if sub != "" {
			fmt.Fprintf(&b, "<div class=\"sub\">%s</div>", esc(sub))
		}
		b.WriteString("</div>\n")
	}
	fmt.Fprintf(&b, "<div class=\"kpi risk\" style=\"--risk:%s\"><div class=\"v\">%.1f</div><div class=\"k\">Risk score</div><div class=\"sub\">%s posture</div></div>\n",
		postureColor(doc.Posture), s.RiskScore, esc(strings.ToUpper(doc.Posture)))
	kpi(formatInt(s.Total), "Total findings", "")
	kpi(formatInt(s.Open), "Open", "")
	kpi(formatInt(s.Confirmed), "Confirmed", "")
	kpi(formatInt(s.FilesScanned), "Files", formatInt(s.LinesScanned)+" lines")
	kpi(formatDurationMS(s.DurationMS), "Scan time", fmt.Sprintf("%d engines", len(doc.Scan.Types)))
	b.WriteString("</div>\n")

	// Severity distribution and status side by side
	b.WriteString("<div class=\"cols\">\n")
	b.WriteString("<div class=\"panel\"><h4>Severity distribution</h4>\n")
	maxSev := 1
	for _, sev := range model.AllSeverities() {
		if s.BySeverity[sev] > maxSev {
			maxSev = s.BySeverity[sev]
		}
	}
	for _, sev := range model.AllSeverities() {
		n := s.BySeverity[sev]
		pct := 0
		if maxSev > 0 {
			pct = n * 100 / maxSev
		}
		fmt.Fprintf(&b, "<div class=\"bar-row\"><div class=\"lbl\">%s</div><div class=\"bar-track\"><div class=\"bar-fill\" style=\"width:%d%%;background:%s\"></div></div><div class=\"cnt\">%d</div></div>\n",
			esc(sev), pct, severityColor(sev), n)
	}
	b.WriteString("</div>\n")
	b.WriteString("<div class=\"panel\"><h4>Review status</h4>\n")
	for _, st := range model.AllStatuses() {
		n := s.ByStatus[st]
		if n == 0 && st != model.StatusConfirmed {
			continue
		}
		fmt.Fprintf(&b, "<div class=\"bar-row\"><div class=\"lbl\">%s</div><div class=\"bar-track\"><div class=\"bar-fill\" style=\"width:%d%%;background:%s\"></div></div><div class=\"cnt\">%d</div></div>\n",
			esc(statusLabel(st)), pctOf(n, s.Total), statusBarColor(st), n)
	}
	b.WriteString("</div>\n</div>\n")

	// Remediation priorities
	b.WriteString("<div class=\"section\"><h3>Remediation priorities</h3>\n")
	if len(doc.Priorities) == 0 {
		b.WriteString("<div class=\"empty\">No open findings were recorded in this scan.</div>\n")
	} else {
		b.WriteString("<div class=\"panel\">\n")
		maxP := 1
		for _, p := range doc.Priorities {
			if p.Count > maxP {
				maxP = p.Count
			}
		}
		for i, p := range doc.Priorities {
			if i >= 10 {
				break
			}
			fmt.Fprintf(&b, "<div class=\"bar-row\"><div class=\"lbl\">%s</div><div class=\"bar-track\"><div class=\"bar-fill\" style=\"width:%d%%;background:%s\"></div></div><div class=\"cnt\">%d</div></div>\n",
				esc(p.Category), pctOf(p.Count, maxP), accent, p.Count)
		}
		b.WriteString("</div>\n")
	}
	b.WriteString("</div>\n")

	// Methodology callout
	b.WriteString("<div class=\"callout\"><strong>Methodology.</strong> The assessment combined automated source review, dependency and infrastructure checks, independent verification of each finding, and optional AI-assisted review. Findings are ranked by severity and mapped to CWE identifiers where available. Only findings supported by deterministic evidence are marked confirmed. Severity counts include all findings reported by this scan.</div>\n")

	// Compliance mapping
	writeHTMLCompliance(&b, doc)

	// CVE exposure
	writeHTMLCVEs(&b, doc)

	// Baseline comparison
	if doc.Baseline != nil && doc.Baseline.Summary != nil {
		b.WriteString("<div class=\"section\"><h3>Comparison with baseline</h3>\n<div class=\"panel soft\">\n")
		bs := doc.Baseline.Summary
		fmt.Fprintf(&b, "<p>Baseline scan <span class=\"loc\">%s</span>: %s total findings, %s open, risk score %.1f. Current scan: %s total, %s open, risk score %.1f.</p>\n",
			esc(doc.Baseline.ID), formatInt(bs.Total), formatInt(bs.Open), bs.RiskScore, formatInt(s.Total), formatInt(s.Open), s.RiskScore)
		b.WriteString("<table><thead><tr><th>Severity</th><th>Baseline</th><th>Current</th><th>Change</th></tr></thead><tbody>\n")
		for _, sev := range model.AllSeverities() {
			cur := s.BySeverity[sev]
			old := bs.BySeverity[sev]
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%d</td><td>%d</td><td>%s</td></tr>\n", esc(sev), old, cur, deltaLabel(cur-old))
		}
		b.WriteString("</tbody></table>\n</div>\n</div>\n")
	}

	// Top concerns table for executive report
	if doc.Kind != KindTechnical {
		b.WriteString("<div class=\"section\"><h3>Top concerns</h3>\n")
		if len(doc.TopFindings) == 0 {
			b.WriteString("<div class=\"empty\">No findings were reported by this scan.</div>\n")
		} else {
			b.WriteString("<div class=\"tbl-wrap\"><table><thead><tr><th style=\"width:82px\">Severity</th><th>Finding</th><th style=\"width:200px\">Location</th><th style=\"width:110px\">Status</th></tr></thead><tbody>\n")
			for _, f := range doc.TopFindings {
				fmt.Fprintf(&b, "<tr><td><span class=\"sev-badge\" style=\"background:%s\">%s</span></td><td><strong>%s</strong><div class=\"sub\">%s%s</div></td><td class=\"loc\">%s</td><td><span class=\"st-chip %s\">%s</span></td></tr>\n",
					severityColor(f.Severity), esc(strings.ToUpper(f.Severity)), esc(f.Title), esc(f.RuleID), cweSuffix(f), esc(locationLabel(f)), statusChipClass(f.Status), esc(statusLabel(f.Status)))
			}
			b.WriteString("</tbody></table></div>\n")
			if s.Total > len(doc.TopFindings) {
				fmt.Fprintf(&b, "<p class=\"sub\" style=\"margin-top:8px\">Showing the %d highest severity findings of %s total. A technical report contains the complete register.</p>\n", len(doc.TopFindings), formatInt(s.Total))
			}
		}
		b.WriteString("</div>\n")
	}

	// Findings register for technical report
	if doc.Kind == KindTechnical {
		b.WriteString("</div>\n<div class=\"page page-break\">\n")
		chapter(&b, "02", "Detailed Findings")
		if len(doc.Findings) == 0 {
			b.WriteString("<div class=\"empty\">No findings were reported by this scan.</div>\n")
		}
		for i := range doc.Findings {
			writeHTMLFinding(&b, doc, &doc.Findings[i], i+1)
		}
	}

	// Footer
	b.WriteString("<div class=\"report-footer\"><span>Generated by Vulnera AppSec Platform on ")
	b.WriteString(esc(doc.GeneratedAt.Format("02 Jan 2006 15:04 UTC")))
	fmt.Fprintf(&b, "</span><span>%s | %s | Confidential</span></div>\n", esc(projectName(doc)), esc(org))
	b.WriteString("</div>\n</div>\n</body>\n</html>")
	return ensureNewline([]byte(b.String())), nil
}

func chapter(b *strings.Builder, num, title string) {
	fmt.Fprintf(b, "<div class=\"chapter\"><span class=\"num\">%s</span><h2>%s</h2></div>\n", num, html.EscapeString(title))
}

func cweSuffix(f model.Finding) string {
	parts := []string{}
	if len(f.CWEs) > 0 {
		parts = append(parts, strings.Join(f.CWEs, ", "))
	}
	if f.OWASP != "" {
		parts = append(parts, "OWASP "+f.OWASP)
	}
	if len(parts) == 0 {
		return ""
	}
	return " | " + strings.Join(parts, " | ")
}

func deltaLabel(d int) string {
	if d > 0 {
		return fmt.Sprintf("+%d", d)
	}
	return fmt.Sprintf("%d", d)
}

func pctOf(n, total int) int {
	if total <= 0 || n <= 0 {
		return 0
	}
	p := n * 100 / total
	if p < 2 && n > 0 {
		p = 2
	}
	return p
}

func statusBarColor(status string) string {
	switch status {
	case model.StatusConfirmed:
		return "#1f5136"
	case model.StatusHighConfidence:
		return "#1f3f68"
	case model.StatusPotential, model.StatusNeedsInvestigation:
		return "#b45309"
	default:
		return "#94a3b8"
	}
}

func writeHTMLFinding(b *strings.Builder, doc *Document, f *model.Finding, idx int) {
	esc := html.EscapeString
	fmt.Fprintf(b, "<article class=\"finding\" style=\"--sev:%s\" id=\"finding-%d\">\n", severityColor(f.Severity), idx)
	b.WriteString("<div class=\"finding-head\">")
	fmt.Fprintf(b, "<div class=\"finding-num\">%02d</div>", idx)
	b.WriteString("<div class=\"t\">")
	fmt.Fprintf(b, "<h3>%s</h3>", esc(f.Title))
	fmt.Fprintf(b, "<div class=\"sub\"><span class=\"loc\">%s</span> | %s | %s</div>", esc(locationLabel(*f)), esc(f.RuleID), esc(f.Engine))
	b.WriteString("</div><div class=\"badges\">")
	fmt.Fprintf(b, "<span class=\"sev-badge\" style=\"background:%s\">%s</span>", severityColor(f.Severity), esc(strings.ToUpper(f.Severity)))
	fmt.Fprintf(b, "<span class=\"st-chip %s\">%s</span>", statusChipClass(f.Status), esc(statusLabel(f.Status)))
	b.WriteString("</div></div>\n")

	b.WriteString("<div class=\"finding-body\">\n")
	// Facts grid
	b.WriteString("<div class=\"facts\">\n")
	fact := func(k, v string) {
		if v == "" {
			v = "n/a"
		}
		fmt.Fprintf(b, "<div class=\"f\"><div class=\"k\">%s</div><div class=\"v\">%s</div></div>\n", esc(k), esc(v))
	}
	fact("Rule", f.RuleID)
	fact("Engine", f.Engine)
	fact("Category", f.Category)
	fact("Confidence", fmt.Sprintf("%d%%", f.Confidence))
	fact("File", f.Location.File)
	if f.Location.Line > 0 {
		fact("Line", fmt.Sprintf("%d", f.Location.Line))
	} else {
		fact("Line", "n/a")
	}
	fact("CWE", strings.Join(f.CWEs, ", "))
	fact("OWASP", f.OWASP)
	if f.Package != nil {
		fact("Package", f.Package.Name+" "+f.Package.Version)
		fact("Ecosystem", f.Package.Ecosystem)
		fact("Fixed version", nonEmpty(f.Package.FixedVersion, "n/a"))
		if len(f.Package.AdvisoryIDs) > 0 {
			fact("Advisories", strings.Join(f.Package.AdvisoryIDs, ", "))
		}
	}
	if f.Verification != nil {
		fact("Verification", nonEmpty(f.Verification.IndependentStatus, "n/a"))
		fact("Method", f.Verification.Method)
	}
	b.WriteString("</div>\n")

	if f.Proof != nil {
		b.WriteString("<h4>Reproduction proof</h4>\n<div class=\"callout\">")
		state := "Observed, not reproduced"
		cls := "st-potential"
		if f.Proof.Reproduced {
			state = "Reproduced"
			cls = "st-confirmed"
		}
		fmt.Fprintf(b, "<p><span class=\"st-chip %s\">%s</span> <span class=\"loc\">%s %s</span>", cls, esc(state), esc(f.Proof.Method), esc(f.Proof.URL))
		if f.Proof.StatusCode > 0 {
			fmt.Fprintf(b, " returned HTTP %d", f.Proof.StatusCode)
		}
		if f.Proof.DurationMS > 0 {
			fmt.Fprintf(b, " in %d ms", f.Proof.DurationMS)
		}
		b.WriteString("</p>")
		if f.Proof.ResponseExcerpt != "" {
			fmt.Fprintf(b, "<pre>%s</pre>", esc(f.Proof.ResponseExcerpt))
		}
		if f.Proof.Replayable {
			b.WriteString("<p class=\"sub\">Safe GET request, replayable from the finding page.</p>")
		}
		b.WriteString("</div>\n")
	}
	if f.DueDate != nil || f.Waiver != nil || f.IssueURL != "" {
		b.WriteString("<h4>Remediation tracking</h4>\n<div class=\"facts\">\n")
		if f.DueDate != nil {
			fmt.Fprintf(b, "<div class=\"f\"><div class=\"k\">Due date</div><div class=\"v\">%s</div></div>\n", esc(f.DueDate.Format("02 Jan 2006")))
		}
		if f.Waiver != nil {
			fmt.Fprintf(b, "<div class=\"f\"><div class=\"k\">Risk waiver</div><div class=\"v\">Accepted until %s: %s</div></div>\n", esc(f.Waiver.Until.Format("02 Jan 2006")), esc(f.Waiver.Reason))
		}
		if f.IssueURL != "" {
			fmt.Fprintf(b, "<div class=\"f\"><div class=\"k\">Issue</div><div class=\"v\">%s</div></div>\n", esc(f.IssueURL))
		}
		b.WriteString("</div>\n")
	}
	if f.Description != "" {
		b.WriteString("<h4>Description</h4>\n<p>" + esc(f.Description) + "</p>\n")
	}
	if f.Impact != "" {
		b.WriteString("<h4>Impact</h4>\n<p>" + esc(f.Impact) + "</p>\n")
	}
	if f.Source != "" || f.Sink != "" {
		b.WriteString("<h4>Data flow</h4>\n<p>")
		fmt.Fprintf(b, "Source: <span class=\"loc\">%s</span><br>Sink: <span class=\"loc\">%s</span>", esc(nonEmpty(f.Source, "n/a")), esc(nonEmpty(f.Sink, "n/a")))
		b.WriteString("</p>\n")
	}
	if len(f.ExecutionPath) > 0 {
		fmt.Fprintf(b, "<p class=\"sub\">Execution path: %s</p>\n", esc(strings.Join(f.ExecutionPath, " -> ")))
	}
	if f.Code != "" {
		b.WriteString("<h4>Relevant code</h4>\n<pre>")
		b.WriteString(esc(f.Code))
		b.WriteString("</pre>\n")
	}
	for _, ev := range f.Evidence {
		if strings.TrimSpace(ev.Content) == "" {
			continue
		}
		b.WriteString("<div class=\"ev-block\"><div class=\"ev-label\">Evidence: ")
		b.WriteString(esc(ev.Kind))
		if ev.Label != "" {
			b.WriteString(" - " + esc(ev.Label))
		}
		if ev.File != "" {
			loc := ev.File
			if ev.Line > 0 {
				loc = fmt.Sprintf("%s:%d", ev.File, ev.Line)
			}
			b.WriteString(" (" + esc(loc) + ")")
		}
		b.WriteString("</div><pre>")
		b.WriteString(esc(ev.Content))
		b.WriteString("</pre></div>\n")
	}
	if f.Remediation != "" {
		b.WriteString("<div class=\"remediating\">\n<h4>Remediation</h4>\n")
		writeHTMLRemediation(b, f.Remediation)
		if f.FixExample != "" && !remediationHasCode(f.Remediation, f.FixExample) {
			b.WriteString("<div class=\"fix\"><pre>")
			b.WriteString(esc(f.FixExample))
			b.WriteString("</pre></div>\n")
		}
		b.WriteString("</div>\n")
	}
	if f.Verification != nil && len(f.Verification.Checks) > 0 {
		b.WriteString("<h4>Verification checks</h4>\n<ul class=\"checks\">\n")
		for _, ch := range f.Verification.Checks {
			tag, cls := "FAIL", "check-fail"
			if ch.Passed {
				tag, cls = "PASS", "check-pass"
			}
			fmt.Fprintf(b, "<li><span class=\"check-tag %s\">%s</span><span><strong>%s</strong>%s</span></li>\n",
				cls, tag, esc(ch.Name), esc(htmlOptDetail(ch.Detail)))
		}
		b.WriteString("</ul>\n")
		if f.Verification.Notes != "" {
			fmt.Fprintf(b, "<p class=\"sub\" style=\"margin-top:8px\">%s</p>\n", esc(f.Verification.Notes))
		}
	}
	if refs := unseenReferences(f.References, f.Remediation); len(refs) > 0 {
		b.WriteString("<h4>References</h4>\n<ul class=\"checks\">\n")
		for _, r := range refs {
			fmt.Fprintf(b, "<li><span>%s</span></li>\n", esc(r))
		}
		b.WriteString("</ul>\n")
	}
	b.WriteString("</div>\n</article>\n")
}

// optDetail returns " (detail)" like the other report writers, kept local so
// HTML can stay self-contained.
func htmlOptDetail(d string) string {
	if d == "" {
		return ""
	}
	return " (" + d + ")"
}

// writeHTMLRemediation renders labelled guidance, lists and code blocks as
// proper HTML instead of one dense paragraph.
func writeHTMLRemediation(b *strings.Builder, text string) {
	esc := html.EscapeString
	blocks := parseStructured(text)
	openList := "" // "ul" or "ol"
	closeList := func() {
		if openList != "" {
			b.WriteString("</" + openList + ">\n")
			openList = ""
		}
	}
	for _, blk := range blocks {
		switch blk.Kind {
		case "label":
			closeList()
			fmt.Fprintf(b, "<p class=\"rem-line\"><span class=\"rem-label\">%s.</span> %s</p>\n", esc(blk.Label), esc(blk.Text))
		case "bullet":
			if openList != "ul" {
				closeList()
				b.WriteString("<ul class=\"rem-list\">\n")
				openList = "ul"
			}
			fmt.Fprintf(b, "<li>%s</li>\n", esc(blk.Text))
		case "step":
			if openList != "ol" {
				closeList()
				b.WriteString("<ol class=\"rem-list\">\n")
				openList = "ol"
			}
			fmt.Fprintf(b, "<li>%s</li>\n", esc(blk.Text))
		case "code":
			closeList()
			fmt.Fprintf(b, "<div class=\"rem-code\"><pre>%s</pre></div>\n", esc(blk.Text))
		default:
			closeList()
			fmt.Fprintf(b, "<p class=\"rem-line\">%s</p>\n", esc(blk.Text))
		}
	}
	closeList()
}

// writeHTMLCompliance renders the OWASP Top 10 alignment table.
func writeHTMLCompliance(b *strings.Builder, doc *Document) {
	if len(doc.Compliance) == 0 {
		return
	}
	esc := html.EscapeString
	b.WriteString("<div class=\"section\"><h3>Compliance mapping</h3>\n")
	b.WriteString("<p class=\"sub\">Heuristic mapping of findings to OWASP Top 10 2021 categories for reporting. This is a coverage indicator, not a certification or audit opinion.</p>\n")
	b.WriteString("<div class=\"tbl-wrap\"><table><thead><tr><th style=\"width:90px\">Control</th><th>Category</th><th style=\"width:80px\">Findings</th><th style=\"width:70px\">Open</th><th style=\"width:90px\">Highest</th></tr></thead><tbody>\n")
	for _, row := range doc.Compliance {
		sev := "<span class=\"sub\">none</span>"
		if row.Highest != "" {
			sev = fmt.Sprintf("<span class=\"sev-badge\" style=\"background:%s\">%s</span>", severityColor(row.Highest), strings.ToUpper(row.Highest))
		}
		fmt.Fprintf(b, "<tr><td class=\"mono\">%s</td><td>%s</td><td>%d</td><td>%d</td><td>%s</td></tr>\n", esc(row.Control), esc(row.Name), row.Findings, row.Open, sev)
	}
	b.WriteString("</tbody></table></div>\n</div>\n")
}

// writeHTMLCVEs renders the CVE exposure table: IDs, names/types, packages,
// exploit intelligence and remediation, matching the dashboard CVE view.
func writeHTMLCVEs(b *strings.Builder, doc *Document) {
	if len(doc.CVEs) == 0 {
		return
	}
	esc := html.EscapeString
	kev, exploited := 0, 0
	for _, c := range doc.CVEs {
		if c.KEV {
			kev++
		}
		if c.Exploited {
			exploited++
		}
	}
	b.WriteString("<div class=\"section\"><h3>CVE exposure</h3>\n")
	fmt.Fprintf(b, "<p class=\"sub\">%d unique CVEs affect dependencies in this scan. %d listed in CISA KEV, %d with known exploit availability.</p>\n", len(doc.CVEs), kev, exploited)
	b.WriteString("<div class=\"tbl-wrap\"><table><thead><tr><th style=\"width:130px\">CVE</th><th>CVE name and type</th><th style=\"width:84px\">Severity</th><th style=\"width:210px\">Package and fix</th><th>Remediation</th></tr></thead><tbody>\n")
	for _, c := range doc.CVEs {
		var pkgs []string
		for _, p := range c.Packages {
			line := esc(p.Name)
			if p.Version != "" {
				line += " " + esc(p.Version)
			}
			if p.FixedVersion != "" {
				line += " -> " + esc(p.FixedVersion)
			}
			pkgs = append(pkgs, line)
		}
		badges := ""
		if c.KEV {
			badges += " <span class=\"st-chip st-confirmed\">KEV</span>"
		}
		if c.Exploited {
			badges += " <span class=\"st-chip st-potential\">Exploited</span>"
		}
		typeLine := esc(c.Type)
		if typeLine == "" {
			typeLine = "Vulnerable dependency"
		}
		fmt.Fprintf(b, "<tr><td class=\"mono\" style=\"white-space:nowrap\"><strong>%s</strong>%s</td><td><strong>%s</strong><div class=\"sub\">%s</div></td><td><span class=\"sev-badge\" style=\"background:%s\">%s</span></td><td class=\"loc\" style=\"white-space:nowrap\">%s</td><td>%s</td></tr>\n",
			esc(c.CVE), badges, esc(c.Title), typeLine, severityColor(c.Severity), esc(strings.ToUpper(c.Severity)), strings.Join(pkgs, "<br>"), esc(c.Remediation))
	}
	b.WriteString("</tbody></table></div>\n</div>\n")
}

// vulneraMarkSVG returns the small monochrome Vulnera mark used on the report
// cover band. Inline SVG keeps the HTML report fully self-contained.
func vulneraMarkSVG(class string) string {
	return `<svg class="` + class + `" viewBox="0 0 512 512" aria-hidden="true">` +
		`<path d="M102.64 117.76 L199.84 117.76 L256 314.32 L256 411.52 Z" fill="#FFFFFF" fill-opacity="0.72"/>` +
		`<path d="M276 326.32 L328 129.76 L418 129.76 L276 423.52 Z" fill="#FFFFFF"/></svg>`
}
