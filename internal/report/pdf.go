package report

import (
	"bytes"
	"fmt"
	"strings"

	"vulnera/internal/model"
)

func buildPDF(doc *Document) ([]byte, error) {
	lines := pdfLines(doc)
	wrapped := wrapPDFLines(lines, 96)
	const linesPerPage = 58
	var pages [][]string
	for i := 0; i < len(wrapped); i += linesPerPage {
		end := i + linesPerPage
		if end > len(wrapped) {
			end = len(wrapped)
		}
		pages = append(pages, wrapped[i:end])
	}
	if len(pages) == 0 {
		pages = append(pages, []string{""})
	}

	var objects [][]byte
	addObj := func(body string) {
		objects = append(objects, []byte(body))
	}
	// 1: catalog, 2: pages, 3: font
	addObj("<< /Type /Catalog /Pages 2 0 R >>")
	var kids []string
	for i := range pages {
		kids = append(kids, fmt.Sprintf("%d 0 R", 4+2*i))
	}
	addObj(fmt.Sprintf("<< /Type /Pages /Kids [ %s ] /Count %d >>", strings.Join(kids, " "), len(pages)))
	addObj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

	for i, pageLines := range pages {
		pageObjNum := 4 + 2*i
		contentObjNum := pageObjNum + 1
		addObj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>", contentObjNum))
		var c bytes.Buffer
		y := 744.0
		for _, line := range pageLines {
			safe := pdfEscape(pdfSafe(line))
			fmt.Fprintf(&c, "BT /F1 10 Tf 48 %.1f Td (%s) Tj ET\n", y, safe)
			y -= 12
		}
		stream := c.String()
		addObj(fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(stream), stream))
	}

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	offsets := make([]int, len(objects)+1)
	for i, body := range objects {
		offsets[i+1] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n", i+1)
		out.Write(body)
		out.WriteString("\nendobj\n")
	}
	xrefOffset := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n", len(objects)+1)
	out.WriteString("0000000000 65535 f \n")
	for i := 1; i <= len(objects); i++ {
		fmt.Fprintf(&out, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xrefOffset)
	return out.Bytes(), nil
}

func pdfLines(doc *Document) []string {
	var lines []string
	org := doc.Branding.OrgName
	if org == "" {
		org = "Vulnera"
	}
	lines = append(lines, org+" security report")
	lines = append(lines, "Kind: "+doc.Kind)
	lines = append(lines, "Project: "+projectName(doc))
	lines = append(lines, "Scan: "+doc.Scan.ID)
	lines = append(lines, "Generated: "+doc.GeneratedAt.Format("2006-01-02T15:04:05Z"))
	lines = append(lines, fmt.Sprintf("Posture: %s (risk score %.1f)", doc.Posture, doc.Summary.RiskScore))
	lines = append(lines, "")
	s := doc.Summary
	lines = append(lines, "Summary")
	lines = append(lines, fmt.Sprintf("Total: %d  Open: %d  Confirmed: %d  Files: %d  Lines: %d  Duration: %s",
		s.Total, s.Open, s.Confirmed, s.FilesScanned, s.LinesScanned, formatDurationMS(s.DurationMS)))
	lines = append(lines, fmt.Sprintf("Severity: critical %d  high %d  medium %d  low %d  info %d",
		s.BySeverity[model.SeverityCritical], s.BySeverity[model.SeverityHigh],
		s.BySeverity[model.SeverityMedium], s.BySeverity[model.SeverityLow], s.BySeverity[model.SeverityInfo]))
	lines = append(lines, fmt.Sprintf("Status: confirmed %d  high_confidence %d  potential %d  needs_investigation %d  rejected %d  fixed %d",
		s.ByStatus[model.StatusConfirmed], s.ByStatus[model.StatusHighConfidence],
		s.ByStatus[model.StatusPotential], s.ByStatus[model.StatusNeedsInvestigation],
		s.ByStatus[model.StatusRejected], s.ByStatus[model.StatusFixed]))
	lines = append(lines, "")
	lines = append(lines, "Remediation priorities")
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
	lines = append(lines, "")

	findings := doc.Findings
	if doc.Kind != KindTechnical {
		lines = append(lines, "Top concerns")
		findings = doc.TopFindings
		if len(findings) == 0 {
			lines = append(lines, "No findings.")
		}
	} else {
		lines = append(lines, "Findings")
		if len(findings) == 0 {
			lines = append(lines, "No findings.")
		}
	}
	for i, f := range findings {
		lines = append(lines, "")
		lines = append(lines, fmt.Sprintf("%d. [%s] %s - %s", i+1, strings.ToUpper(f.Severity), f.RuleID, f.Title))
		lines = append(lines, fmt.Sprintf("   Location: %s  Status: %s  Confidence: %d  CWE: %s",
			locationLabel(f), f.Status, f.Confidence, firstCWE(f)))
		if doc.Kind == KindTechnical {
			lines = append(lines, fmt.Sprintf("   Engine: %s  Category: %s  Fingerprint: %s", f.Engine, f.Category, f.Fingerprint))
			if f.Description != "" {
				lines = append(lines, "   Description: "+f.Description)
			}
			if f.Impact != "" {
				lines = append(lines, "   Impact: "+f.Impact)
			}
			if f.Source != "" || f.Sink != "" {
				lines = append(lines, fmt.Sprintf("   Source: %s  Sink: %s", f.Source, f.Sink))
			}
			if len(f.ExecutionPath) > 0 {
				lines = append(lines, "   Path: "+strings.Join(f.ExecutionPath, " -> "))
			}
			if f.Code != "" {
				lines = append(lines, "   Code:")
				for _, l := range strings.Split(f.Code, "\n") {
					lines = append(lines, "     "+l)
				}
			}
			for _, ev := range f.Evidence {
				lines = append(lines, fmt.Sprintf("   Evidence (%s): %s", ev.Kind, strings.ReplaceAll(ev.Content, "\n", " ")))
			}
			if f.Package != nil {
				lines = append(lines, fmt.Sprintf("   Package: %s %s (%s) fixed %s", f.Package.Name, f.Package.Version, f.Package.Ecosystem, nonEmpty(f.Package.FixedVersion, "n/a")))
			}
			if f.Remediation != "" {
				lines = append(lines, "   Remediation: "+strings.ReplaceAll(f.Remediation, "\n", " "))
			}
			if f.FixExample != "" {
				lines = append(lines, "   Fix example: "+strings.ReplaceAll(f.FixExample, "\n", " "))
			}
			if f.Verification != nil {
				lines = append(lines, fmt.Sprintf("   Verification: %s (%s)", nonEmpty(f.Verification.IndependentStatus, "n/a"), f.Verification.Method))
			}
		}
	}
	if doc.Baseline != nil {
		lines = append(lines, "", "Baseline comparison", "Baseline scan: "+doc.Baseline.ID)
	}
	return lines
}

func wrapPDFLines(lines []string, width int) []string {
	var out []string
	for _, line := range lines {
		line = strings.ReplaceAll(line, "\t", "    ")
		if len(line) <= width {
			out = append(out, line)
			continue
		}
		words := strings.Fields(line)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur == "" {
				cur = w
				continue
			}
			if len(cur)+1+len(w) <= width {
				cur += " " + w
			} else {
				out = append(out, cur)
				cur = w
			}
		}
		if cur != "" {
			out = append(out, cur)
		}
	}
	return out
}

func pdfSafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteString("    ")
		case r >= 32 && r <= 126:
			b.WriteRune(r)
		case r == '\n' || r == '\r':
			b.WriteByte(' ')
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

func pdfEscape(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "(", "\\(")
	s = strings.ReplaceAll(s, ")", "\\)")
	return s
}
