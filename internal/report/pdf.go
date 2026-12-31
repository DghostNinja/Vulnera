package report

import (
	"bytes"
	"fmt"
	"strings"

	"vulnera/internal/model"
)

// PDF layout constants (A4 portrait, points).
const (
	pdfW        = 595.28
	pdfH        = 841.89
	pdfML       = 46.0
	pdfMR       = 46.0
	pdfMT       = 56.0
	pdfMB       = 52.0
	pdfContentW = pdfW - pdfML - pdfMR
)

type pdfRGB struct{ r, g, b float64 }

func rgbFromHex(hex string) pdfRGB {
	r, g, b, ok := hexRGB(hex)
	if !ok {
		return pdfRGB{0.1, 0.2, 0.36}
	}
	return pdfRGB{r, g, b}
}

type pdfPage struct {
	buf     strings.Builder
	cover   bool
	started bool
}

type pdfBuilder struct {
	doc        *Document
	pages      []*pdfPage
	cur        *pdfPage
	y          float64 // cursor measured from the top of the page
	accentHex  string
	accent     pdfRGB
	accentSoft pdfRGB
	org        string
}

func newPDFBuilder(doc *Document) *pdfBuilder {
	accent := brandColor(doc)
	b := &pdfBuilder{
		doc:        doc,
		accentHex:  accent,
		accent:     rgbFromHex(accent),
		accentSoft: rgbFromHex(mixHex(accent, 0.9)),
		org:        brandOrg(doc),
	}
	b.addPage(true) // cover page
	return b
}

func (b *pdfBuilder) addPage(cover bool) {
	p := &pdfPage{cover: cover}
	b.pages = append(b.pages, p)
	b.cur = p
	b.y = pdfMT
}

func (b *pdfBuilder) ensure(h float64) {
	if b.cur == nil {
		b.addPage(false)
	}
	if b.y+h > pdfH-pdfMB {
		b.addPage(false)
	}
}

func (b *pdfBuilder) room() float64 { return pdfH - pdfMB - b.y }

// ---- primitive drawing (coordinates use y from top) ----

func pdfEscapeStr(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "(", "\\(")
	s = strings.ReplaceAll(s, ")", "\\)")
	return s
}

func pdfAscii(s string) string {
	repl := strings.NewReplacer(
		"\u2014", "-", "\u2013", "-", "\u2018", "'", "\u2019", "'",
		"\u201c", "\"", "\u201d", "\"", "\u2026", "...", "\u2022", "-",
		"\u00a0", " ", "\u00ae", "(R)", "\u2122", "(TM)", "\u00a9", "(C)",
	)
	s = repl.Replace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteString("    ")
		case r == '\n' || r == '\r':
			b.WriteByte(' ')
		case r >= 32 && r <= 126:
			b.WriteRune(r)
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

func (b *pdfBuilder) fillRect(x, yTop, w, h float64, c pdfRGB) {
	if w <= 0 || h <= 0 {
		return
	}
	// convert top-based y to PDF bottom-left
	y := pdfH - yTop - h
	fmt.Fprintf(&b.cur.buf, "%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f\n", c.r, c.g, c.b, x, y, w, h)
}

// fillPoly fills a closed polygon; points use top-based y coordinates.
func (b *pdfBuilder) fillPoly(points [][2]float64, c pdfRGB) {
	if len(points) < 3 {
		return
	}
	fmt.Fprintf(&b.cur.buf, "%.3f %.3f %.3f rg\n", c.r, c.g, c.b)
	for i, p := range points {
		y := pdfH - p[1]
		if i == 0 {
			fmt.Fprintf(&b.cur.buf, "%.2f %.2f m\n", p[0], y)
		} else {
			fmt.Fprintf(&b.cur.buf, "%.2f %.2f l\n", p[0], y)
		}
	}
	b.cur.buf.WriteString("h f\n")
}

func (b *pdfBuilder) strokeRect(x, yTop, w, h float64, lw float64, c pdfRGB) {
	if w <= 0 || h <= 0 {
		return
	}
	y := pdfH - yTop - h
	fmt.Fprintf(&b.cur.buf, "%.3f %.3f %.3f RG %.2f w %.2f %.2f %.2f %.2f re S\n", c.r, c.g, c.b, lw, x, y, w, h)
}

func (b *pdfBuilder) line(x1, y1Top, x2, y2Top, lw float64, c pdfRGB) {
	y1 := pdfH - y1Top
	y2 := pdfH - y2Top
	fmt.Fprintf(&b.cur.buf, "%.3f %.3f %.3f RG %.2f w %.2f %.2f m %.2f %.2f l S\n", c.r, c.g, c.b, lw, x1, y1, x2, y2)
}

// text draws one line at baseline position yTop (from the top).
func (b *pdfBuilder) text(x, yTop float64, s, font string, size float64, c pdfRGB) {
	if s == "" {
		return
	}
	y := pdfH - yTop
	fmt.Fprintf(&b.cur.buf, "%.3f %.3f %.3f rg BT /%s %.2f Tf %.2f %.2f Td (%s) Tj ET\n",
		c.r, c.g, c.b, font, size, x, y, pdfEscapeStr(pdfAscii(s)))
}

func (b *pdfBuilder) textRight(xRight, yTop float64, s, font string, size float64, c pdfRGB) {
	b.text(xRight-pdfTextWidth(s, font, size), yTop, s, font, size, c)
}

func (b *pdfBuilder) textCenter(xCenter, yTop float64, s, font string, size float64, c pdfRGB) {
	b.text(xCenter-pdfTextWidth(s, font, size)/2, yTop, s, font, size, c)
}

// helvetica factor estimates for ASCII glyph widths (relative to font size).
func glyphFactor(r rune, bold bool) float64 {
	f := 0.556
	switch {
	case r == ' ':
		f = 0.278
	case r == 'i' || r == 'l' || r == 'j' || r == 'I' || r == '!' || r == '.' || r == ',' || r == ':' || r == ';' || r == '|' || r == '\'':
		f = 0.278
	case r == 'f' || r == 't' || r == 'r' || r == '(' || r == ')' || r == '[' || r == ']' || r == '/' || r == '{' || r == '}' || r == '-':
		f = 0.333
	case r == 'm' || r == 'w':
		f = 0.833
	case r == 'M' || r == 'W':
		f = 0.889
	case r == '@':
		f = 0.975
	case r == '&' || r == '%':
		f = 0.889
	case r == '1':
		f = 0.556
	case r >= 'A' && r <= 'Z':
		f = 0.667
	case r >= '0' && r <= '9':
		f = 0.556
	case r >= 'a' && r <= 'z':
		f = 0.5
		if r == 'c' || r == 's' || r == 'v' || r == 'x' || r == 'y' || r == 'z' || r == 'e' || r == 'a' || r == 'o' || r == 'n' || r == 'u' || r == 'k' {
			f = 0.5
		} else if r == 'b' || r == 'd' || r == 'g' || r == 'h' || r == 'p' || r == 'q' {
			f = 0.556
		}
	}
	if bold {
		f *= 1.04
	}
	return f
}

func pdfTextWidth(s, font string, size float64) float64 {
	ascii := pdfAscii(s)
	if font == "F3" {
		return float64(len(ascii)) * 0.6 * size
	}
	bold := font == "F2"
	total := 0.0
	for _, r := range ascii {
		total += glyphFactor(r, bold)
	}
	return total * size
}

// wrapText breaks s into lines that fit maxW with the given font and size.
func wrapText(s, font string, size, maxW float64) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var out []string
	for _, hard := range strings.Split(s, "\n") {
		hard = strings.TrimRight(hard, "\r")
		if strings.TrimSpace(hard) == "" {
			out = append(out, "")
			continue
		}
		words := strings.Fields(hard)
		cur := ""
		for _, w := range words {
			// Break a single word that is longer than the line.
			for pdfTextWidth(w, font, size) > maxW && len(w) > 1 {
				cut := len(w) - 1
				for cut > 1 && pdfTextWidth(w[:cut], font, size) > maxW {
					cut--
				}
				if cur != "" {
					out = append(out, cur)
					cur = ""
				}
				out = append(out, w[:cut])
				w = w[cut:]
			}
			if cur == "" {
				cur = w
				continue
			}
			if pdfTextWidth(cur+" "+w, font, size) <= maxW {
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

// paragraph writes wrapped text at the current cursor and advances y.
func (b *pdfBuilder) paragraph(s, font string, size float64, c pdfRGB, maxW, leading float64) {
	lines := wrapText(s, font, size, maxW)
	for _, ln := range lines {
		b.ensure(leading)
		b.text(pdfML, b.y+size, ln, font, size, c)
		b.y += leading
	}
}

func (b *pdfBuilder) paragraphAt(x float64, s, font string, size float64, c pdfRGB, maxW, leading float64) {
	lines := wrapText(s, font, size, maxW)
	for _, ln := range lines {
		b.ensure(leading)
		b.text(x, b.y+size, ln, font, size, c)
		b.y += leading
	}
}

func (b *pdfBuilder) sectionHeading(num, title string) {
	b.ensure(46)
	y := b.y
	if num != "" {
		b.text(pdfML, y+11, num, "F2", 9.5, b.accent)
	}
	b.text(pdfML+28, y+14, title, "F2", 17, b.accent)
	b.line(pdfML, y+22, pdfW-pdfMR, y+22, 1.4, b.accent)
	b.y += 36
}

func (b *pdfBuilder) subHeading(title string) {
	b.ensure(24)
	b.y += 4
	b.text(pdfML, b.y+9, strings.ToUpper(title), "F2", 8.6, b.accent)
	b.y += 16
}

// ---- document composition ----

func buildPDF(doc *Document) ([]byte, error) {
	b := newPDFBuilder(doc)
	b.drawCover()
	b.drawSummary()
	if doc.Kind == KindTechnical {
		b.addPage(false)
		b.sectionHeading("02", "Detailed Findings")
		if len(doc.Findings) == 0 {
			b.paraMuted("No findings were reported by this scan.")
		}
		for i := range doc.Findings {
			b.drawFinding(&doc.Findings[i], i+1)
		}
	}
	b.drawDecorations()
	return b.serialize(), nil
}

func (b *pdfBuilder) paraMuted(s string) {
	b.y += 4
	b.paragraph(s, "F1", 9.5, pdfRGB{0.29, 0.33, 0.39}, pdfContentW, 13.5)
}

func (b *pdfBuilder) drawCover() {
	doc := b.doc
	s := doc.Summary
	// Header band
	b.fillRect(0, 0, pdfW, 236, b.accent)
	white := pdfRGB{1, 1, 1}
	// Small monochrome Vulnera mark beside the organisation name.
	markSize := 22.0
	markTop := 37.0
	scale := markSize / 512.0
	mapPts := func(raw [][2]float64) [][2]float64 {
		out := make([][2]float64, 0, len(raw))
		for _, p := range raw {
			out = append(out, [2]float64{pdfML + p[0]*scale, markTop + p[1]*scale})
		}
		return out
	}
	b.fillPoly(mapPts([][2]float64{{102.64, 117.76}, {199.84, 117.76}, {256, 314.32}, {256, 411.52}}), pdfRGB{0.84, 0.9, 1})
	b.fillPoly(mapPts([][2]float64{{276, 326.32}, {328, 129.76}, {418, 129.76}, {276, 423.52}}), white)
	b.text(pdfML+markSize+8, 56, b.org, "F2", 15, white)
	b.textRight(pdfW-pdfMR, 56, "CONFIDENTIAL", "F2", 8.5, white)
	b.text(pdfML, 82, "APPLICATION SECURITY ASSESSMENT", "F1", 8.5, pdfRGB{0.86, 0.9, 0.96})
	b.text(pdfML, 146, "Security Assessment Report", "F2", 29, white)
	b.text(pdfML, 176, reportTitle(doc), "F2", 13, pdfRGB{0.92, 0.95, 0.99})
	b.text(pdfML, 200, doc.GeneratedAt.Format("02 Jan 2006 15:04 UTC")+"  |  Scan ID "+doc.Scan.ID, "F1", 9.5, pdfRGB{0.86, 0.9, 0.96})

	// Meta block
	b.y = 262
	b.text(pdfML, b.y, "ASSESSMENT OVERVIEW", "F2", 8.2, pdfRGB{0.29, 0.33, 0.39})
	b.y += 22
	items := [][2]string{
		{"Project / codebase", projectName(doc)},
		{"Repository", codebaseRepository(doc)},
		{"Codebase location", codebaseLocation(doc)},
		{"Branch / source ref", codebaseRevision(doc)},
		{"Report type", reportTitle(doc)},
		{"Scan ID", doc.Scan.ID},
		{"Scan date", scanDateLabel(doc)},
		{"Scan duration", scanDurationLabel(doc)},
		{"Report generated", doc.GeneratedAt.Format("02 Jan 2006 15:04 UTC")},
		{"Scan scope", strings.Join(doc.Scan.Types, ", ")},
		{"Security posture", fmt.Sprintf("%s (risk score %.1f)", strings.ToUpper(doc.Posture), s.RiskScore)},
		{"Findings", fmt.Sprintf("%s total, %s open, %s confirmed", formatInt(s.Total), formatInt(s.Open), formatInt(s.Confirmed))},
	}
	colW := (pdfContentW - 20) / 2
	for i := 0; i < len(items); i += 2 {
		for j := 0; j < 2 && i+j < len(items); j++ {
			x := pdfML + float64(j)*(colW+20)
			b.text(x, b.y+8, strings.ToUpper(items[i+j][0]), "F2", 7.3, pdfRGB{0.29, 0.33, 0.39})
			lines := wrapText(items[i+j][1], "F2", 10, colW)
			if len(lines) > 1 {
				lines = lines[:1]
				lines[0] += "..."
			}
			if len(lines) > 0 {
				b.text(x, b.y+22, lines[0], "F2", 10, pdfRGB{0.11, 0.15, 0.2})
			}
		}
		b.line(pdfML, b.y+30, pdfW-pdfMR, b.y+30, 0.5, pdfRGB{0.86, 0.88, 0.91})
		b.y += 38
	}

	// Severity cards
	b.y += 18
	b.text(pdfML, b.y+9, "FINDINGS BY SEVERITY", "F2", 8, pdfRGB{0.29, 0.33, 0.39})
	b.y += 22
	sevs := []string{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo}
	gap := 9.0
	cardW := (pdfContentW - gap*float64(len(sevs)-1)) / float64(len(sevs))
	cardH := 64.0
	for i, sev := range sevs {
		x := pdfML + float64(i)*(cardW+gap)
		col := rgbFromHex(severityColor(sev))
		b.fillRect(x, b.y, cardW, cardH, rgbFromHex(severitySoft(sev)))
		b.fillRect(x, b.y, cardW, 3, col)
		b.text(x+10, b.y+32, fmt.Sprintf("%d", s.BySeverity[sev]), "F2", 22, col)
		b.text(x+10, b.y+48, strings.ToUpper(sev), "F1", 7, pdfRGB{0.29, 0.33, 0.39})
	}
	b.y += cardH + 36

	// Contents
	b.text(pdfML, b.y, "CONTENTS", "F2", 8, rgbFromRGB(0.29, 0.33, 0.39))
	b.y += 16
	contents := []string{"01   Executive Summary and security posture", "      Remediation priorities, methodology and top concerns"}
	if doc.Kind == KindTechnical {
		contents = append(contents, "02   Detailed Findings with evidence and remediation", fmt.Sprintf("      %s findings, %s open, %s confirmed, risk score %.1f", formatInt(s.Total), formatInt(s.Open), formatInt(s.Confirmed), s.RiskScore))
	} else {
		contents = append(contents, fmt.Sprintf("      Top concerns: %d highest severity findings of %s", len(doc.TopFindings), formatInt(s.Total)))
	}
	for _, ln := range contents {
		b.text(pdfML, b.y+8, ln, "F1", 9, pdfRGB{0.2, 0.25, 0.32})
		b.y += 15
	}
	b.y += 12
	// Confidentiality note near the bottom of the cover
	if b.y < 690 {
		b.y = 690
	}
	b.line(pdfML, b.y, pdfW-pdfMR, b.y, 0.5, pdfRGB{0.86, 0.88, 0.91})
	b.y += 14
	note := fmt.Sprintf("%s | Confidential security assessment generated with Vulnera AppSec Platform. Distribution is limited to authorized personnel. Findings combine automated static analysis, independent verification and optional AI review, and should be validated by qualified security staff before wider distribution.", b.org)
	b.paragraph(note, "F1", 8.8, pdfRGB{0.27, 0.31, 0.37}, pdfContentW, 12.4)
}

func (b *pdfBuilder) drawSummary() {
	doc := b.doc
	s := doc.Summary
	b.addPage(false)
	b.sectionHeading("01", "Executive Summary")

	// KPI cards (6 across)
	cards := []struct{ v, k, sub string }{
		{fmt.Sprintf("%.1f", s.RiskScore), "Risk score", strings.ToUpper(doc.Posture) + " posture"},
		{formatInt(s.Total), "Total findings", ""},
		{formatInt(s.Open), "Open findings", ""},
		{formatInt(s.Confirmed), "Confirmed", ""},
		{formatInt(s.FilesScanned), "Files scanned", formatInt(s.LinesScanned) + " lines"},
		{formatDurationMS(s.DurationMS), "Scan time", fmt.Sprintf("%d engines", len(doc.Scan.Types))},
	}
	gap := 8.0
	cw := (pdfContentW - gap*float64(len(cards)-1)) / float64(len(cards))
	ch := 56.0
	line := pdfRGB{0.86, 0.88, 0.91}
	muted := pdfRGB{0.29, 0.33, 0.39}
	for i, c := range cards {
		x := pdfML + float64(i)*(cw+gap)
		b.strokeRect(x, b.y, cw, ch, 0.6, line)
		b.text(x+8, b.y+25, c.v, "F2", 16.5, b.accent)
		b.text(x+8, b.y+39, strings.ToUpper(c.k), "F2", 6.9, muted)
		if c.sub != "" {
			b.text(x+8, b.y+50, c.sub, "F1", 7.2, muted)
		}
	}
	b.y += ch + 18

	// Severity distribution and review status panels side by side
	colW := (pdfContentW - 14) / 2
	// compute heights: rows 18 each, header 26, padding 20
	sevRows := len(model.AllSeverities())
	statusRows := 0
	for _, st := range model.AllStatuses() {
		if s.ByStatus[st] > 0 || st == model.StatusConfirmed {
			statusRows++
		}
	}
	if statusRows == 0 {
		statusRows = 1
	}
	rows := sevRows
	if statusRows > rows {
		rows = statusRows
	}
	panelH := 34 + float64(rows)*18 + 10
	b.ensure(panelH + 10)
	b.strokeRect(pdfML, b.y, colW, panelH, 0.6, line)
	b.strokeRect(pdfML+colW+14, b.y, colW, panelH, 0.6, line)
	b.text(pdfML+12, b.y+18, "SEVERITY DISTRIBUTION", "F2", 8.2, b.accent)
	b.text(pdfML+colW+26, b.y+18, "REVIEW STATUS", "F2", 8.2, b.accent)
	// severity bars
	maxSev := 1
	for _, sev := range model.AllSeverities() {
		if s.BySeverity[sev] > maxSev {
			maxSev = s.BySeverity[sev]
		}
	}
	barX := pdfML + 78
	barW := colW - 78 - 40
	for i, sev := range model.AllSeverities() {
		ry := b.y + 32 + float64(i)*18
		n := s.BySeverity[sev]
		b.text(pdfML+12, ry+9, strings.ToUpper(sev), "F1", 7.8, muted)
		b.fillRect(barX, ry+1, barW, 8, rgbFromRGB(0.93, 0.95, 0.97))
		if n > 0 {
			w := barW * float64(n) / float64(maxSev)
			if w < 2 {
				w = 2
			}
			b.fillRect(barX, ry+1, w, 8, rgbFromHex(severityColor(sev)))
		}
		b.textRight(pdfML+colW-12, ry+8, fmt.Sprintf("%d", n), "F2", 8.5, pdfRGB{0.11, 0.15, 0.2})
	}
	// status rows
	row := 0
	for _, st := range model.AllStatuses() {
		n := s.ByStatus[st]
		if n == 0 && st != model.StatusConfirmed {
			continue
		}
		ry := b.y + 32 + float64(row)*18
		b.text(pdfML+colW+26, ry+9, strings.ToUpper(statusLabel(st)), "F1", 7.8, muted)
		b.textRight(pdfW-pdfMR-12, ry+8, fmt.Sprintf("%d", n), "F2", 8.5, pdfRGB{0.11, 0.15, 0.2})
		row++
	}
	b.y += panelH + 16

	// Remediation priorities
	b.subHeading("Remediation priorities")
	if len(doc.Priorities) == 0 {
		b.paraMuted("No open findings were recorded in this scan.")
	} else {
		maxP := 1
		for _, p := range doc.Priorities {
			if p.Count > maxP {
				maxP = p.Count
			}
		}
		count := len(doc.Priorities)
		if count > 10 {
			count = 10
		}
		b.ensure(float64(count)*17 + 8)
		for i := 0; i < count; i++ {
			p := doc.Priorities[i]
			ry := b.y
			b.text(pdfML, ry+9, p.Category, "F1", 9, pdfRGB{0.11, 0.15, 0.2})
			barX := pdfML + 130
			barW := pdfContentW - 130 - 40
			b.fillRect(barX, ry+2, barW, 8, rgbFromRGB(0.93, 0.95, 0.97))
			w := barW * float64(p.Count) / float64(maxP)
			if w < 2 {
				w = 2
			}
			b.fillRect(barX, ry+2, w, 8, b.accent)
			b.textRight(pdfW-pdfMR, ry+9, fmt.Sprintf("%d", p.Count), "F2", 8.5, pdfRGB{0.11, 0.15, 0.2})
			b.y += 17
		}
		b.y += 8
	}

	// Methodology callout
	b.ensure(60)
	callout := "Methodology. The assessment combined automated source review, dependency and infrastructure checks, independent verification of each finding, and optional AI-assisted review. Findings are ranked by severity and mapped to CWE identifiers where available. Only findings supported by deterministic evidence are marked confirmed. Severity counts include all findings reported by this scan."
	lines := wrapText(callout, "F1", 8.8, pdfContentW-22)
	h := float64(len(lines))*12.2 + 16
	b.ensure(h + 12)
	b.fillRect(pdfML, b.y, pdfContentW, h, rgbFromRGB(0.965, 0.972, 0.98))
	b.fillRect(pdfML, b.y, 3, h, b.accent)
	ty := b.y + 6
	for _, ln := range lines {
		b.text(pdfML+12, ty+9, ln, "F1", 8.8, pdfRGB{0.2, 0.25, 0.32})
		ty += 12.2
	}
	b.y += h + 14

	// Baseline comparison
	if doc.Baseline != nil && doc.Baseline.Summary != nil {
		bs := doc.Baseline.Summary
		b.subHeading("Comparison with baseline")
		txt := fmt.Sprintf("Baseline scan %s reported %s findings, %s open, risk score %.1f. Current scan reports %s findings, %s open, risk score %.1f.",
			doc.Baseline.ID, formatInt(bs.Total), formatInt(bs.Open), bs.RiskScore, formatInt(s.Total), formatInt(s.Open), s.RiskScore)
		b.paragraph(txt, "F1", 8.8, pdfRGB{0.2, 0.25, 0.32}, pdfContentW, 12.5)
		for _, sev := range model.AllSeverities() {
			cur := s.BySeverity[sev]
			old := bs.BySeverity[sev]
			b.ensure(15)
			b.text(pdfML, b.y+9, strings.ToUpper(sev), "F1", 7.5, muted)
			b.text(pdfML+110, b.y+9, fmt.Sprintf("baseline %d  ->  current %d  (%s)", old, cur, deltaLabel(cur-old)), "F1", 8.3, pdfRGB{0.2, 0.25, 0.32})
			b.y += 14
		}
		b.y += 6
	}

	// Compliance mapping
	b.drawCompliance()

	// CVE exposure
	b.drawCVEs()

	// Top concerns table for executive
	if doc.Kind != KindTechnical {
		b.subHeading("Top concerns")
		if len(doc.TopFindings) == 0 {
			b.paraMuted("No findings were reported by this scan.")
		} else {
			b.drawFindingsTable(doc.TopFindings)
			if s.Total > len(doc.TopFindings) {
				b.paraMuted(fmt.Sprintf("Showing the %d highest severity findings of %s total. A technical report contains the complete register.", len(doc.TopFindings), formatInt(s.Total)))
			}
		}
	}
}

func rgbFromRGB(r, g, b float64) pdfRGB { return pdfRGB{r, g, b} }

func (b *pdfBuilder) drawFindingsTable(findings []model.Finding) {
	cols := []struct {
		title string
		w     float64
	}{
		{"Severity", 70},
		{"Finding", pdfContentW - 70 - 140 - 76},
		{"Location", 140},
		{"Status", 76},
	}
	header := func() {
		b.ensure(26)
		b.fillRect(pdfML, b.y, pdfContentW, 20, b.accent)
		x := pdfML
		for _, c := range cols {
			b.text(x+6, b.y+13, strings.ToUpper(c.title), "F2", 7.6, pdfRGB{1, 1, 1})
			x += c.w
		}
		b.y += 20
	}
	header()
	lineC := rgbFromRGB(0.88, 0.9, 0.93)
	for i, f := range findings {
		titleLines := wrapText(f.Title, "F2", 8.8, cols[1].w-12)
		if len(titleLines) > 3 {
			titleLines = titleLines[:3]
			titleLines[2] = strings.TrimRight(titleLines[2], " ") + "..."
		}
		subLines := wrapText(f.RuleID+cweSuffix(f), "F1", 7.8, cols[1].w-12)
		if len(subLines) > 1 {
			subLines = subLines[:1]
			subLines[0] = strings.TrimRight(subLines[0], " ") + "..."
		}
		locLines := wrapText(locationLabel(f), "F3", 7.6, cols[2].w-12)
		if len(locLines) > 2 {
			locLines = locLines[:2]
			locLines[1] = locLines[1] + "..."
		}
		rows := len(titleLines) + len(subLines)
		if len(locLines) > rows {
			rows = len(locLines)
		}
		if rows < 1 {
			rows = 1
		}
		rowH := float64(rows)*11 + 12
		if rowH < 26 {
			rowH = 26
		}
		if b.room() < rowH {
			b.addPage(false)
			header()
		}
		y0 := b.y
		if i%2 == 1 {
			b.fillRect(pdfML, y0, pdfContentW, rowH, rgbFromRGB(0.972, 0.977, 0.985))
		}
		x := pdfML
		sevCol := rgbFromHex(severityColor(f.Severity))
		sevName := strings.ToUpper(f.Severity)
		bw := pdfTextWidth(sevName, "F2", 7) + 14
		if bw > cols[0].w-10 {
			bw = cols[0].w - 10
		}
		b.fillRect(x+5, y0+7, bw, 13, sevCol)
		b.textCenter(x+5+bw/2, y0+16, sevName, "F2", 7, pdfRGB{1, 1, 1})
		ty := y0 + 13
		for _, ln := range titleLines {
			b.text(x+cols[0].w+4, ty, ln, "F2", 8.8, pdfRGB{0.11, 0.15, 0.2})
			ty += 11
		}
		for _, ln := range subLines {
			b.text(x+cols[0].w+4, ty, ln, "F1", 7.8, pdfRGB{0.31, 0.35, 0.41})
			ty += 11
		}
		lx := x + cols[0].w + cols[1].w
		ly := y0 + 13
		for _, ln := range locLines {
			b.text(lx+4, ly, ln, "F3", 7.6, pdfRGB{0.2, 0.27, 0.36})
			ly += 11
		}
		sx := lx + cols[2].w
		chip := strings.ToUpper(statusLabel(f.Status))
		b.text(sx+4, y0+16, chip, "F2", 7, statusChipRGB(f.Status))
		b.line(pdfML, y0+rowH, pdfW-pdfMR, y0+rowH, 0.5, lineC)
		b.y = y0 + rowH
	}
	b.y += 8
}

func statusChipRGB(status string) pdfRGB {
	switch status {
	case model.StatusConfirmed:
		return rgbFromRGB(0.12, 0.32, 0.21)
	case model.StatusHighConfidence:
		return rgbFromRGB(0.12, 0.25, 0.41)
	case model.StatusPotential, model.StatusNeedsInvestigation:
		return rgbFromRGB(0.42, 0.27, 0.06)
	default:
		return rgbFromRGB(0.29, 0.33, 0.4)
	}
}

func (b *pdfBuilder) drawFinding(f *model.Finding, idx int) {
	muted := pdfRGB{0.29, 0.33, 0.39}
	ink := pdfRGB{0.11, 0.15, 0.2}
	sevCol := rgbFromHex(severityColor(f.Severity))

	// Header block. Reserve a right column for badges so wrapped titles never
	// run under them.
	sevLabel := strings.ToUpper(f.Severity)
	wBadge := pdfTextWidth(sevLabel, "F2", 7.2) + 16
	stLabel := strings.ToUpper(statusLabel(f.Status))
	wChip := pdfTextWidth(stLabel, "F2", 7.1) + 14
	badgeColW := wBadge
	if wChip > badgeColW {
		badgeColW = wChip
	}
	titleMaxW := pdfContentW - 40 - badgeColW - 24
	if titleMaxW < 180 {
		titleMaxW = 180
	}
	titleLines := wrapText(f.Title, "F2", 12.5, titleMaxW)
	if len(titleLines) == 0 {
		titleLines = []string{"(untitled finding)"}
	}
	headH := float64(len(titleLines))*15 + 46
	b.ensure(headH + 30)
	y0 := b.y
	b.fillRect(pdfML, y0, pdfContentW, headH, rgbFromRGB(0.965, 0.972, 0.98))
	b.fillRect(pdfML, y0, 4, headH, sevCol)
	b.text(pdfML+14, y0+22, fmt.Sprintf("%02d", idx), "F2", 9.5, muted)
	ty := y0 + 24
	for _, ln := range titleLines {
		b.text(pdfML+40, ty, ln, "F2", 12.5, ink)
		ty += 15
	}
	sub := fitText(fmt.Sprintf("%s  |  %s  |  %s", locationLabel(*f), f.RuleID, f.Engine), "F1", 8.4, titleMaxW)
	b.text(pdfML+40, ty+2, sub, "F1", 8.4, muted)

	// Badges at top-right of header: filled severity badge, outlined status chip.
	bx := pdfW - pdfMR - 12 - wBadge
	b.fillRect(bx, y0+9, wBadge, 14, sevCol)
	b.textCenter(bx+wBadge/2, y0+19, sevLabel, "F2", 7.2, pdfRGB{1, 1, 1})
	cx := pdfW - pdfMR - 12 - wChip
	chipCol := statusChipRGB(f.Status)
	b.fillRect(cx, y0+27, wChip, 14, rgbFromRGB(0.98, 0.985, 0.992))
	b.strokeRect(cx, y0+27, wChip, 14, 0.7, chipCol)
	b.textCenter(cx+wChip/2, y0+37, stLabel, "F2", 7.1, chipCol)
	b.y = y0 + headH + 12

	// Facts panel (two-column grid, two lines per value when needed)
	type kv struct{ k, v string }
	var facts []kv
	addFact := func(k, v string) {
		if strings.TrimSpace(v) == "" {
			return
		}
		facts = append(facts, kv{k, v})
	}
	addFact("Rule", f.RuleID)
	addFact("Engine", f.Engine)
	addFact("Category", f.Category)
	addFact("Confidence", fmt.Sprintf("%d%%", f.Confidence))
	if f.Location.File != "" {
		loc := f.Location.File
		if f.Location.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Location.Line)
		}
		addFact("Location", loc)
	}
	addFact("CWE", strings.Join(f.CWEs, ", "))
	addFact("OWASP", f.OWASP)
	if f.Package != nil {
		addFact("Package", fmt.Sprintf("%s %s (%s)", f.Package.Name, f.Package.Version, f.Package.Ecosystem))
		addFact("Fixed version", nonEmpty(f.Package.FixedVersion, "n/a"))
		if len(f.Package.AdvisoryIDs) > 0 {
			addFact("Advisories", strings.Join(f.Package.AdvisoryIDs, ", "))
		}
	}
	if f.Verification != nil {
		addFact("Verification", fmt.Sprintf("%s (%s)", nonEmpty(f.Verification.IndependentStatus, "n/a"), f.Verification.Method))
	}
	if len(facts) > 0 {
		colW := (pdfContentW - 28) / 2
		// Pre-wrap values and derive per-row heights.
		type cell struct {
			k     string
			lines []string
		}
		cells := make([]cell, len(facts))
		for i, kv := range facts {
			lines := wrapText(kv.v, "F2", 8.6, colW-6)
			if len(lines) > 2 {
				lines = lines[:2]
				lines[1] = strings.TrimRight(lines[1], " ") + "..."
			}
			cells[i] = cell{k: kv.k, lines: lines}
		}
		rows := (len(cells) + 1) / 2
		rowH := make([]float64, rows)
		for r := range rowH {
			rowH[r] = 26
			for c := 0; c < 2; c++ {
				i := r*2 + c
				if i < len(cells) && len(cells[i].lines) > 1 {
					rowH[r] = 36
				}
			}
		}
		panelH := 12.0
		for _, h := range rowH {
			panelH += h
		}
		b.ensure(panelH + 8)
		b.strokeRect(pdfML, b.y, pdfContentW, panelH, 0.6, rgbFromRGB(0.86, 0.88, 0.91))
		yy := b.y + 8
		for r := 0; r < rows; r++ {
			for c := 0; c < 2; c++ {
				i := r*2 + c
				if i >= len(cells) {
					continue
				}
				x := pdfML + 10 + float64(c)*(colW+8)
				b.text(x, yy+7, strings.ToUpper(cells[i].k), "F2", 7, muted)
				ly := yy + 18
				for _, ln := range cells[i].lines {
					b.text(x, ly, ln, "F2", 8.6, ink)
					ly += 11
				}
			}
			yy += rowH[r]
		}
		b.y += panelH + 10
	}

	if f.Proof != nil {
		b.drawProofBlock(f.Proof)
	}
	if f.DueDate != nil || f.Waiver != nil || f.IssueURL != "" {
		b.subHeading("Remediation tracking")
		if f.DueDate != nil {
			b.text(pdfML+10, b.y+9, "Due date: "+f.DueDate.Format("02 Jan 2006"), "F1", 8.6, ink)
			b.y += 13
		}
		if f.Waiver != nil {
			b.paragraphAt(pdfML+10, "Accepted risk until "+f.Waiver.Until.Format("02 Jan 2006")+": "+f.Waiver.Reason, "F1", 8.6, ink, pdfContentW-20, 12)
		}
		if f.IssueURL != "" {
			b.paragraphAt(pdfML+10, "Tracking issue: "+f.IssueURL, "F1", 8.6, ink, pdfContentW-20, 12)
		}
		b.y += 3
	}
	if f.Description != "" {
		b.subHeading("Description")
		b.paragraph(f.Description, "F1", 9.3, ink, pdfContentW, 13)
	}
	if f.Impact != "" {
		b.subHeading("Impact")
		b.paragraph(f.Impact, "F1", 9.3, ink, pdfContentW, 13)
	}
	if f.Source != "" || f.Sink != "" {
		b.subHeading("Data flow")
		b.paragraph("Source: "+nonEmpty(f.Source, "n/a")+"\nSink: "+nonEmpty(f.Sink, "n/a"), "F3", 7.9, pdfRGB{0.2, 0.27, 0.36}, pdfContentW, 12)
	}
	if len(f.ExecutionPath) > 0 {
		b.paragraph("Execution path: "+strings.Join(f.ExecutionPath, " -> "), "F1", 8.4, muted, pdfContentW, 11.5)
	}
	if f.Code != "" {
		b.subHeading("Relevant code")
		b.drawCodeBlock(f.Code, false)
	}
	for _, ev := range f.Evidence {
		if strings.TrimSpace(ev.Content) == "" {
			continue
		}
		label := "EVIDENCE: " + strings.ToUpper(ev.Kind)
		if ev.Label != "" {
			label += " - " + ev.Label
		}
		if ev.File != "" {
			label += " (" + ev.File
			if ev.Line > 0 {
				label += fmt.Sprintf(":%d", ev.Line)
			}
			label += ")"
		}
		b.subHeading(label)
		b.drawCodeBlock(ev.Content, false)
	}
	if f.Remediation != "" {
		if b.room() < 90 {
			b.addPage(false)
		}
		b.subHeading("Remediation")
		for _, blk := range parseStructured(f.Remediation) {
			switch blk.Kind {
			case "label":
				if blk.Text == "" {
					b.ensure(26)
					b.text(pdfML+10, b.y+9, strings.ToUpper(blk.Label), "F2", 7.6, b.accent)
					b.y += 14
					continue
				}
				need := 14 + float64(len(wrapText(blk.Text, "F1", 9.1, pdfContentW-20)))*12.4 + 6
				if b.room() < need {
					b.addPage(false)
				}
				b.text(pdfML+10, b.y+9, strings.ToUpper(blk.Label), "F2", 7.6, b.accent)
				b.y += 13
				b.paragraphAt(pdfML+10, blk.Text, "F1", 9.1, ink, pdfContentW-20, 12.4)
				b.y += 4
			case "bullet":
				b.ensure(16)
				b.text(pdfML+12, b.y+9, "-", "F1", 9, ink)
				b.paragraphAt(pdfML+22, blk.Text, "F1", 9, ink, pdfContentW-26, 12.2)
				b.y += 2
			case "step":
				b.ensure(16)
				b.text(pdfML+12, b.y+9, fmt.Sprintf("%d.", blk.Num), "F2", 8.6, b.accent)
				b.paragraphAt(pdfML+26, blk.Text, "F1", 9, ink, pdfContentW-30, 12.2)
				b.y += 2
			case "code":
				b.y += 2
				b.drawCodeBlock(blk.Text, true)
			default:
				b.paragraphAt(pdfML+10, blk.Text, "F1", 9.1, ink, pdfContentW-20, 12.4)
				b.y += 4
			}
		}
		if f.FixExample != "" && !remediationHasCode(f.Remediation, f.FixExample) {
			if b.room() < 70 {
				b.addPage(false)
			}
			b.subHeading("Recommended fix example")
			b.drawCodeBlock(f.FixExample, true)
		}
	}
	if f.Verification != nil && len(f.Verification.Checks) > 0 {
		b.subHeading("Verification checks")
		for _, ch := range f.Verification.Checks {
			detail := ch.Name
			if ch.Detail != "" {
				detail += optDetail(ch.Detail)
			}
			lines := wrapText(detail, "F1", 8.7, pdfContentW-54)
			if len(lines) == 0 {
				continue
			}
			b.ensure(float64(len(lines))*12 + 6)
			pass := ch.Passed
			tag := "FAIL"
			col := pdfRGB{0.54, 0.12, 0.09}
			bg := rgbFromRGB(0.99, 0.92, 0.91)
			if pass {
				tag = "PASS"
				col = pdfRGB{0.12, 0.32, 0.21}
				bg = rgbFromRGB(0.9, 0.96, 0.93)
			}
			b.fillRect(pdfML, b.y+2, 36, 12, bg)
			b.text(pdfML+6, b.y+11, tag, "F2", 7, col)
			ty := b.y
			for _, ln := range lines {
				b.text(pdfML+44, ty+10, ln, "F1", 8.7, ink)
				ty += 12
			}
			b.y = ty + 3
		}
		b.y += 4
		if f.Verification.Notes != "" {
			b.paragraph(f.Verification.Notes, "F1", 8.3, muted, pdfContentW, 11.5)
		}
	}
	if refs := unseenReferences(f.References, f.Remediation); len(refs) > 0 {
		b.subHeading("References")
		for _, r := range refs {
			b.ensure(13)
			b.text(pdfML+4, b.y+9, "- "+r, "F1", 8.5, ink)
			b.y += 13
		}
	}
	b.y += 8
	b.ensure(18)
	b.line(pdfML, b.y, pdfW-pdfMR, b.y, 0.5, rgbFromRGB(0.86, 0.88, 0.91))
	b.y += 20
}

// fitText trims text with an ellipsis so it fits maxW on a single line.
func fitText(s, font string, size, maxW float64) string {
	if pdfTextWidth(s, font, size) <= maxW {
		return s
	}
	for len(s) > 1 && pdfTextWidth(s+"...", font, size) > maxW {
		s = s[:len(s)-1]
	}
	return strings.TrimRight(s, " ") + "..."
}

// remediationHasCode reports whether the remediation guidance already includes
// the same code shown in FixExample.
func remediationHasCode(remediation, fix string) bool {
	want := strings.TrimSpace(fix)
	if want == "" {
		return false
	}
	for _, blk := range parseStructured(remediation) {
		if blk.Kind == "code" && strings.TrimSpace(blk.Text) == want {
			return true
		}
	}
	return false
}

// unseenReferences drops reference IDs that already appear in the remediation
// text so the report does not print the same CWE twice.
func unseenReferences(refs []string, remediation string) []string {
	var out []string
	for _, r := range refs {
		key := strings.TrimSpace(r)
		if key == "" {
			continue
		}
		if strings.Contains(remediation, key) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// drawCodeBlock renders a monospaced block with a background. dark=true uses a
// dark background with light text, otherwise a light gray paper style. Long
// blocks split across pages.
func (b *pdfBuilder) drawCodeBlock(code string, light bool) {
	fontSize := 7.8
	lineH := 10.9
	pad := 8.0
	maxChars := int((pdfContentW - pad*2) / (fontSize * 0.6))
	if maxChars < 24 {
		maxChars = 24
	}
	var lines []string
	raw := strings.ReplaceAll(code, "\r\n", "\n")
	for _, rawLine := range strings.Split(raw, "\n") {
		line := pdfAscii(strings.ReplaceAll(rawLine, "\t", "    "))
		if strings.TrimSpace(line) == "" {
			lines = append(lines, "")
			continue
		}
		first := true
		for len(line) > maxChars {
			cut := maxChars
			if idx := strings.LastIndex(line[:maxChars], " "); idx > maxChars*2/3 {
				cut = idx
			}
			prefix := ""
			if !first {
				prefix = "    "
			}
			lines = append(lines, prefix+strings.TrimRight(line[:cut], " "))
			line = strings.TrimLeft(line[cut:], " ")
			first = false
		}
		prefix := ""
		if !first {
			prefix = "    "
		}
		lines = append(lines, prefix+line)
	}
	// drop trailing blank lines
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return
	}
	fg := pdfRGB{0.9, 0.92, 0.95}
	bg := pdfRGB{0.059, 0.09, 0.165}
	if light {
		fg = pdfRGB{0.09, 0.24, 0.16}
		bg = pdfRGB{0.94, 0.97, 0.95}
	}
	firstChunk := true
	for len(lines) > 0 {
		avail := b.room() - 14
		fit := int((avail - pad*2) / lineH)
		if fit < 4 {
			b.addPage(false)
			continue
		}
		if fit > 52 {
			fit = 52
		}
		chunk := lines
		if len(chunk) > fit {
			chunk = lines[:fit]
		}
		h := float64(len(chunk))*lineH + pad*2
		if b.room() < h+4 {
			b.addPage(false)
			continue
		}
		if !firstChunk {
			b.subHeading("Code excerpt (continued)")
		}
		firstChunk = false
		b.fillRect(pdfML, b.y, pdfContentW, h, bg)
		if light {
			b.strokeRect(pdfML, b.y, pdfContentW, h, 0.5, rgbFromRGB(0.81, 0.89, 0.84))
		}
		ty := b.y + pad
		for _, ln := range chunk {
			b.text(pdfML+pad, ty+fontSize, ln, "F3", fontSize, fg)
			ty += lineH
		}
		b.y += h + 8
		lines = lines[len(chunk):]
		if len(lines) > 0 {
			b.addPage(false)
		}
	}
}

// drawDecorations adds running headers and footers to every non-cover page.
func (b *pdfBuilder) drawDecorations() {
	total := len(b.pages)
	lineC := rgbFromRGB(0.86, 0.88, 0.91)
	muted := pdfRGB{0.31, 0.35, 0.41}
	pageNo := 0
	for _, p := range b.pages {
		pageNo++
		prev := b.cur
		b.cur = p
		if !p.cover {
			b.line(pdfML, 40, pdfW-pdfMR, 40, 0.7, b.accent)
			b.text(pdfML, 33, b.org+" | "+projectName(b.doc), "F2", 8, muted)
			b.textRight(pdfW-pdfMR, 33, strings.ToUpper(reportTitle(b.doc)), "F2", 7.6, muted)
			b.line(pdfML, pdfH-38, pdfW-pdfMR, pdfH-38, 0.5, lineC)
			b.text(pdfML, pdfH-25, "Confidential  |  "+projectName(b.doc)+"  |  Generated "+b.doc.GeneratedAt.Format("02 Jan 2006 15:04 UTC"), "F1", 7.8, muted)
			b.textRight(pdfW-pdfMR, pdfH-25, fmt.Sprintf("Page %d of %d", pageNo, total), "F1", 7.8, muted)
		}
		b.cur = prev
	}
}

// serialize assembles the PDF file with the fixed object table.
func (b *pdfBuilder) serialize() []byte {
	var objects [][]byte
	add := func(body string) { objects = append(objects, []byte(body)) }
	add("<< /Type /Catalog /Pages 2 0 R >>")
	var kids []string
	for i := range b.pages {
		kids = append(kids, fmt.Sprintf("%d 0 R", 5+2*i))
	}
	add(fmt.Sprintf("<< /Type /Pages /Kids [ %s ] /Count %d >>", strings.Join(kids, " "), len(b.pages)))
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
	// Object 6 is Courier; page objects start after fonts.
	// Reorder: objects 1..6 fixed, then pages/content pairs starting at 7.
	objects = objects[:0]
	add("<< /Type /Catalog /Pages 2 0 R >>")
	kids = nil
	for i := range b.pages {
		kids = append(kids, fmt.Sprintf("%d 0 R", 7+2*i))
	}
	add(fmt.Sprintf("<< /Type /Pages /Kids [ %s ] /Count %d >>", strings.Join(kids, " "), len(b.pages)))
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
	add("<< /Producer (Vulnera AppSec Platform) /Creator (Vulnera) >>")
	for i, p := range b.pages {
		pageObj := 7 + 2*i
		contentObj := pageObj + 1
		add(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R >>", pdfW, pdfH, contentObj))
		stream := p.buf.String()
		add(fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(stream), stream))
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
	return out.Bytes()
}

// drawCompliance renders the OWASP Top 10 alignment table in the summary.
func (b *pdfBuilder) drawCompliance() {
	doc := b.doc
	if len(doc.Compliance) == 0 {
		return
	}
	b.subHeading("Compliance mapping")
	b.paragraph("Heuristic mapping of findings to OWASP Top 10 2021 categories for reporting. This is a coverage indicator, not a certification or audit opinion.", "F1", 8.1, rgbFromRGB(0.35, 0.39, 0.45), pdfContentW, 11.5)
	b.y += 2
	// table header
	cols := []struct {
		t string
		w float64
	}{{"Control", 58}, {"Category", pdfContentW - 58 - 58 - 46 - 60}, {"Findings", 58}, {"Open", 46}, {"Highest", 60}}
	header := func() {
		b.ensure(22)
		b.fillRect(pdfML, b.y, pdfContentW, 16, b.accent)
		x := pdfML
		for _, c := range cols {
			b.text(x+5, b.y+11, strings.ToUpper(c.t), "F2", 6.9, pdfRGB{1, 1, 1})
			x += c.w
		}
		b.y += 16
	}
	header()
	for i, row := range doc.Compliance {
		if b.room() < 20 {
			b.addPage(false)
			header()
		}
		y0 := b.y
		if i%2 == 1 {
			b.fillRect(pdfML, y0, pdfContentW, 16, rgbFromRGB(0.972, 0.977, 0.985))
		}
		b.text(pdfML+5, y0+11, row.Control, "F2", 7.6, b.accent)
		nameLines := wrapText(row.Name, "F1", 7.8, cols[1].w-8)
		name := row.Name
		if len(nameLines) > 0 {
			name = nameLines[0]
		}
		b.text(pdfML+cols[0].w+4, y0+11, name, "F1", 7.8, rgbFromRGB(0.11, 0.15, 0.2))
		b.text(pdfML+cols[0].w+cols[1].w+5, y0+11, fmt.Sprintf("%d", row.Findings), "F2", 7.8, rgbFromRGB(0.11, 0.15, 0.2))
		b.text(pdfML+cols[0].w+cols[1].w+cols[2].w+5, y0+11, fmt.Sprintf("%d", row.Open), "F1", 7.8, rgbFromRGB(0.11, 0.15, 0.2))
		high := "none"
		if row.Highest != "" {
			high = strings.ToUpper(row.Highest)
		}
		b.text(pdfML+cols[0].w+cols[1].w+cols[2].w+cols[3].w+4, y0+11, high, "F2", 7.2, rgbFromHex(severityColor(strings.ToLower(high))))
		b.line(pdfML, y0+16, pdfW-pdfMR, y0+16, 0.4, rgbFromRGB(0.88, 0.9, 0.93))
		b.y = y0 + 16
	}
	b.y += 12
}

// drawProofBlock renders the reproduction proof for an HTTP finding.
func (b *pdfBuilder) drawProofBlock(p *model.Proof) {
	b.subHeading("Reproduction proof")
	state := "OBSERVED"
	col := rgbFromRGB(0.42, 0.27, 0.06)
	if p.Reproduced {
		state = "REPRODUCED"
		col = rgbFromRGB(0.12, 0.32, 0.21)
	}
	b.ensure(40)
	b.text(pdfML+2, b.y+9, state, "F2", 8, col)
	line := fmt.Sprintf("%s %s", p.Method, p.URL)
	if p.StatusCode > 0 {
		line += fmt.Sprintf("  ->  HTTP %d", p.StatusCode)
	}
	if p.DurationMS > 0 {
		line += fmt.Sprintf("  (%d ms)", p.DurationMS)
	}
	b.paragraphAt(pdfML+84, line, "F3", 7.6, rgbFromRGB(0.2, 0.27, 0.36), pdfContentW-90, 11)
	b.y += 4
	if p.ResponseExcerpt != "" {
		b.drawCodeBlock(p.ResponseExcerpt, false)
	}
	if p.Replayable {
		b.paragraphAt(pdfML+2, "Safe GET request, replayable from the finding page.", "F1", 7.8, rgbFromRGB(0.35, 0.39, 0.45), pdfContentW-4, 11)
		b.y += 2
	}
}

// drawCVEs renders the CVE exposure section in the executive summary.
func (b *pdfBuilder) drawCVEs() {
	doc := b.doc
	if len(doc.CVEs) == 0 {
		return
	}
	ink := rgbFromRGB(0.11, 0.15, 0.2)
	muted := rgbFromRGB(0.29, 0.33, 0.39)
	lineC := rgbFromRGB(0.88, 0.9, 0.93)
	kev, exploited := 0, 0
	for _, c := range doc.CVEs {
		if c.KEV {
			kev++
		}
		if c.Exploited {
			exploited++
		}
	}
	b.subHeading("CVE exposure")
	b.paragraph(fmt.Sprintf("%d unique CVE(s) affect dependencies in this scan. %d listed in CISA KEV, %d with known exploit availability.", len(doc.CVEs), kev, exploited), "F1", 8.2, muted, pdfContentW, 11.5)
	b.y += 4
	for _, c := range doc.CVEs {
		// Precompute wrapped lines so the block never breaks badly.
		titleLines := wrapText(c.Title, "F2", 8.6, pdfContentW-96)
		if len(titleLines) == 0 {
			titleLines = []string{c.Type}
		}
		typeLine := "Type: " + c.Type
		var pkgParts []string
		for _, pk := range c.Packages {
			part := pk.Name + " " + pk.Version
			if pk.FixedVersion != "" {
				part += " (fixed " + pk.FixedVersion + ")"
			}
			pkgParts = append(pkgParts, part)
		}
		if len(pkgParts) == 0 && c.FixedVersion != "" {
			pkgParts = append(pkgParts, "fixed in "+c.FixedVersion)
		}
		pkgLine := "Affected package: " + strings.Join(pkgParts, ", ")
		pkgLines := wrapText(pkgLine, "F1", 7.9, pdfContentW-16)
		remLines := wrapText("Remediation: "+nonEmpty(c.Remediation, "Update the dependency to a patched version."), "F1", 7.9, pdfContentW-16)
		blockH := 16 + float64(len(titleLines))*11 + 12 + float64(len(pkgLines)+len(remLines))*10.5 + 8
		if b.room() < blockH {
			b.addPage(false)
		}
		y0 := b.y
		b.fillRect(pdfML, y0, 3, blockH, rgbFromHex(severityColor(c.Severity)))
		// ID + severity badge on the first line.
		bx := pdfML + 12
		b.text(bx, y0+11, c.CVE, "F2", 9, ink)
		badgeX := bx + pdfTextWidth(c.CVE, "F2", 9) + 8
		sevLabel := strings.ToUpper(c.Severity)
		sevW := pdfTextWidth(sevLabel, "F2", 6.4) + 12
		b.fillRect(badgeX, y0+2, sevW, 11, rgbFromHex(severityColor(c.Severity)))
		b.textCenter(badgeX+sevW/2, y0+10, sevLabel, "F2", 6.4, pdfRGB{1, 1, 1})
		tagX := badgeX + sevW + 6
		if c.KEV {
			b.text(tagX, y0+11, "KEV", "F2", 7, rgbFromRGB(0.5, 0.12, 0.09))
			tagX += pdfTextWidth("KEV", "F2", 7) + 8
		}
		if c.Exploited {
			b.text(tagX, y0+11, "EXPLOITED", "F2", 7, rgbFromRGB(0.42, 0.27, 0.06))
		}
		ty := y0 + 24
		for _, ln := range titleLines {
			b.text(bx, ty, ln, "F2", 8.6, ink)
			ty += 11
		}
		b.text(bx, ty, typeLine, "F1", 7.9, muted)
		ty += 11
		for _, ln := range pkgLines {
			b.text(bx, ty, ln, "F1", 7.9, ink)
			ty += 10.5
		}
		for _, ln := range remLines {
			b.text(bx, ty, ln, "F1", 7.9, ink)
			ty += 10.5
		}
		b.line(pdfML, y0+blockH, pdfW-pdfMR, y0+blockH, 0.4, lineC)
		b.y = y0 + blockH + 6
	}
	b.y += 6
}
