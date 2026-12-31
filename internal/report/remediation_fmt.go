package report

import (
	"regexp"
	"strings"
)

// remBlock is one structured piece of remediation guidance parsed from the
// engine's plain-text format (labelled lines, bullets, numbered steps, code).
type remBlock struct {
	Kind  string // "text", "label", "bullet", "step", "code"
	Label string
	Text  string
	Num   int
}

var (
	remLabelRe = regexp.MustCompile(`^([A-Z][A-Za-z0-9 /&()+-]{1,40}):\s*(.*)$`)
	remStepRe  = regexp.MustCompile(`^(\d+)[.)]\s+(.*)$`)
	fenceRe    = regexp.MustCompile("^```")
)

// parseStructured turns remediation prose into blocks so reports can show real
// headings, lists and code instead of a wall of text or raw markdown fences.
func parseStructured(s string) []remBlock {
	var blocks []remBlock
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	var buf []string
	var code []string
	inCode := false
	flush := func() {
		if len(buf) == 0 {
			return
		}
		text := strings.ReplaceAll(strings.TrimSpace(strings.Join(buf, " ")), "`", "")
		buf = nil
		if text != "" {
			blocks = append(blocks, remBlock{Kind: "text", Text: text})
		}
	}
	flushCode := func() {
		if len(code) == 0 {
			return
		}
		blocks = append(blocks, remBlock{Kind: "code", Text: strings.Join(code, "\n")})
		code = nil
	}
	for _, raw := range lines {
		line := strings.TrimRight(raw, " ")
		trimmed := strings.TrimSpace(line)
		if fenceRe.MatchString(trimmed) {
			if inCode {
				flushCode()
				inCode = false
			} else {
				flush()
				inCode = true
			}
			continue
		}
		if inCode {
			code = append(code, line)
			continue
		}
		if trimmed == "" {
			flush()
			continue
		}
		if strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* ") {
			flush()
			blocks = append(blocks, remBlock{Kind: "bullet", Text: strings.ReplaceAll(strings.TrimSpace(trimmed[2:]), "`", "")})
			continue
		}
		if m := remStepRe.FindStringSubmatch(trimmed); m != nil {
			flush()
			num := 0
			for _, c := range m[1] {
				num = num*10 + int(c-'0')
			}
			blocks = append(blocks, remBlock{Kind: "step", Text: strings.ReplaceAll(strings.TrimSpace(m[2]), "`", ""), Num: num})
			continue
		}
		if m := remLabelRe.FindStringSubmatch(trimmed); m != nil && len(m[1]) <= 40 {
			// Avoid treating paths or URLs with colons as labels.
			label := strings.TrimSpace(m[1])
			if !strings.ContainsAny(label, "\\/") {
				flush()
				blocks = append(blocks, remBlock{Kind: "label", Label: label, Text: strings.ReplaceAll(strings.TrimSpace(m[2]), "`", "")})
				continue
			}
		}
		buf = append(buf, trimmed)
	}
	if inCode {
		flushCode()
	}
	flush()
	return blocks
}

// extractFences returns the contents of markdown code fences when present, or
// the original text otherwise. Used for FixExample which should be plain code.
func extractFences(s string) string {
	if !strings.Contains(s, "```") {
		return s
	}
	var blocks []string
	var cur []string
	inCode := false
	for _, raw := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if fenceRe.MatchString(strings.TrimSpace(raw)) {
			if inCode {
				blocks = append(blocks, strings.Join(cur, "\n"))
				cur = nil
				inCode = false
			} else {
				inCode = true
			}
			continue
		}
		if inCode {
			cur = append(cur, raw)
		}
	}
	if inCode && len(cur) > 0 {
		blocks = append(blocks, strings.Join(cur, "\n"))
	}
	if len(blocks) == 0 {
		return s
	}
	return strings.Join(blocks, "\n")
}
