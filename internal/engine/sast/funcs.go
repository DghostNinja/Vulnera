package sast

import (
	"regexp"
	"strings"

	"vulnera/internal/fileutil"
)

type FuncDef struct {
	Name       string
	File       string
	Lang       string
	Params     []string
	StartLine  int // 1-based line of definition
	EndLine    int
	Indent     int
}

type funcIndex struct {
	byName map[string][]*FuncDef
	byFile map[string][]*FuncDef
}

func buildFuncIndex(files []fileutil.SourceFile) *funcIndex {
	idx := &funcIndex{byName: map[string][]*FuncDef{}, byFile: map[string][]*FuncDef{}}
	for _, f := range files {
		if !fileutil.IsCodeLang(f.Lang) {
			continue
		}
		funcs := parseFunctions(f)
		idx.byFile[f.RelPath] = funcs
		for _, fn := range funcs {
			idx.byName[fn.Name] = append(idx.byName[fn.Name], fn)
		}
	}
	return idx
}

func parseFunctions(f fileutil.SourceFile) []*FuncDef {
	switch f.Lang {
	case "python":
		return parsePythonFunctions(f)
	case "javascript":
		return parseJSFunctions(f)
	case "java", "csharp":
		return parseBraceFunctions(f, f.Lang)
	case "go":
		return parseGoFunctions(f)
	case "php":
		return parsePHPFunctions(f)
	case "ruby":
		return parseRubyFunctions(f)
	}
	return nil
}

var pyDefRe = regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)`)
var rubyDefRe = regexp.MustCompile(`^(\s*)def\s+([A-Za-z_]\w*[?!=]?)\s*(?:\(([^)]*)\))?`)

func parsePythonFunctions(f fileutil.SourceFile) []*FuncDef {
	var out []*FuncDef
	for i, line := range f.Lines {
		m := pyDefRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		indent := len(m[1])
		start := i + 1
		end := len(f.Lines)
		for j := i + 1; j < len(f.Lines); j++ {
			t := f.Lines[j]
			trim := strings.TrimSpace(t)
			if trim == "" || strings.HasPrefix(trim, "#") {
				continue
			}
			ind := leadingSpaces(t)
			if ind <= indent {
				end = j
				break
			}
		}
		out = append(out, &FuncDef{
			Name: m[2], File: f.RelPath, Lang: f.Lang,
			Params: parseParams(m[3], f.Lang), StartLine: start, EndLine: end, Indent: indent,
		})
	}
	return out
}

var rubyEndRe = regexp.MustCompile(`^\s*end\b`)

func parseRubyFunctions(f fileutil.SourceFile) []*FuncDef {
	var out []*FuncDef
	for i, line := range f.Lines {
		m := rubyDefRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		indent := len(m[1])
		start := i + 1
		end := len(f.Lines)
		for j := i + 1; j < len(f.Lines); j++ {
			if rubyEndRe.MatchString(f.Lines[j]) && leadingSpaces(f.Lines[j]) <= indent {
				end = j + 1
				break
			}
		}
		out = append(out, &FuncDef{
			Name: m[2], File: f.RelPath, Lang: f.Lang,
			Params: parseParams(m[3], f.Lang), StartLine: start, EndLine: end, Indent: indent,
		})
	}
	return out
}

var jsFuncRe = regexp.MustCompile(`^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)`)
var jsArrowRe = regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>`)
var jsMethodRe = regexp.MustCompile(`^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{`)
var jsControl = map[string]bool{"if": true, "for": true, "while": true, "switch": true, "catch": true, "function": true, "return": true}

func parseJSFunctions(f fileutil.SourceFile) []*FuncDef {
	var out []*FuncDef
	for i, line := range f.Lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "*") {
			continue
		}
		name, params := "", ""
		if m := jsFuncRe.FindStringSubmatch(line); m != nil {
			name, params = m[1], m[2]
		} else if m := jsArrowRe.FindStringSubmatch(line); m != nil {
			name, params = m[1], m[2]
		} else if m := jsMethodRe.FindStringSubmatch(line); m != nil {
			if jsControl[m[1]] || strings.HasPrefix(trim, "@") {
				continue
			}
			name, params = m[1], m[2]
		}
		if name == "" {
			continue
		}
		start := i + 1
		end := start
		if strings.Contains(line, "{") {
			end = findBraceEnd(f.Lines, i)
		} else if strings.Contains(line, "=>") {
			end = start
		}
		out = append(out, &FuncDef{
			Name: name, File: f.RelPath, Lang: f.Lang,
			Params: parseParams(params, f.Lang), StartLine: start, EndLine: end, Indent: leadingSpaces(line),
		})
	}
	return out
}

var javaMethodRe = regexp.MustCompile(`^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|native|default|async|virtual|override|sealed|internal)\s+)*(?:[\w<>\[\],.?]+(?:\s+[\w<>\[\],.?]+)*)\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:throws\s+[\w,.\s]+)?\{`)
var ctrlWord = map[string]bool{"if": true, "for": true, "while": true, "switch": true, "catch": true, "using": true, "lock": true, "foreach": true, "return": true, "new": true, "else": true}

func parseBraceFunctions(f fileutil.SourceFile, lang string) []*FuncDef {
	var out []*FuncDef
	for i, line := range f.Lines {
		m := javaMethodRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if ctrlWord[m[1]] {
			continue
		}
		start := i + 1
		end := findBraceEnd(f.Lines, i)
		out = append(out, &FuncDef{
			Name: m[1], File: f.RelPath, Lang: lang,
			Params: parseParams(m[2], lang), StartLine: start, EndLine: end, Indent: leadingSpaces(line),
		})
	}
	return out
}

var goFuncRe = regexp.MustCompile(`^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(([^)]*)\)[^{]*\{`)

func parseGoFunctions(f fileutil.SourceFile) []*FuncDef {
	var out []*FuncDef
	for i, line := range f.Lines {
		m := goFuncRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		start := i + 1
		end := findBraceEnd(f.Lines, i)
		out = append(out, &FuncDef{
			Name: m[1], File: f.RelPath, Lang: "go",
			Params: parseParams(m[2], "go"), StartLine: start, EndLine: end, Indent: leadingSpaces(line),
		})
	}
	return out
}

var phpFuncRe = regexp.MustCompile(`^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+([A-Za-z_]\w*)\s*\(([^)]*)\)`)

func parsePHPFunctions(f fileutil.SourceFile) []*FuncDef {
	var out []*FuncDef
	for i, line := range f.Lines {
		m := phpFuncRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		start := i + 1
		end := findBraceEndMaybe(f.Lines, i)
		out = append(out, &FuncDef{
			Name: m[1], File: f.RelPath, Lang: "php",
			Params: parseParams(m[2], "php"), StartLine: start, EndLine: end, Indent: leadingSpaces(line),
		})
	}
	return out
}

func findBraceEndMaybe(lines []string, startIdx int) int {
	for j := startIdx; j < len(lines) && j <= startIdx+3; j++ {
		if strings.Contains(lines[j], "{") {
			return findBraceEnd(lines, j)
		}
	}
	return startIdx + 1
}

// findBraceEnd returns the 1-based line number where the brace block opened on
// startIdx closes. Braces in strings and comments are ignored.
func findBraceEnd(lines []string, startIdx int) int {
	depth := 0
	seen := false
	for i := startIdx; i < len(lines); i++ {
		line := lines[i]
		inS, inD, inB := false, false, false
		escaped := false
		for j := 0; j < len(line); j++ {
			c := line[j]
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' && (inS || inD) {
				escaped = true
				continue
			}
			if inS {
				if c == '\'' {
					inS = false
				}
				continue
			}
			if inD {
				if c == '"' {
					inD = false
				}
				continue
			}
			if inB {
				if c == '`' {
					inB = false
				}
				continue
			}
			switch c {
			case '\'':
				inS = true
			case '"':
				inD = true
			case '`':
				inB = true
			case '/':
				if j+1 < len(line) && line[j+1] == '/' {
					j = len(line)
				}
			case '#':
				if i > startIdx && strings.HasPrefix(strings.TrimSpace(line), "#") {
					j = len(line)
				}
			case '{':
				depth++
				seen = true
			case '}':
				depth--
				if seen && depth <= 0 {
					return i + 1
				}
			}
		}
	}
	return len(lines)
}

func leadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 4
		} else {
			break
		}
	}
	return n
}

func parseParams(s, lang string) []string {
	s = strings.TrimSpace(s)
	if s == "" || s == "self" || s == "this" {
		return nil
	}
	parts := splitTopLevel(s, ',')
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		// Strip annotations like @RequestParam("id")
		for strings.HasPrefix(p, "@") {
			if idx := strings.IndexAny(p, " \t"); idx >= 0 {
				p = strings.TrimSpace(p[idx+1:])
			} else {
				p = ""
			}
		}
		// Strip default value.
		if idx := indexTopLevel(p, '='); idx >= 0 {
			p = strings.TrimSpace(p[:idx])
		}
		if p == "" {
			continue
		}
		if lang == "java" || lang == "csharp" {
			// Type comes before name; use the last identifier.
			name := lastIdentifier(p)
			if name != "" && name != "final" && name != "const" && name != "params" {
				out = append(out, name)
			}
			continue
		}
		// Python type annotations.
		if idx := strings.Index(p, ":"); idx >= 0 && lang == "python" {
			p = strings.TrimSpace(p[:idx])
		}
		name := firstIdentifier(p)
		if name == "" {
			continue
		}
		if name == "self" || name == "cls" || name == "this" {
			continue
		}
		// Go variadic or pointer names.
		name = strings.TrimPrefix(name, "...")
		name = strings.TrimPrefix(name, "$")
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

func firstIdentifier(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isIdentStart(c) {
			j := i + 1
			for j < len(s) && isIdentPart(s[j]) {
				j++
			}
			return s[i:j]
		}
		if c == '*' || c == '&' || c == '$' || c == '.' || c == ' ' {
			continue
		}
		break
	}
	return ""
}

func lastIdentifier(s string) string {
	last := ""
	for i := 0; i < len(s); i++ {
		if isIdentStart(s[i]) {
			j := i + 1
			for j < len(s) && isIdentPart(s[j]) {
				j++
			}
			last = s[i:j]
			i = j
			continue
		}
	}
	return last
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '$'
}
func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

func splitTopLevel(s string, sep byte) []string {
	var out []string
	depth := 0
	inS, inD := false, false
	escaped := false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && (inS || inD) {
			escaped = true
			continue
		}
		if inS {
			if c == '\'' {
				inS = false
			}
			continue
		}
		if inD {
			if c == '"' {
				inD = false
			}
			continue
		}
		switch c {
		case '\'':
			inS = true
		case '"':
			inD = true
		case '(', '[', '{', '<':
			depth++
		case ')', ']', '}', '>':
			if depth > 0 {
				depth--
			}
		default:
			if c == sep && depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, s[start:])
	return out
}

func indexTopLevel(s string, target byte) int {
	depth := 0
	inS, inD := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inS {
			if c == '\'' {
				inS = false
			}
			continue
		}
		if inD {
			if c == '"' {
				inD = false
			}
			continue
		}
		switch c {
		case '\'':
			inS = true
		case '"':
			inD = true
		case '(', '[', '{', '<':
			depth++
		case ')', ']', '}', '>':
			if depth > 0 {
				depth--
			}
		default:
			if c == target && depth == 0 {
				return i
			}
		}
	}
	return -1
}
