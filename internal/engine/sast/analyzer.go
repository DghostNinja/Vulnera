package sast

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"vulnera/internal/fileutil"
	"vulnera/internal/model"
)

type Options struct {
	Excludes     []string
	MaxFileBytes int64
	IncludeTests bool
}

type taintInfo struct {
	sourceLine  int
	sourceText  string
	sourceLabel string
	path        []string
	guarded     map[string]bool
	callerFile  string
	callerLine  int
	calleeFile  string
	crossFile   bool
}

type callEdge struct {
	callee     string
	argIndex   int
	taint      *taintInfo
	callerFile string
	callLine   int
	callerFunc string
}

type flowAnalyzer struct {
	files       []fileutil.SourceFile
	idx         *funcIndex
	findings    map[string]model.Finding
	paramTaints map[*FuncDef]map[string]*taintInfo
}

var allSinkCategories = []string{
	"sql_injection", "xss", "ssrf", "command_injection", "path_traversal", "lfi",
	"xxe", "insecure_deserialization", "open_redirect", "prototype_pollution",
	"otp_bypass", "insecure_jwt",
}

func cloneTaint(t *taintInfo) *taintInfo {
	if t == nil {
		return nil
	}
	cp := &taintInfo{
		sourceLine: t.sourceLine, sourceText: t.sourceText, sourceLabel: t.sourceLabel,
		path: append([]string{}, t.path...), guarded: map[string]bool{},
		callerFile: t.callerFile, callerLine: t.callerLine, calleeFile: t.calleeFile, crossFile: t.crossFile,
	}
	for k, v := range t.guarded {
		cp.guarded[k] = v
	}
	return cp
}

func newFlowAnalyzer(files []fileutil.SourceFile, idx *funcIndex) *flowAnalyzer {
	a := &flowAnalyzer{
		files: files, idx: idx, findings: map[string]model.Finding{},
		paramTaints: map[*FuncDef]map[string]*taintInfo{},
	}
	for _, fns := range idx.byFile {
		for _, fn := range fns {
			a.paramTaints[fn] = map[string]*taintInfo{}
		}
	}
	return a
}

func (a *flowAnalyzer) fileByPath(path string) *fileutil.SourceFile {
	for i := range a.files {
		if a.files[i].RelPath == path {
			return &a.files[i]
		}
	}
	return nil
}

func (a *flowAnalyzer) run(ctx context.Context) {
	// Pass 0: analyze all functions and top-level code with no tainted params.
	for _, f := range a.files {
		if !fileutil.IsCodeLang(f.Lang) {
			continue
		}
		funcs := a.idx.byFile[f.RelPath]
		covered := map[int]bool{}
		for _, fn := range funcs {
			for ln := fn.StartLine; ln <= fn.EndLine; ln++ {
				covered[ln] = true
			}
		}
		// Top-level ranges.
		start := 0
		for ln := 1; ln <= len(f.Lines)+1; ln++ {
			if ln > len(f.Lines) || covered[ln] {
				if start > 0 && start <= ln-1 {
					a.analyzeRange(ctx, &f, nil, start, ln-1, map[string]*taintInfo{})
				}
				start = 0
				continue
			}
			if start == 0 {
				start = ln
			}
		}
		for _, fn := range funcs {
			select {
			case <-ctx.Done():
				return
			default:
			}
			a.analyzeRange(ctx, &f, fn, fn.StartLine, fn.EndLine, cloneTaintMap(a.paramTaints[fn]))
		}
	}
	// Fixpoint: up to 3 additional passes propagating tainted arguments to
	// callee parameters across functions and files.
	for pass := 0; pass < 3; pass++ {
		changed := false
		edges := []callEdge{}
		for _, f := range a.files {
			if !fileutil.IsCodeLang(f.Lang) {
				continue
			}
			funcs := a.idx.byFile[f.RelPath]
			for _, fn := range funcs {
				select {
				case <-ctx.Done():
					return
				default:
				}
				collected := a.analyzeRange(ctx, &f, fn, fn.StartLine, fn.EndLine, cloneTaintMap(a.paramTaints[fn]))
				edges = append(edges, collected...)
			}
		}
		for _, e := range edges {
			for _, callee := range a.idx.byName[e.callee] {
				if e.argIndex >= len(callee.Params) {
					continue
				}
				p := callee.Params[e.argIndex]
				pt := a.paramTaints[callee]
				if pt == nil {
					pt = map[string]*taintInfo{}
					a.paramTaints[callee] = pt
				}
				existing := pt[p]
				if existing != nil {
					// Merge path and source if this edge is new.
					if existing.sourceLine == e.taint.sourceLine && existing.sourceText == e.taint.sourceText {
						continue
					}
					continue
				}
				nt := cloneTaint(e.taint)
				nt.path = append(nt.path, fmt.Sprintf("call: %s:%d -> %s(%s)", e.callerFile, e.callLine, e.callee, p))
				if nt.callerFile == "" {
					nt.callerFile = e.callerFile
					nt.callerLine = e.callLine
				}
				nt.calleeFile = callee.File
				if e.callerFile != callee.File {
					nt.crossFile = true
				}
				pt[p] = nt
				changed = true
			}
		}
		if !changed {
			break
		}
	}
}

func cloneTaintMap(in map[string]*taintInfo) map[string]*taintInfo {
	out := map[string]*taintInfo{}
	for k, v := range in {
		out[k] = cloneTaint(v)
	}
	return out
}

func (a *flowAnalyzer) analyzeRange(ctx context.Context, f *fileutil.SourceFile, fn *FuncDef, startLine, endLine int, initial map[string]*taintInfo) []callEdge {
	vars := initial
	if vars == nil {
		vars = map[string]*taintInfo{}
	}
	var edges []callEdge
	funcName := ""
	if fn != nil {
		funcName = fn.Name
	}
	lineToFunc := ""
	if fn != nil {
		lineToFunc = fn.File
	}
	_ = lineToFunc
	for ln := startLine; ln <= endLine && ln <= len(f.Lines); ln++ {
		line := f.Lines[ln-1]
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "/*") || strings.HasPrefix(trim, "*") {
			continue
		}
		// Allowlist and validator calls mark variables as guarded.
		if m := allowlistCheckRe.FindStringSubmatch(line); m != nil {
			v := firstNonEmpty(m[1], m[2])
			if t := vars[v]; t != nil {
				markGuarded(t)
			}
		}
		for _, m := range validatesCallRe.FindAllStringSubmatch(line, -1) {
			if t := vars[m[1]]; t != nil {
				markGuarded(t)
			}
		}

		// Taint propagation for assignments and loop variables.
		if lhs, rhs, ok := parseAssignment(line, f.Lang); ok {
			nt := a.computeTaint(rhs, ln, line, vars, f, f.Lang)
			for _, name := range lhs {
				if name == "" {
					continue
				}
				if nt == nil {
					delete(vars, name)
				} else {
					cp := cloneTaint(nt)
					cp.path = append(cp.path, fmt.Sprintf("%s:%d: %s", f.RelPath, ln, trim))
					vars[name] = cp
				}
			}
		}

		// Record tainted calls to known functions for interprocedural analysis.
		for _, call := range findCalls(line) {
			candidates := a.idx.byName[call.name]
			if len(candidates) == 0 {
				continue
			}
			// Avoid the definition line itself.
			if fn != nil && ln == fn.StartLine {
				continue
			}
			argsStr := extractArgs(f.Lines, ln-1, call.argStart)
			args := splitTopLevel(argsStr, ',')
			for i, arg := range args {
				tainted, _, _, _, _, _ := evalExpr(strings.TrimSpace(arg), vars, f, ln, "sql_injection", false)
				if tainted {
					ti := a.taintForExpr(strings.TrimSpace(arg), ln, line, vars, f)
					if ti != nil {
						edges = append(edges, callEdge{
							callee: call.name, argIndex: i, taint: ti,
							callerFile: f.RelPath, callLine: ln, callerFunc: funcName,
						})
					}
				}
			}
		}

		// Sink detection.
		for _, sp := range sinksForLang(f.Lang) {
			locs := sp.Re.FindAllStringIndex(line, -1)
			for _, loc := range locs {
				var args string
				if sp.Mode == "rest" {
					args = strings.TrimSpace(line[loc[1]:])
				} else {
					args = extractArgs(f.Lines, ln-1, loc[1])
				}
				if strings.TrimSpace(args) == "" {
					continue
				}
				tainted, srcLine, srcText, srcLabel, path, varName := a.sinkTaint(sp, args, vars, f, ln, line)
				if !tainted {
					continue
				}
				rule := LookupRule(sp.RuleID)
				if rule == nil {
					continue
				}
				marker := markerFromMatch(line[loc[0]:loc[1]])
				var tv *taintInfo
				if varName != "" {
					tv = vars[varName]
				}
				finding := a.buildFlowFinding(f, fn, rule, sp, ln, line, srcLine, srcText, srcLabel, path, varName, marker, tv)
				a.addFinding(finding)
			}
		}
	}
	return edges
}

func markGuarded(t *taintInfo) {
	if t.guarded == nil {
		t.guarded = map[string]bool{}
	}
	for _, c := range allSinkCategories {
		t.guarded[c] = true
	}
}

func (a *flowAnalyzer) sinkTaint(sp SinkPattern, args string, vars map[string]*taintInfo, f *fileutil.SourceFile, ln int, line string) (bool, int, string, string, []string, string) {
	// Category-specific safe handling.
	switch sp.Category {
	case "sql_injection":
		parts := splitTopLevel(args, ',')
		first := strings.TrimSpace(args)
		if len(parts) > 0 {
			first = strings.TrimSpace(parts[0])
		}
		tainted, sl, st, slb, p, v := evalExpr(first, vars, f, ln, "sql_injection", false)
		if !tainted && sp.Name == "sql.php" && len(parts) > 1 {
			// Connection-first PHP APIs take the SQL string as a later argument.
			for _, part := range parts[1:] {
				if t2, sl2, st2, slb2, p2, v2 := evalExpr(strings.TrimSpace(part), vars, f, ln, "sql_injection", false); t2 {
					return true, sl2, st2, slb2, p2, v2
				}
			}
		}
		if !tainted {
			return false, 0, "", "", nil, ""
		}
		return true, sl, st, slb, p, v
	case "command_injection":
		if commandSafe(sp.Name, args) {
			return false, 0, "", "", nil, ""
		}
	}
	return evalExpr(args, vars, f, ln, sp.Category, true)
}

func commandSafe(name, args string) bool {
	lower := strings.ToLower(args)
	if strings.Contains(lower, "shell=false") || strings.Contains(lower, "shell = false") {
		return true
	}
	if strings.Contains(lower, "shell: true") || strings.Contains(lower, "shell=true") {
		return false
	}
	if strings.Contains(name, "execFile") {
		return true
	}
	parts := splitTopLevel(args, ',')
	first := ""
	if len(parts) > 0 {
		first = strings.TrimSpace(parts[0])
	}
	firstLit := strings.Trim(first, "\"'`")
	isShellFirst := firstLit == "sh" || firstLit == "bash" || firstLit == "/bin/sh" || firstLit == "/bin/bash" || firstLit == "cmd" || firstLit == "cmd.exe" || firstLit == "powershell" || firstLit == "powershell.exe"
	firstIsList := strings.HasPrefix(strings.TrimSpace(first), "[") || strings.HasPrefix(strings.TrimSpace(first), "(")
	if strings.Contains(name, "subprocess") && firstIsList {
		if strings.Contains(lower, "-c") && strings.Contains(lower, "sh") {
			return false
		}
		return true
	}
	if strings.Contains(name, "go") || strings.Contains(name, "java.builder") || strings.Contains(name, "csharp") {
		if len(parts) >= 2 {
			if firstIsList {
				return true
			}
			if strings.HasPrefix(first, "\"") || strings.HasPrefix(first, "'") {
				if isShellFirst && strings.Contains(args, "-c") {
					return false
				}
				return true
			}
		}
	}
	if strings.Contains(name, "js") && len(parts) >= 2 {
		if strings.HasPrefix(first, "\"") || strings.HasPrefix(first, "'") {
			if isShellFirst && strings.Contains(args, "-c") {
				return false
			}
			return true
		}
	}
	if strings.Contains(name, "ruby") && len(parts) >= 2 {
		if strings.HasPrefix(first, "\"") || strings.HasPrefix(first, "'") {
			if isShellFirst {
				return false
			}
			return true
		}
	}
	return false
}

var identRe = regexp.MustCompile(`\$?[A-Za-z_][A-Za-z0-9_]*`)
var fstringRe = regexp.MustCompile(`(?s)(?:[fF]|rf|fr)["']([^"']*)["']`)
var backtickRe = regexp.MustCompile("(?s)`([^`]*)`")
var braceExprRe = regexp.MustCompile(`\{([^{}]+)\}`)
var dollarBraceRe = regexp.MustCompile(`\$\{([^{}]+)\}`)

func interpolationSources(expr string) []string {
	var inner []string
	for _, m := range fstringRe.FindAllStringSubmatch(expr, -1) {
		for _, b := range braceExprRe.FindAllStringSubmatch(m[1], -1) {
			inner = append(inner, b[1])
		}
	}
	for _, m := range backtickRe.FindAllStringSubmatch(expr, -1) {
		for _, b := range dollarBraceRe.FindAllStringSubmatch(m[1], -1) {
			inner = append(inner, b[1])
		}
	}
	// Ruby string interpolation.
	for _, b := range regexp.MustCompile(`#\{([^{}]+)\}`).FindAllStringSubmatch(expr, -1) {
		inner = append(inner, b[1])
	}
	return inner
}

func identifiers(expr string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(tok string) {
		if tok == "" || isKeyword(tok) || seen[tok] {
			return
		}
		seen[tok] = true
		out = append(out, tok)
	}
	var cleaned strings.Builder
	inS, inD, inB := false, false, false
	escaped := false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if escaped {
			cleaned.WriteByte(' ')
			escaped = false
			continue
		}
		if c == '\\' && (inS || inD || inB) {
			escaped = true
			cleaned.WriteByte(' ')
			continue
		}
		if inS {
			if c == '\'' {
				inS = false
			}
			cleaned.WriteByte(' ')
			continue
		}
		if inD {
			if c == '"' {
				inD = false
			}
			cleaned.WriteByte(' ')
			continue
		}
		if inB {
			if c == '`' {
				inB = false
			}
			cleaned.WriteByte(' ')
			continue
		}
		switch c {
		case '\'':
			inS = true
			cleaned.WriteByte(' ')
		case '"':
			inD = true
			cleaned.WriteByte(' ')
		case '`':
			inB = true
			cleaned.WriteByte(' ')
		default:
			cleaned.WriteByte(c)
		}
	}
	s := cleaned.String()
	locs := identRe.FindAllStringIndex(s, -1)
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		// Skip property names following a dot.
		j := start - 1
		if j >= 0 && s[j] == '.' && j > 0 && s[j-1] != ' ' && s[j-1] != '\t' && s[j-1] != '.' {
			continue
		}
		add(s[start:end])
	}
	// Include identifiers inside f-strings, template literals and Ruby interpolation.
	for _, inner := range interpolationSources(expr) {
		for _, tok := range identifiers(inner) {
			add(tok)
		}
	}
	return out
}

func isKeyword(tok string) bool {
	switch tok {
	case "if", "else", "for", "while", "return", "def", "function", "const", "let", "var", "new", "this", "self", "true", "false", "null", "None", "True", "False", "and", "or", "not", "in", "is", "import", "from", "as", "class", "public", "private", "protected", "static", "final", "void", "int", "string", "bool", "func", "package", "go", "defer", "range", "with", "try", "catch", "then", "await", "async", "echo", "print", "len", "make", "nil", "err":
		return true
	}
	return false
}

func (a *flowAnalyzer) taintForExpr(expr string, ln int, line string, vars map[string]*taintInfo, f *fileutil.SourceFile) *taintInfo {
	if m := matchSource(expr, f.Lang); m != nil {
		return &taintInfo{
			sourceLine: ln, sourceText: strings.TrimSpace(line), sourceLabel: m.Label,
			path:    []string{fmt.Sprintf("source: %s:%d: %s", f.RelPath, ln, strings.TrimSpace(line))},
			guarded: map[string]bool{},
		}
	}
	for _, tok := range identifiers(expr) {
		if v, ok := vars[tok]; ok && v != nil {
			return cloneTaint(v)
		}
	}
	return nil
}

func (a *flowAnalyzer) computeTaint(rhs string, ln int, line string, vars map[string]*taintInfo, f *fileutil.SourceFile, lang string) *taintInfo {
	direct := matchSource(rhs, lang)
	var contrib []*taintInfo
	var contribNames []string
	for _, tok := range identifiers(rhs) {
		if v, ok := vars[tok]; ok && v != nil {
			contrib = append(contrib, v)
			contribNames = append(contribNames, tok)
		}
	}
	if direct == nil && len(contrib) == 0 {
		return nil
	}
	ti := &taintInfo{
		sourceLine: ln, sourceText: strings.TrimSpace(line), sourceLabel: "",
		path:    []string{fmt.Sprintf("source: %s:%d: %s", f.RelPath, ln, strings.TrimSpace(line))},
		guarded: map[string]bool{},
	}
	if direct != nil {
		ti.sourceLabel = direct.Label
	} else {
		first := contrib[0]
		ti.sourceLine = first.sourceLine
		ti.sourceText = first.sourceText
		ti.sourceLabel = first.sourceLabel
		ti.path = append([]string{}, first.path...)
	}
	// Compute sanitization per category.
	for _, cat := range allSinkCategories {
		cleaned, special := applySanitizers(rhs, cat, lang)
		if special {
			ti.guarded[cat] = true
			continue
		}
		still := false
		if direct != nil && matchSource(cleaned, lang) != nil {
			still = true
		}
		if !still {
			for i, v := range contrib {
				if v.guarded[cat] {
					continue
				}
				if containsIdentifier(cleaned, contribNames[i]) {
					still = true
					break
				}
			}
		}
		ti.guarded[cat] = !still
	}
	return ti
}

func containsIdentifier(expr, name string) bool {
	for _, tok := range identifiers(expr) {
		if tok == name {
			return true
		}
	}
	return false
}

func matchSource(expr, lang string) *SourcePattern {
	for i := range sourcePatterns[lang] {
		p := &sourcePatterns[lang][i]
		if p.Re.MatchString(expr) {
			return p
		}
	}
	return nil
}

// evalExpr determines whether expr carries taint for category in the current
// variable environment. If allowDirectSource is false, direct source patterns
// are ignored (used for SQL first argument where only tainted data matters;
// direct source is still tainted though). Actually direct sources always count.
func evalExpr(expr string, vars map[string]*taintInfo, f *fileutil.SourceFile, ln int, category string, _ bool) (bool, int, string, string, []string, string) {
	cleaned, special := applySanitizers(expr, category, f.Lang)
	if special {
		return false, 0, "", "", nil, ""
	}
	if m := matchSource(cleaned, f.Lang); m != nil {
		path := []string{fmt.Sprintf("source: %s:%d: %s", f.RelPath, ln, strings.TrimSpace(expr))}
		return true, ln, strings.TrimSpace(expr), m.Label, path, ""
	}
	for _, tok := range identifiers(cleaned) {
		if v, ok := vars[tok]; ok && v != nil {
			if v.guarded != nil && v.guarded[category] {
				continue
			}
			return true, v.sourceLine, v.sourceText, v.sourceLabel, v.path, tok
		}
	}
	return false, 0, "", "", nil, ""
}

func applySanitizers(expr, category, lang string) (string, bool) {
	if regs := specialSanitizers[category]; regs != nil {
		for _, r := range regs {
			if r.MatchString(expr) {
				return expr, true
			}
		}
	}
	names := sanitizerNames[lang][category]
	if len(names) == 0 {
		return expr, false
	}
	cleaned := expr
	for _, name := range names {
		if name == "to_i" {
			if strings.Contains(cleaned, ".to_i") {
				cleaned = strings.ReplaceAll(cleaned, ".to_i", "")
			}
			continue
		}
		re := sanitizerCallRegexp(name)
		for iter := 0; iter < 8; iter++ {
			loc := re.FindStringIndex(cleaned)
			if loc == nil {
				break
			}
			// Find the '(' at the end of the match.
			open := loc[1] - 1
			// Ensure the match ends with '('.
			for open >= loc[0] && cleaned[open] != '(' {
				open--
			}
			if open < loc[0] {
				break
			}
			close := findMatchingParen(cleaned, open)
			if close < 0 {
				break
			}
			cleaned = cleaned[:loc[0]] + " " + cleaned[close+1:]
		}
	}
	return cleaned, false
}

func sanitizerCallRegexp(name string) *regexp.Regexp {
	return regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*\(`)
}

func findMatchingParen(s string, open int) int {
	depth := 0
	inS, inD, inB := false, false, false
	escaped := false
	for i := open; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && (inS || inD || inB) {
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
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func extractArgs(lines []string, lineIdx int, argStart int) string {
	if lineIdx < 0 || lineIdx >= len(lines) || argStart < 0 {
		return ""
	}
	// argStart is just after an opening '('.
	depth := 1
	inS, inD, inB := false, false, false
	escaped := false
	var b strings.Builder
	for i := lineIdx; i < len(lines) && i <= lineIdx+8; i++ {
		line := lines[i]
		start := 0
		if i == lineIdx {
			if argStart > len(line) {
				start = len(line)
			} else {
				start = argStart
			}
		}
		for j := start; j < len(line); j++ {
			c := line[j]
			if escaped {
				escaped = false
				b.WriteByte(c)
				continue
			}
			if c == '\\' && (inS || inD || inB) {
				escaped = true
				b.WriteByte(c)
				continue
			}
			if inS {
				if c == '\'' {
					inS = false
				}
				b.WriteByte(c)
				continue
			}
			if inD {
				if c == '"' {
					inD = false
				}
				b.WriteByte(c)
				continue
			}
			if inB {
				if c == '`' {
					inB = false
				}
				b.WriteByte(c)
				continue
			}
			switch c {
			case '\'':
				inS = true
				b.WriteByte(c)
			case '"':
				inD = true
				b.WriteByte(c)
			case '`':
				inB = true
				b.WriteByte(c)
			case '(':
				depth++
				b.WriteByte(c)
			case ')':
				depth--
				if depth == 0 {
					return strings.TrimSpace(b.String())
				}
				b.WriteByte(c)
			default:
				b.WriteByte(c)
			}
		}
		if i < len(lines)-1 {
			b.WriteByte(' ')
		}
	}
	return strings.TrimSpace(b.String())
}

var assignPrefixRe = regexp.MustCompile(`^(?:var|let|const|final|val|local|my)\s+`)
var assignRe = regexp.MustCompile(`^([A-Za-z_$][\w$]*(?:\s*,\s*[A-Za-z_$][\w$]*)*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*(:?=)\s*([^=].*)$`)
var pyForRe = regexp.MustCompile(`^\s*for\s+([A-Za-z_]\w*)\s+in\s+(.+?):?\s*$`)
var pyWithAsRe = regexp.MustCompile(`^\s*with\s+.*\bas\s+([A-Za-z_]\w*)\s*:`)

func parseAssignment(line, lang string) ([]string, string, bool) {
	trim := strings.TrimSpace(line)
	if trim == "" {
		return nil, "", false
	}
	// Exclude control flow and declarations with no initializer.
	for _, kw := range []string{"if ", "if(", "elif ", "while ", "for ", "return ", "def ", "class ", "function ", "func ", "case ", "else", "try", "except", "catch", "switch", "import ", "from ", "using ", "package ", "raise ", "throw ", "assert ", "echo ", "print "} {
		if strings.HasPrefix(trim, kw) {
			if lang == "python" && strings.HasPrefix(trim, "for ") {
				break
			}
			return nil, "", false
		}
	}
	if lang == "python" {
		if m := pyForRe.FindStringSubmatch(line); m != nil {
			return []string{m[1]}, m[2], true
		}
		if m := pyWithAsRe.FindStringSubmatch(line); m != nil {
			return []string{m[1]}, trim, true
		}
	}
	if lang == "php" {
		// Remove leading $ from lhs handling via regex supports $.
	}
	trim = assignPrefixRe.ReplaceAllString(trim, "")
	// Avoid comparison operators.
	if strings.HasPrefix(trim, "return") {
		return nil, "", false
	}
	m := assignRe.FindStringSubmatch(trim)
	var lhs, rhs string
	if m != nil {
		lhs = m[1]
		rhs = m[3]
	}
	if m == nil && (lang == "java" || lang == "csharp") {
		typed := regexp.MustCompile(`^(?:final\s+)?[A-Za-z_][\w.$<>\[\],?]*(?:\s*\[\s*\])?\s+([A-Za-z_$][\w$]*)\s*(:?=)\s*([^=].*)$`)
		if tm := typed.FindStringSubmatch(trim); tm != nil {
			lhs = tm[1]
			rhs = tm[3]
			m = []string{tm[0], tm[1], tm[2], tm[3]}
		}
	}
	if m == nil {
		return nil, "", false
	}
	// Strip trailing comment for Python/JS.
	if idx := strings.Index(rhs, " // "); idx >= 0 {
		rhs = rhs[:idx]
	}
	if idx := strings.Index(rhs, " # "); idx >= 0 {
		rhs = rhs[:idx]
	}
	var names []string
	for _, n := range strings.Split(lhs, ",") {
		n = strings.TrimSpace(n)
		if idx := strings.LastIndex(n, "."); idx >= 0 {
			n = n[idx+1:]
		}
		n = strings.TrimSpace(n)
		if n != "" {
			names = append(names, n)
		}
	}
	return names, strings.TrimSpace(rhs), true
}

type callRef struct {
	name     string
	argStart int
}

var callNameRe = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*\(`)

func findCalls(line string) []callRef {
	var out []callRef
	for _, loc := range callNameRe.FindAllStringSubmatchIndex(line, -1) {
		name := line[loc[2]:loc[3]]
		if isControlCall(name) {
			continue
		}
		out = append(out, callRef{name: name, argStart: loc[1]})
	}
	return out
}

func isControlCall(name string) bool {
	switch name {
	case "if", "for", "while", "switch", "catch", "return", "func", "function", "def", "class", "new", "sizeof", "len", "make", "append", "println", "print", "printf":
		return true
	}
	return false
}

func markerFromMatch(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, "(")
	s = strings.TrimSpace(s)
	for len(s) > 0 && !isIdentStart(s[0]) && s[0] != '$' {
		s = s[1:]
	}
	s = strings.TrimSpace(s)
	return s
}

func (a *flowAnalyzer) buildFlowFinding(f *fileutil.SourceFile, fn *FuncDef, rule *Rule, sp SinkPattern, ln int, line string, srcLine int, srcText, srcLabel string, path []string, varName, sinkMarker string, tv *taintInfo) model.Finding {
	if srcLine <= 0 {
		srcLine = ln
	}
	if srcText == "" {
		srcText = strings.TrimSpace(line)
	}
	if srcLabel == "" {
		srcLabel = "input"
	}
	if path == nil {
		path = []string{fmt.Sprintf("source: %s:%d: %s", f.RelPath, srcLine, srcText)}
	}
	path = append(path, fmt.Sprintf("sink: %s:%d: %s", f.RelPath, ln, strings.TrimSpace(line)))
	if len(path) > 14 {
		path = path[len(path)-14:]
	}
	// Determine source marker from the source line if possible.
	sourceMarker := ""
	if srcLine >= 1 && srcLine <= len(f.Lines) {
		if m := matchSource(f.Lines[srcLine-1], f.Lang); m != nil {
			sourceMarker = m.Label
		}
	}
	if sourceMarker == "" {
		sourceMarker = srcLabel
	}
	startLine := srcLine
	if startLine > ln {
		startLine = ln
	}
	endLine := ln
	if endLine < srcLine {
		endLine = srcLine
	}
	codeStart := startLine - 1
	if codeStart < 1 {
		codeStart = 1
	}
	codeEnd := endLine + 1
	if codeEnd > len(f.Lines) {
		codeEnd = len(f.Lines)
	}
	code := numberedSnippet(f.Lines, codeStart, codeEnd)
	desc := rule.Description
	rem := rule.Remediation
	ruleOut := rule
	fix := fixExample(ruleOut, f.Lang)
	finding := model.Finding{
		Engine:        model.EngineSAST,
		RuleID:        rule.ID,
		Category:      rule.Category,
		Title:         rule.Title,
		Severity:      rule.Severity,
		Status:        model.StatusPotential,
		Confidence:    60,
		CWEs:          append([]string{}, rule.CWEs...),
		OWASP:         rule.OWASP,
		Location:      model.Location{File: f.RelPath, Line: ln, EndLine: ln},
		Code:          numberedSnippet(f.Lines, startLine, endLine),
		Source:        strings.TrimSpace(srcText),
		Sink:          fmt.Sprintf("%s: %s", sp.Name, strings.TrimSpace(line)),
		ExecutionPath: path,
		Description:   desc,
		Impact:        rule.Impact,
		Remediation:   rem,
		FixExample:    fix,
		References:    append([]string{}, rule.References...),
		Evidence: []model.Evidence{
			{Kind: "code", Label: "Data flow source to sink", Content: code, File: f.RelPath, Line: startLine},
			{Kind: "code", Label: "Sink line", Content: strings.TrimSpace(line), File: f.RelPath, Line: ln},
		},
		Metadata: map[string]any{
			"analysis":      "intrafile",
			"rule_kind":     "flow",
			"source_line":   srcLine,
			"sink_line":     ln,
			"source_marker": sourceMarker,
			"sink_marker":   sinkMarker,
			"sink_pattern":  sp.Name,
			"tainted_var":   varName,
			"category":      rule.Category,
		},
	}
	if fn != nil {
		finding.Metadata["function"] = fn.Name
	}
	if tv != nil && tv.callerFile != "" {
		finding.Metadata["analysis"] = "interprocedural"
		finding.Metadata["caller_file"] = tv.callerFile
		finding.Metadata["caller_line"] = tv.callerLine
		finding.Metadata["callee_file"] = tv.calleeFile
		finding.Metadata["cross_file"] = tv.crossFile
	}
	fp := model.ComputeFingerprint(model.EngineSAST, rule.ID, f.RelPath,
		fmt.Sprintf("%s|%s", srcLabel, normalizeWS(srcText)),
		fmt.Sprintf("%s|%s", sp.Name, normalizeWS(line)))
	finding.Fingerprint = fp
	return finding
}

func (a *flowAnalyzer) addFinding(f model.Finding) {
	if f.Fingerprint == "" {
		f.Fingerprint = model.ComputeFingerprint(f.Engine, f.RuleID, f.Location.File, f.Source, f.Sink)
	}
	if old, ok := a.findings[f.Fingerprint]; ok {
		// Prefer intra-file finding over a duplicate interprocedural copy.
		if old.Metadata["analysis"] == "intrafile" {
			return
		}
	}
	a.findings[f.Fingerprint] = f
}

func numberedSnippet(lines []string, start, end int) string {
	if start < 1 {
		start = 1
	}
	if end > len(lines) {
		end = len(lines)
	}
	if end < start {
		return ""
	}
	var b strings.Builder
	for n := start; n <= end; n++ {
		fmt.Fprintf(&b, "%4d | %s\n", n, lines[n-1])
	}
	return strings.TrimRight(b.String(), "\n")
}

func normalizeWS(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func sortedFindings(m map[string]model.Finding) []model.Finding {
	out := make([]model.Finding, 0, len(m))
	for _, f := range m {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Location.File != out[j].Location.File {
			return out[i].Location.File < out[j].Location.File
		}
		if out[i].Location.Line != out[j].Location.Line {
			return out[i].Location.Line < out[j].Location.Line
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}
