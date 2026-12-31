package sca

import (
	"regexp"
	"strings"

	"vulnera/internal/fileutil"
)

type reachIndex struct {
	imports []string
	hasCode bool
	python  []string
	js      []string
	goPaths []string
	phpUses []string
	ruby    []string
	java    []string
	csharp  []string
}

var (
	pyImportRe   = regexp.MustCompile(`(?m)^\s*import\s+([A-Za-z0-9_.,\s]+)`)
	pyFromRe     = regexp.MustCompile(`(?m)^\s*from\s+([A-Za-z0-9_.]+)\s+import\b`)
	jsRequireRe  = regexp.MustCompile(`(?m)(?:require\s*\(\s*|from\s+|import\s*\(\s*)["']([^"']+)["']`)
	goImportRe   = regexp.MustCompile(`(?m)(?:^|\s)["']?([A-Za-z0-9._~\-]+(?:/[A-Za-z0-9._~\-]+)+)["']?`)
	phpUseRe     = regexp.MustCompile(`(?m)^\s*use\s+([A-Za-z0-9_\\]+)`)
	rubyReqRe    = regexp.MustCompile(`(?m)require\s+["']([^"']+)["']`)
	javaImportRe = regexp.MustCompile(`(?m)^\s*import\s+(?:static\s+)?([A-Za-z0-9_.]+)`)
	csUsingRe    = regexp.MustCompile(`(?m)^\s*using\s+([A-Za-z0-9_.]+)\s*;`)
)

func buildReachIndex(files []fileutil.SourceFile) *reachIndex {
	idx := &reachIndex{}
	for _, f := range files {
		if !fileutil.IsCodeLang(f.Lang) {
			continue
		}
		idx.hasCode = true
		switch f.Lang {
		case "python":
			for _, m := range pyImportRe.FindAllStringSubmatch(f.Content, -1) {
				for _, part := range strings.Split(m[1], ",") {
					part = strings.TrimSpace(part)
					if part == "" {
						continue
					}
					// Only module name before as alias.
					part = strings.Fields(part)[0]
					idx.addPython(part)
				}
			}
			for _, m := range pyFromRe.FindAllStringSubmatch(f.Content, -1) {
				idx.addPython(m[1])
			}
		case "javascript":
			for _, m := range jsRequireRe.FindAllStringSubmatch(f.Content, -1) {
				idx.js = append(idx.js, normalizeJSImport(m[1]))
			}
		case "go":
			inBlock := false
			for _, line := range f.Lines {
				trim := strings.TrimSpace(line)
				if strings.HasPrefix(trim, "import (") {
					inBlock = true
					continue
				}
				if inBlock && trim == ")" {
					inBlock = false
					continue
				}
				if strings.HasPrefix(trim, "import ") {
					idx.addGo(strings.TrimSpace(strings.TrimPrefix(trim, "import ")))
				} else if inBlock && strings.HasPrefix(trim, "\"") {
					idx.addGo(trim)
				}
			}
		case "php":
			for _, m := range phpUseRe.FindAllStringSubmatch(f.Content, -1) {
				idx.phpUses = append(idx.phpUses, strings.ToLower(strings.ReplaceAll(m[1], "\\", "/")))
			}
		case "ruby":
			for _, m := range rubyReqRe.FindAllStringSubmatch(f.Content, -1) {
				idx.ruby = append(idx.ruby, strings.ToLower(m[1]))
			}
		case "java":
			for _, m := range javaImportRe.FindAllStringSubmatch(f.Content, -1) {
				idx.java = append(idx.java, strings.ToLower(m[1]))
			}
		case "csharp":
			for _, m := range csUsingRe.FindAllStringSubmatch(f.Content, -1) {
				idx.csharp = append(idx.csharp, strings.ToLower(m[1]))
			}
		}
	}
	return idx
}

func (r *reachIndex) addPython(mod string) {
	mod = strings.ToLower(strings.TrimSpace(mod))
	if mod == "" || mod == "." {
		return
	}
	r.python = append(r.python, mod)
	if idx := strings.Index(mod, "."); idx > 0 {
		r.python = append(r.python, mod[:idx])
	}
}

func (r *reachIndex) addGo(raw string) {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, "\"`")
	if raw == "" {
		return
	}
	fields := strings.Fields(raw)
	if len(fields) > 0 {
		raw = fields[len(fields)-1]
	}
	if strings.Contains(raw, "/") {
		r.goPaths = append(r.goPaths, strings.ToLower(strings.Trim(raw, "\"`")))
	}
}

func normalizeJSImport(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(s, ".") || strings.HasPrefix(s, "/") {
		return ""
	}
	if strings.HasPrefix(s, "@") {
		parts := strings.Split(s, "/")
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
		return s
	}
	if idx := strings.Index(s, "/"); idx >= 0 {
		return s[:idx]
	}
	return s
}

func normalizePkgName(ecosystem, name string) string {
	name = strings.ToLower(name)
	if ecosystem == "PyPI" {
		name = strings.ReplaceAll(name, "_", "-")
		name = strings.ReplaceAll(name, ".", "-")
	}
	return name
}

// reachable returns reachable, not_used, or unknown.
func (r *reachIndex) check(ecosystem, name string) string {
	if r == nil || !r.hasCode {
		return "unknown"
	}
	pkg := normalizePkgName(ecosystem, name)
	switch ecosystem {
	case "PyPI":
		for _, imp := range r.python {
			impN := strings.ReplaceAll(strings.ReplaceAll(imp, "_", "-"), ".", "-")
			if impN == pkg || strings.HasPrefix(impN, pkg+"-") {
				return "reachable"
			}
		}
	case "npm":
		for _, imp := range r.js {
			if imp == pkg {
				return "reachable"
			}
		}
	case "Go":
		for _, imp := range r.goPaths {
			if imp == pkg || strings.HasPrefix(imp, pkg+"/") || strings.HasPrefix(pkg, imp+"/") {
				return "reachable"
			}
		}
	case "Packagist":
		for _, imp := range r.phpUses {
			if imp == pkg || strings.HasPrefix(imp, pkg+"/") || strings.Contains(imp, "/"+lastSegment(pkg)) {
				return "reachable"
			}
		}
	case "RubyGems":
		for _, imp := range r.ruby {
			if imp == pkg || strings.HasPrefix(imp, pkg+"/") || strings.Contains(pkg, imp) {
				return "reachable"
			}
		}
	case "Maven":
		artifact := lastSegment(pkg)
		for _, imp := range r.java {
			if strings.Contains(imp, artifact) {
				return "reachable"
			}
		}
	case "crates.io":
		for _, imp := range r.ruby {
			if imp == pkg {
				return "reachable"
			}
		}
		for _, imp := range r.goPaths {
			if imp == pkg {
				return "reachable"
			}
		}
	}
	return "not_used"
}

func lastSegment(s string) string {
	if idx := strings.LastIndexAny(s, "/:"); idx >= 0 {
		return s[idx+1:]
	}
	return s
}
