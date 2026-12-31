package sca

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"vulnera/internal/fileutil"
)

type Dependency struct {
	Ecosystem string
	Name      string
	Version   string
	Direct    bool
	Manifest  string
	Line      int
	Kind      string
}

func parseManifests(files []fileutil.SourceFile) ([]Dependency, []string) {
	var deps []Dependency
	var warnings []string
	for i := range files {
		f := &files[i]
		base := strings.ToLower(filepath.Base(f.RelPath))
		var parsed []Dependency
		switch {
		case base == "requirements.txt" || (strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")):
			parsed = parseRequirements(f)
		case base == "pyproject.toml":
			parsed = parsePyproject(f)
		case base == "package.json":
			parsed = parsePackageJSON(f)
		case base == "package-lock.json":
			parsed = parsePackageLock(f)
		case base == "yarn.lock":
			parsed = parseYarnLock(f)
		case base == "pnpm-lock.yaml":
			parsed = parsePnpmLock(f)
		case base == "go.mod":
			parsed = parseGoMod(f)
		case base == "go.sum":
			parsed = parseGoSum(f)
		case base == "pom.xml":
			parsed = parsePom(f)
		case base == "build.gradle" || base == "build.gradle.kts":
			parsed = parseGradle(f)
		case base == "gemfile.lock":
			parsed = parseGemfileLock(f)
		case base == "composer.lock":
			parsed = parseComposerLock(f)
		case base == "composer.json":
			parsed = parseComposerJSON(f)
		case base == "cargo.lock":
			parsed = parseCargoLock(f)
		}
		for j := range parsed {
			if parsed[j].Manifest == "" {
				parsed[j].Manifest = f.RelPath
			}
		}
		deps = append(deps, parsed...)
	}
	// Deduplicate exact (ecosystem, name, version, manifest, direct) while
	// preferring direct entries from manifests over lock transitive entries.
	type key struct{ eco, name, ver, manifest string }
	seen := map[key]bool{}
	out := deps[:0]
	for _, d := range deps {
		if d.Name == "" || d.Version == "" {
			continue
		}
		k := key{strings.ToLower(d.Ecosystem), strings.ToLower(d.Name), d.Version, d.Manifest}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Manifest != out[j].Manifest {
			return out[i].Manifest < out[j].Manifest
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out, warnings
}

func cleanVersion(v string) string {
	v = strings.TrimSpace(strings.Trim(v, `"'`))
	if v == "" {
		return ""
	}
	if strings.HasPrefix(v, "workspace:") || strings.HasPrefix(v, "file:") || strings.HasPrefix(v, "git+") || strings.HasPrefix(v, "link:") {
		return ""
	}
	if idx := strings.Index(v, "||"); idx >= 0 {
		v = strings.TrimSpace(v[:idx])
	}
	if idx := strings.Index(v, ","); idx >= 0 {
		v = strings.TrimSpace(v[:idx])
	}
	if idx := strings.IndexAny(v, " \t"); idx >= 0 && !strings.Contains(v[:idx], "-") {
		v = v[:idx]
	}
	v = strings.TrimLeft(v, "^~=<>! ")
	v = strings.TrimPrefix(v, "v") // safe for semver and composer; Go handled separately
	v = strings.TrimSuffix(v, ".x")
	v = strings.TrimSuffix(v, ".*")
	if v == "" || v == "*" || strings.EqualFold(v, "latest") || strings.HasPrefix(v, "$") || strings.HasPrefix(v, "${") {
		return ""
	}
	return v
}

var reqLineRe = regexp.MustCompile(`^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:===|==|>=|<=|~=|!=|>|<)\s*([^\s;#]+)`)

func parseRequirementLine(line string, ln int) (Dependency, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") || strings.Contains(line, "://") && !strings.Contains(line, "==") {
		return Dependency{}, false
	}
	if idx := strings.Index(line, " #"); idx >= 0 {
		line = line[:idx]
	}
	if idx := strings.Index(line, ";"); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	m := reqLineRe.FindStringSubmatch(line)
	if m == nil {
		return Dependency{}, false
	}
	ver := cleanVersion(m[2])
	if ver == "" {
		return Dependency{}, false
	}
	return Dependency{Ecosystem: "PyPI", Name: m[1], Version: ver, Direct: true, Line: ln, Kind: "requirements"}, true
}

func parseRequirements(f *fileutil.SourceFile) []Dependency {
	var out []Dependency
	for i, line := range f.Lines {
		if d, ok := parseRequirementLine(line, i+1); ok {
			out = append(out, d)
		}
	}
	return out
}

var pyDepQuotedRe = regexp.MustCompile(`["']([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:===|==|>=|<=|~=|!=|>|<)\s*([^"'\s]+)["']`)

func parsePyproject(f *fileutil.SourceFile) []Dependency {
	var out []Dependency
	lines := f.Lines
	inDeps := false
	bracketDepth := 0
	inPoetry := false
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[") {
			section := strings.Trim(line, "[] ")
			inPoetry = strings.EqualFold(section, "tool.poetry.dependencies")
			inDeps = false
			if strings.EqualFold(section, "project") || strings.EqualFold(section, "project.optional-dependencies") {
				inDeps = false
			}
			continue
		}
		if inPoetry {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if eq := strings.Index(line, "="); eq > 0 {
				name := strings.TrimSpace(line[:eq])
				if strings.EqualFold(name, "python") {
					continue
				}
				rhs := strings.TrimSpace(line[eq+1:])
				ver := ""
				if strings.HasPrefix(rhs, "{") {
					if m := regexp.MustCompile(`version\s*=\s*["']([^"']+)["']`).FindStringSubmatch(rhs); m != nil {
						ver = cleanVersion(m[1])
					}
				} else {
					ver = cleanVersion(strings.Trim(rhs, `"'`))
				}
				if ver != "" {
					out = append(out, Dependency{Ecosystem: "PyPI", Name: name, Version: ver, Direct: true, Line: i + 1, Kind: "pyproject"})
				}
			}
			continue
		}
		// [project] dependencies = [ ... ]
		if !inDeps && regexp.MustCompile(`^dependencies\s*=\s*\[`).MatchString(line) {
			inDeps = true
		}
		if inDeps {
			for j := strings.Index(raw, "="); j >= 0 && strings.Contains(raw, "[") && bracketDepth == 0; j = -1 {
				bracketDepth += strings.Count(raw, "[") - strings.Count(raw, "]")
				if bracketDepth <= 0 {
					inDeps = false
				}
			}
			for _, m := range pyDepQuotedRe.FindAllStringSubmatch(raw, -1) {
				ver := cleanVersion(m[2])
				if ver != "" {
					out = append(out, Dependency{Ecosystem: "PyPI", Name: m[1], Version: ver, Direct: true, Line: i + 1, Kind: "pyproject"})
				}
			}
			if inDeps {
				// Check ending bracket on this line even if no '=' present.
				if strings.Contains(raw, "]") && !strings.Contains(raw, "[") {
					inDeps = false
				}
			}
		}
	}
	return out
}

func parsePackageJSON(f *fileutil.SourceFile) []Dependency {
	var pj struct {
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
	}
	if err := json.Unmarshal([]byte(f.Content), &pj); err != nil {
		return nil
	}
	var out []Dependency
	add := func(m map[string]string, kind string) {
		for name, raw := range m {
			ver := cleanVersion(raw)
			if ver == "" {
				continue
			}
			out = append(out, Dependency{Ecosystem: "npm", Name: name, Version: ver, Direct: true, Line: findJSONKeyLine(f.Lines, name), Kind: kind})
		}
	}
	add(pj.Dependencies, "package.json")
	add(pj.DevDependencies, "package.json")
	add(pj.OptionalDependencies, "package.json")
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func findJSONKeyLine(lines []string, key string) int {
	needle := `"` + key + `"`
	for i, l := range lines {
		if strings.Contains(l, needle) {
			return i + 1
		}
	}
	return 1
}

func parsePackageLock(f *fileutil.SourceFile) []Dependency {
	var raw struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
		} `json:"packages"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal([]byte(f.Content), &raw); err != nil {
		return nil
	}
	var out []Dependency
	if len(raw.Packages) > 0 {
		names := make([]string, 0, len(raw.Packages))
		for k := range raw.Packages {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			if k == "" {
				continue
			}
			idx := strings.LastIndex(k, "node_modules/")
			if idx < 0 {
				continue
			}
			name := k[idx+len("node_modules/"):]
			ver := cleanVersion(raw.Packages[k].Version)
			if name == "" || ver == "" {
				continue
			}
			out = append(out, Dependency{Ecosystem: "npm", Name: name, Version: ver, Direct: !strings.Contains(strings.TrimPrefix(k, "node_modules/"), "node_modules/"), Line: findJSONKeyLine(f.Lines, `"`+name+`"`), Kind: "package-lock"})
		}
		return out
	}
	var walk func(map[string]json.RawMessage, string)
	walk = func(deps map[string]json.RawMessage, prefix string) {
		for name, rawMsg := range deps {
			var d struct {
				Version      string                     `json:"version"`
				Dependencies map[string]json.RawMessage `json:"dependencies"`
			}
			if json.Unmarshal(rawMsg, &d) != nil {
				continue
			}
			ver := cleanVersion(d.Version)
			if ver != "" {
				out = append(out, Dependency{Ecosystem: "npm", Name: name, Version: ver, Direct: prefix == "", Line: findJSONKeyLine(f.Lines, `"`+name+`"`), Kind: "package-lock"})
			}
			if len(d.Dependencies) > 0 {
				walk(d.Dependencies, name)
			}
		}
	}
	walk(raw.Dependencies, "")
	return out
}

func parseYarnLock(f *fileutil.SourceFile) []Dependency {
	var out []Dependency
	curName := ""
	curLine := 0
	for i, line := range f.Lines {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && strings.HasSuffix(strings.TrimSpace(line), ":") {
			header := strings.TrimSuffix(strings.TrimSpace(line), ":")
			spec := strings.Trim(strings.Split(header, ",")[0], ` "'`)
			curName, _ = splitNpmSpec(spec)
			curLine = i + 1
			continue
		}
		if curName != "" && regexp.MustCompile(`^\s+version\s+`).MatchString(line) {
			parts := strings.Fields(strings.TrimSpace(line))
			if len(parts) >= 2 {
				ver := cleanVersion(strings.Trim(parts[1], `"'`))
				if ver != "" {
					out = append(out, Dependency{Ecosystem: "npm", Name: curName, Version: ver, Direct: false, Line: curLine, Kind: "yarn.lock"})
				}
			}
			curName = ""
		}
	}
	return out
}

func splitNpmSpec(spec string) (string, string) {
	spec = strings.TrimSpace(strings.Trim(spec, `"'`))
	if spec == "" {
		return "", ""
	}
	idx := strings.LastIndex(spec, "@")
	if idx <= 0 {
		return spec, ""
	}
	return spec[:idx], spec[idx+1:]
}

var pnpmPkgRe = regexp.MustCompile(`^\s{2,}['"]?/?(@?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?)@([^:'"\s(]+)`)

func parsePnpmLock(f *fileutil.SourceFile) []Dependency {
	var out []Dependency
	for i, line := range f.Lines {
		m := pnpmPkgRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := m[1]
		ver := cleanVersion(strings.Split(m[2], "_")[0])
		if ver == "" || strings.Contains(line, "specifiers") || strings.Contains(line, "dependencies:") {
			continue
		}
		out = append(out, Dependency{Ecosystem: "npm", Name: name, Version: ver, Direct: false, Line: i + 1, Kind: "pnpm-lock"})
	}
	return out
}

func parseGoMod(f *fileutil.SourceFile) []Dependency {
	var out []Dependency
	inRequire := false
	for i, raw := range f.Lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "require (") {
			inRequire = true
			continue
		}
		if inRequire && line == ")" {
			inRequire = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if !inRequire && fields[0] != "require" {
			continue
		}
		var name, ver string
		direct := true
		if inRequire {
			name, ver = fields[0], fields[1]
			if strings.Contains(line, "// indirect") {
				direct = false
			}
		} else {
			if len(fields) < 3 {
				continue
			}
			name, ver = fields[1], fields[2]
			if strings.Contains(line, "// indirect") {
				direct = false
			}
		}
		out = append(out, Dependency{Ecosystem: "Go", Name: name, Version: ver, Direct: direct, Line: i + 1, Kind: "go.mod"})
	}
	return out
}

func parseGoSum(f *fileutil.SourceFile) []Dependency {
	var out []Dependency
	for i, line := range f.Lines {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		ver := strings.TrimSuffix(fields[1], "/go.mod")
		if ver == "" {
			continue
		}
		out = append(out, Dependency{Ecosystem: "Go", Name: fields[0], Version: ver, Direct: false, Line: i + 1, Kind: "go.sum"})
	}
	return out
}

func parsePom(f *fileutil.SourceFile) []Dependency {
	type dep struct {
		GroupID    string `xml:"groupId"`
		ArtifactID string `xml:"artifactId"`
		Version    string `xml:"version"`
	}
	var p struct {
		Dependencies []dep `xml:"dependencies>dependency"`
		DepMgmt      []dep `xml:"dependencyManagement>dependencies>dependency"`
	}
	if err := xml.Unmarshal([]byte(f.Content), &p); err != nil {
		return nil
	}
	var out []Dependency
	all := append(p.Dependencies, p.DepMgmt...)
	for _, d := range all {
		v := strings.TrimSpace(d.Version)
		if v == "" || strings.Contains(v, "${") {
			continue
		}
		name := strings.TrimSpace(d.GroupID) + ":" + strings.TrimSpace(d.ArtifactID)
		out = append(out, Dependency{Ecosystem: "Maven", Name: name, Version: cleanVersion(v), Direct: true, Line: findTextLine(f.Lines, d.ArtifactID), Kind: "pom.xml"})
	}
	return out
}

func findTextLine(lines []string, needle string) int {
	for i, l := range lines {
		if strings.Contains(l, needle) {
			return i + 1
		}
	}
	return 1
}

var gradleDepRe = regexp.MustCompile(`(?i)\b(?:implementation|api|compile|runtimeOnly|testImplementation)\s*\(?\s*["']([^:'"]+):([^:'"]+):([^'"]+)["']`)

func parseGradle(f *fileutil.SourceFile) []Dependency {
	var out []Dependency
	for i, line := range f.Lines {
		for _, m := range gradleDepRe.FindAllStringSubmatch(line, -1) {
			if strings.HasPrefix(m[3], "$") {
				continue
			}
			ver := cleanVersion(m[3])
			if ver == "" {
				continue
			}
			out = append(out, Dependency{Ecosystem: "Maven", Name: m[1] + ":" + m[2], Version: ver, Direct: true, Line: i + 1, Kind: "gradle"})
		}
	}
	return out
}

func parseGemfileLock(f *fileutil.SourceFile) []Dependency {
	var out []Dependency
	re := regexp.MustCompile(`^\s{4}([A-Za-z0-9_.\-]+) \(([^)]+)\)`)
	for i, line := range f.Lines {
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ver := cleanVersion(strings.Fields(m[2])[0])
		if ver == "" {
			continue
		}
		out = append(out, Dependency{Ecosystem: "RubyGems", Name: m[1], Version: ver, Direct: false, Line: i + 1, Kind: "Gemfile.lock"})
	}
	return out
}

func parseComposerLock(f *fileutil.SourceFile) []Dependency {
	var lock struct {
		Packages    []struct{ Name, Version string } `json:"packages"`
		PackagesDev []struct{ Name, Version string } `json:"packages-dev"`
	}
	if err := json.Unmarshal([]byte(f.Content), &lock); err != nil {
		return nil
	}
	var out []Dependency
	for _, p := range append(lock.Packages, lock.PackagesDev...) {
		ver := cleanVersion(strings.TrimPrefix(p.Version, "v"))
		if ver == "" {
			continue
		}
		out = append(out, Dependency{Ecosystem: "Packagist", Name: p.Name, Version: ver, Direct: false, Line: findJSONKeyLine(f.Lines, p.Name), Kind: "composer.lock"})
	}
	return out
}

func parseComposerJSON(f *fileutil.SourceFile) []Dependency {
	var cj struct {
		Require    map[string]string `json:"require"`
		RequireDev map[string]string `json:"require-dev"`
	}
	if err := json.Unmarshal([]byte(f.Content), &cj); err != nil {
		return nil
	}
	var out []Dependency
	add := func(m map[string]string) {
		for name, raw := range m {
			if name == "php" || strings.HasPrefix(name, "ext-") || strings.HasPrefix(name, "composer-") || !strings.Contains(name, "/") {
				continue
			}
			ver := cleanVersion(raw)
			if ver == "" {
				continue
			}
			out = append(out, Dependency{Ecosystem: "Packagist", Name: name, Version: ver, Direct: true, Line: findJSONKeyLine(f.Lines, name), Kind: "composer.json"})
		}
	}
	add(cj.Require)
	add(cj.RequireDev)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func parseCargoLock(f *fileutil.SourceFile) []Dependency {
	var out []Dependency
	inPkg := false
	name, ver := "", ""
	flush := func(line int) {
		if name != "" && ver != "" {
			out = append(out, Dependency{Ecosystem: "crates.io", Name: name, Version: ver, Direct: false, Line: line, Kind: "Cargo.lock"})
		}
		name, ver = "", ""
	}
	for i, raw := range f.Lines {
		line := strings.TrimSpace(raw)
		if line == "[[package]]" {
			flush(i + 1)
			inPkg = true
			continue
		}
		if strings.HasPrefix(line, "[") && line != "[[package]]" {
			flush(i + 1)
			inPkg = false
			continue
		}
		if !inPkg {
			continue
		}
		if strings.HasPrefix(line, "name") {
			if parts := strings.SplitN(line, "=", 2); len(parts) == 2 {
				name = strings.Trim(strings.TrimSpace(parts[1]), `"'`)
			}
		} else if strings.HasPrefix(line, "version") {
			if parts := strings.SplitN(line, "=", 2); len(parts) == 2 {
				ver = cleanVersion(strings.TrimSpace(parts[1]))
			}
		}
	}
	flush(len(f.Lines))
	return out
}

var _ = fmt.Sprintf
