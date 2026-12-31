// Package threatmodel builds a deterministic, evidence-based threat model for
// a project from repository structure, framework manifests and existing
// findings. It does not invent assets: every node, entry point and control is
// tied to files that were actually inspected.
package threatmodel

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"vulnera/internal/fileutil"
	"vulnera/internal/model"
)

type Node struct {
	ID     string   `json:"id"`
	Label  string   `json:"label"`
	Kind   string   `json:"kind"` // actor, process, datastore, external
	Detail string   `json:"detail,omitempty"`
	Files  []string `json:"files,omitempty"`
}

type Edge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Label    string `json:"label"`
	Boundary bool   `json:"boundary"`
	Count    int    `json:"count,omitempty"`
}

type EntryPoint struct {
	Method       string `json:"method"`
	Path         string `json:"path"`
	File         string `json:"file"`
	Line         int    `json:"line"`
	Framework    string `json:"framework,omitempty"`
	AuthDetected bool   `json:"auth_detected"`
	Source       string `json:"source,omitempty"`
}

type Asset struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Kind   string   `json:"kind"` // application, datastore, external, identity, infrastructure
	Detail string   `json:"detail,omitempty"`
	Files  []string `json:"files,omitempty"`
}

type Control struct {
	Name     string   `json:"name"`
	Present  bool     `json:"present"`
	Evidence []string `json:"evidence,omitempty"`
	Note     string   `json:"note,omitempty"`
}

type Threat struct {
	ID                string   `json:"id"`
	STRIDE            string   `json:"stride"`
	Title             string   `json:"title"`
	Description       string   `json:"description"`
	Asset             string   `json:"asset"`
	Likelihood        int      `json:"likelihood"`
	Impact            int      `json:"impact"`
	Risk              int      `json:"risk"`
	RiskLabel         string   `json:"risk_label"`
	Status            string   `json:"status"` // open, partially_mitigated, mitigated
	Evidence          []string `json:"evidence,omitempty"`
	Mitigations       []string `json:"mitigations,omitempty"`
	RelatedRules      []string `json:"related_rules,omitempty"`
	RelatedFindings   int      `json:"related_findings"`
	MaxSeverity       string   `json:"max_severity,omitempty"`
	RelatedFindingIDs []string `json:"related_finding_ids,omitempty"`
}

type Flow struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label"`
	Data  string `json:"data"`
}

type Stats struct {
	FilesScanned int            `json:"files_scanned"`
	EntryPoints  int            `json:"entry_points"`
	Threats      int            `json:"threats"`
	Assets       int            `json:"assets"`
	Languages    map[string]int `json:"languages"`
}

type Model struct {
	ProjectID    string         `json:"project_id"`
	ProjectName  string         `json:"project_name"`
	GeneratedAt  time.Time      `json:"generated_at"`
	Methodology  string         `json:"methodology"`
	Summary      string         `json:"summary"`
	Stack        []string       `json:"stack"`
	Frameworks   []string       `json:"frameworks"`
	AuthMethods  []string       `json:"auth_methods"`
	Nodes        []Node         `json:"nodes"`
	Edges        []Edge         `json:"edges"`
	Assets       []Asset        `json:"assets"`
	EntryPoints  []EntryPoint   `json:"entry_points"`
	Flows        []Flow         `json:"flows"`
	Controls     []Control      `json:"controls"`
	Threats      []Threat       `json:"threats"`
	Gaps         []string       `json:"gaps"`
	ThreatCounts map[string]int `json:"threat_counts"`
	RiskByStride map[string]int `json:"risk_by_stride"`
	Stats        Stats          `json:"stats"`
}

type Options struct {
	MaxFileBytes int64
	MaxFiles     int
}

var strideOrder = []string{
	"Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service", "Elevation of privilege",
}

func STRIDEList() []string { return append([]string{}, strideOrder...) }

var routePatterns = []struct {
	re        *regexp.Regexp
	framework string
	method    string
	pathGroup int
}{
	{regexp.MustCompile(`@(?:app|bp|router|blueprint)\.(get|post|put|patch|delete|route)\(\s*['"]([^'"]+)['"]`), "Flask/FastAPI", "", 2},
	{regexp.MustCompile(`\b(?:app|router|server)\.(get|post|put|patch|delete|all)\(\s*['"]([^'"]+)['"]`), "Express/Node", "", 2},
	{regexp.MustCompile(`@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\(\s*(?:value\s*=\s*)?"([^"]+)"`), "Spring", "", 2},
	{regexp.MustCompile(`\b(?:http\.HandleFunc|mux\.HandleFunc|HandleFunc)\(\s*"([^"]+)"`), "Go net/http", "ANY", 1},
	{regexp.MustCompile(`\b(?:r|router|e|app)\.(GET|POST|PUT|PATCH|DELETE)\(\s*"([^"]+)"`), "Gin/Echo", "", 2},
	{regexp.MustCompile(`Route::(get|post|put|patch|delete|any)\(\s*['"]([^'"]+)['"]`), "Laravel", "", 2},
	{regexp.MustCompile(`\b(?:app|router)\.(?:get|post|put|patch|delete)\(\s*['"](/[^'"]*)['"]`), "Web framework", "", 1},
}

var authHints = regexp.MustCompile(`(?i)(login_required|jwt_required|requireauth|require_auth|isauthenticated|authenticate|authorization|@preauthorize|@secured|passport|ensureauth|middleware|before_request|authguard|checkauth|session\[|getserveruser|current_user|currentuser|bearer\s|api[_-]?key|verify_token|verifyToken)`)

var sensitivePath = regexp.MustCompile(`(?i)(admin|user|account|profile|payment|pay|order|checkout|transfer|withdraw|delete|update|settings|role|permission|upload|export|invoice|wallet|balance|password|token|key)`)

var secretPathHint = regexp.MustCompile(`(?i)(config|settings|env|secret|credential|key|auth|db|database|application\.properties|\.env)`)

type manifest struct {
	ecosystem string
	deps      map[string]bool
	files     []string
}

func Generate(project *model.Project, findings []model.Finding, opts Options) (*Model, error) {
	if project == nil {
		return nil, fmt.Errorf("project is required")
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = 512 * 1024
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = 5000
	}
	root := project.Path
	m := &Model{
		ProjectID: project.ID, ProjectName: project.Name, GeneratedAt: model.Now(),
		Methodology:  "STRIDE analysis derived from repository structure, framework manifests, route definitions, security control patterns and stored findings. Every item cites repository evidence. No AI inference is used.",
		ThreatCounts: map[string]int{}, RiskByStride: map[string]int{},
		Nodes: []Node{}, Edges: []Edge{}, Assets: []Asset{}, EntryPoints: []EntryPoint{},
		Flows: []Flow{}, Controls: []Control{}, Threats: []Threat{}, Gaps: []string{},
		Stats: Stats{Languages: map[string]int{}},
	}
	if root == "" {
		m.Summary = "Project has no local source path yet. Import a repository or archive, then regenerate the threat model."
		m.Gaps = append(m.Gaps, "No source available to analyze.")
		return m, nil
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		m.Summary = "Project source directory is not available on disk. Re-import or fix the project path, then regenerate."
		m.Gaps = append(m.Gaps, "Source directory missing: "+root)
		return m, nil
	}

	files, _, err := fileutil.Walk(root, fileutil.Options{MaxFileBytes: opts.MaxFileBytes})
	if err != nil {
		return nil, err
	}
	m.Stats.FilesScanned = len(files)

	content := map[string]string{}
	var langs []string
	manifestDeps := map[string]bool{}
	var manifestFiles []string
	hasDocker, hasCompose, hasK8s, hasTerraform, hasWorkflow := false, false, false, false, false

	for _, f := range files {
		lang := f.Lang
		if lang != "" {
			m.Stats.Languages[lang]++
		}
		base := strings.ToLower(filepath.Base(f.RelPath))
		relLower := strings.ToLower(f.RelPath)
		if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") {
			hasDocker = true
		}
		if base == "docker-compose.yml" || base == "docker-compose.yaml" || base == "compose.yml" || base == "compose.yaml" {
			hasCompose = true
		}
		if strings.HasSuffix(relLower, ".tf") {
			hasTerraform = true
		}
		if strings.Contains(relLower, ".github/workflows/") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")) {
			hasWorkflow = true
		}
		if strings.HasSuffix(relLower, ".yaml") || strings.HasSuffix(relLower, ".yml") {
			if strings.Contains(relLower, "k8s") || strings.Contains(relLower, "kube") || strings.Contains(relLower, "deploy") || strings.Contains(relLower, "helm") || strings.Contains(relLower, "chart") {
				hasK8s = true
			}
		}
		isManifest := false
		switch base {
		case "requirements.txt", "pyproject.toml", "pipfile", "package.json", "go.mod", "pom.xml", "build.gradle", "composer.json", "gemfile", "cargo.toml":
			isManifest = true
			manifestFiles = append(manifestFiles, f.RelPath)
			collectDeps(base, f.Content, manifestDeps)
		}
		if !isManifest && len(f.Content) > 0 {
			// Keep only files likely relevant for pattern scanning to bound memory.
			if fileutil.IsCodeLang(lang) || strings.HasSuffix(relLower, ".yaml") || strings.HasSuffix(relLower, ".yml") || strings.HasSuffix(relLower, ".json") || strings.HasSuffix(relLower, ".env") || base == "dockerfile" {
				if len(content) < 4000 {
					content[f.RelPath] = f.Content
				}
			}
		}
	}
	for lang := range m.Stats.Languages {
		langs = append(langs, lang)
	}
	sort.Strings(langs)
	for _, l := range langs {
		m.Stack = append(m.Stack, prettyLang(l))
	}
	m.Frameworks = detectFrameworks(manifestDeps, content)
	m.AuthMethods = detectAuth(manifestDeps, content)

	// Entry points.
	for rel, text := range content {
		lines := strings.Split(text, "\n")
		for i, line := range lines {
			for _, rp := range routePatterns {
				subs := rp.re.FindStringSubmatch(line)
				if subs == nil || rp.pathGroup >= len(subs) {
					continue
				}
				method := rp.method
				pathStr := ""
				if rp.method == "" {
					pathStr = subs[rp.pathGroup]
					if rp.pathGroup == 2 && len(subs) > 1 {
						method = strings.ToUpper(subs[1])
					}
				} else {
					pathStr = subs[1]
				}
				if pathStr == "" {
					continue
				}
				ep := EntryPoint{
					Method: method, Path: pathStr, File: rel, Line: i + 1, Framework: rp.framework,
					AuthDetected: fileHasAuth(lines, i), Source: "route definition",
				}
				if rp.framework == "Spring" {
					ep.Method = strings.ToUpper(strings.TrimSuffix(strings.TrimPrefix(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(subs[1], "Mapping", ""), "Request", ""), "Get", "GET"), "Post", "POST"), ""), ""))
					ep.Method = springMethod(subs[1])
				}
				if rp.framework == "Flask/FastAPI" && len(subs) > 1 && subs[1] != "route" {
					ep.Method = strings.ToUpper(subs[1])
				}
				if ep.Method == "" || ep.Method == "ROUTE" {
					ep.Method = "ANY"
				}
				m.EntryPoints = append(m.EntryPoints, ep)
			}
		}
	}
	sort.Slice(m.EntryPoints, func(i, j int) bool {
		if m.EntryPoints[i].File != m.EntryPoints[j].File {
			return m.EntryPoints[i].File < m.EntryPoints[j].File
		}
		return m.EntryPoints[i].Line < m.EntryPoints[j].Line
	})
	m.Stats.EntryPoints = len(m.EntryPoints)

	// Data stores, external services and controls.
	stores := detectStores(manifestDeps, content, manifestFiles)
	externals := detectExternals(manifestDeps, content)
	controls := detectControls(manifestDeps, content, m.AuthMethods, len(m.EntryPoints))
	m.Controls = controls
	control := func(name string) bool {
		for _, c := range controls {
			if c.Name == name {
				return c.Present
			}
		}
		return false
	}

	// Assets and graph nodes.
	appID := "process:app"
	appDetail := project.Name
	if len(m.Frameworks) > 0 {
		appDetail += " (" + strings.Join(m.Frameworks, ", ") + ")"
	}
	nodeFiles := map[string][]string{}
	for _, ep := range m.EntryPoints {
		if len(nodeFiles[appID]) < 8 {
			nodeFiles[appID] = appendUnique(nodeFiles[appID], ep.File)
		}
	}
	m.Nodes = append(m.Nodes, Node{ID: appID, Label: project.Name, Kind: "process", Detail: appDetail, Files: nodeFiles[appID]})
	m.Assets = append(m.Assets, Asset{ID: appID, Name: project.Name, Kind: "application", Detail: appDetail, Files: nodeFiles[appID]})

	publicRoutes := 0
	for _, ep := range m.EntryPoints {
		if !ep.AuthDetected {
			publicRoutes++
		}
	}
	actors := []struct {
		id, label, detail string
	}{
		{"actor:anonymous", "Anonymous internet user", "Unauthenticated requests to public routes"},
		{"actor:user", "Authenticated user", "Authenticated API or web sessions"},
	}
	if publicRoutes > 0 || len(m.EntryPoints) == 0 {
		m.Nodes = append(m.Nodes, Node{ID: actors[0].id, Label: actors[0].label, Kind: "actor", Detail: actors[0].detail})
		m.Assets = append(m.Assets, Asset{ID: actors[0].id, Name: actors[0].label, Kind: "identity", Detail: actors[0].detail})
	}
	if len(m.AuthMethods) > 0 || len(m.EntryPoints)-publicRoutes > 0 {
		m.Nodes = append(m.Nodes, Node{ID: actors[1].id, Label: actors[1].label, Kind: "actor", Detail: actors[1].detail})
		m.Assets = append(m.Assets, Asset{ID: actors[1].id, Name: actors[1].label, Kind: "identity", Detail: actors[1].detail})
	}
	if len(m.EntryPoints) > 0 {
		label := fmt.Sprintf("%d routes discovered", len(m.EntryPoints))
		authLabel := "auth detected on some routes"
		if publicRoutes == len(m.EntryPoints) {
			authLabel = "no auth checks detected"
		} else if publicRoutes == 0 {
			authLabel = "auth checks on all routes"
		}
		m.Edges = append(m.Edges, Edge{From: "actor:anonymous", To: appID, Label: "HTTP", Boundary: true, Count: publicRoutes})
		if len(m.Nodes) > 1 {
			m.Edges = append(m.Edges, Edge{From: "actor:user", To: appID, Label: "HTTP + credentials", Boundary: true, Count: len(m.EntryPoints) - publicRoutes})
		}
		m.Flows = append(m.Flows, Flow{From: "Client", To: project.Name, Label: "inbound requests: " + label + ", " + authLabel})
	}

	for _, st := range stores {
		id := "datastore:" + st
		files := filesMentioning(content, st)
		m.Nodes = append(m.Nodes, Node{ID: id, Label: st, Kind: "datastore", Detail: "Data store referenced by manifests or code", Files: files})
		m.Assets = append(m.Assets, Asset{ID: id, Name: st, Kind: "datastore", Detail: "Stored application data", Files: files})
		m.Edges = append(m.Edges, Edge{From: appID, To: id, Label: "queries / ORM", Boundary: false})
		m.Flows = append(m.Flows, Flow{From: project.Name, To: st, Label: "application data and queries", Data: "user data, credentials, records"})
	}
	for _, ex := range externals {
		id := "external:" + ex
		files := filesMentioning(content, ex)
		m.Nodes = append(m.Nodes, Node{ID: id, Label: ex, Kind: "external", Detail: "Outbound integration referenced by code", Files: files})
		m.Assets = append(m.Assets, Asset{ID: id, Name: ex, Kind: "external", Detail: "Third-party service integration", Files: files})
		m.Edges = append(m.Edges, Edge{From: appID, To: id, Label: "outbound HTTPS", Boundary: true})
		m.Flows = append(m.Flows, Flow{From: project.Name, To: ex, Label: "outbound API calls", Data: "tokens, user data, webhooks"})
	}
	if hasDocker || hasCompose || hasK8s || hasTerraform {
		detail := strings.Join(nonEmpty([]string{cond(hasDocker, "Dockerfile"), cond(hasCompose, "Docker Compose"), cond(hasK8s, "Kubernetes manifests"), cond(hasTerraform, "Terraform")}), ", ")
		m.Nodes = append(m.Nodes, Node{ID: "infra:runtime", Label: "Runtime infrastructure", Kind: "process", Detail: detail})
		m.Assets = append(m.Assets, Asset{ID: "infra:runtime", Name: "Runtime infrastructure", Kind: "infrastructure", Detail: detail})
	} else if hasWorkflow {
		m.Assets = append(m.Assets, Asset{ID: "infra:ci", Name: "CI/CD pipelines", Kind: "infrastructure", Detail: "GitHub Actions workflow files present"})
	}

	// Threat rules.
	th := &threatBuilder{m: m, findings: findings, control: control, projectName: project.Name, publicRoutes: publicRoutes, content: content, fileList: manifestFiles}
	for rel := range content {
		th.fileList = append(th.fileList, rel)
	}
	th.build()
	m.Assets = append(m.Assets, th.findingAssets()...)
	m.Stats.Assets = len(m.Assets)
	m.Stats.Threats = len(m.Threats)

	// Summary.
	highRisk := 0
	for _, t := range m.Threats {
		m.ThreatCounts[t.STRIDE]++
		m.RiskByStride[t.STRIDE] += t.Risk
		if t.Risk >= 10 {
			highRisk++
		}
	}
	if len(m.Threats) == 0 {
		m.Summary = "No structural entry points, data stores or integrations were identified. Review whether source files are present and import the code before relying on this model."
		m.Gaps = append(m.Gaps, "No entry points or data flows detected in the repository.")
	} else {
		m.Summary = fmt.Sprintf("%d %s, %d discovered %s (%d without auth checks), %d %s, %d external %s. %d %s identified, %d at high or critical risk.",
			len(m.Assets), plural(len(m.Assets), "asset"), len(m.EntryPoints), plural(len(m.EntryPoints), "route"), publicRoutes,
			len(stores), plural(len(stores), "data store"), len(externals), plural(len(externals), "integration"),
			len(m.Threats), plural(len(m.Threats), "threat"), highRisk)
	}
	if len(m.Controls) > 0 {
		missing := 0
		for _, c := range m.Controls {
			if !c.Present {
				missing++
				m.Gaps = append(m.Gaps, c.Name+": "+c.Note)
			}
		}
		_ = missing
	}
	return m, nil
}

func springMethod(a string) string {
	switch {
	case strings.HasPrefix(a, "GetMapping"):
		return "GET"
	case strings.HasPrefix(a, "PostMapping"):
		return "POST"
	case strings.HasPrefix(a, "PutMapping"):
		return "PUT"
	case strings.HasPrefix(a, "DeleteMapping"):
		return "DELETE"
	case strings.HasPrefix(a, "PatchMapping"):
		return "PATCH"
	}
	return "ANY"
}

func fileHasAuth(lines []string, idx int) bool {
	start := idx - 15
	if start < 0 {
		start = 0
	}
	end := idx + 15
	if end > len(lines) {
		end = len(lines)
	}
	for _, l := range lines[start:end] {
		if authHints.MatchString(l) {
			return true
		}
	}
	return false
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func cond(b bool, s string) string {
	if b {
		return s
	}
	return ""
}

func nonEmpty(vals []string) []string {
	out := []string{}
	for _, v := range vals {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func collectDeps(base, content string, deps map[string]bool) {
	lower := strings.ToLower(content)
	_ = lower
	switch base {
	case "requirements.txt":
		for _, line := range strings.Split(content, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.FieldsFunc(line, func(r rune) bool {
				return r == '=' || r == '>' || r == '<' || r == '!' || r == '[' || r == ';' || r == ' '
			})
			if len(parts) == 0 {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(parts[0]))
			if name != "" {
				deps[name] = true
			}
		}
	case "package.json", "composer.json":
		for _, k := range []string{"\"express\"", "\"next\"", "\"react\"", "\"vue\"", "\"@angular/core\"", "\"sequelize\"", "\"mongoose\"", "\"pg\"", "\"mysql\"", "\"mysql2\"", "\"jsonwebtoken\"", "\"passport\"", "\"axios\"", "\"graphql\"", "\"stripe\"", "\"laravel/framework\"", "\"symfony/"} {
			if strings.Contains(content, k) {
				deps[strings.Trim(k, "\"")] = true
			}
		}
	case "go.mod":
		for _, k := range []string{"gin-gonic/gin", "labstack/echo", "gofiber/fiber", "gorm.io/gorm", "database/sql", "jackc/pgx", "go-sql-driver/mysql", "redis/go-redis", "mongo-driver"} {
			if strings.Contains(content, k) {
				deps[k] = true
			}
		}
	case "pom.xml", "build.gradle":
		for _, k := range []string{"spring-boot", "spring-security", "hibernate", "mybatis", "jjwt"} {
			if strings.Contains(strings.ToLower(content), k) {
				deps[k] = true
			}
		}
	case "gemfile":
		for _, k := range []string{"rails", "sinatra", "devise"} {
			if strings.Contains(strings.ToLower(content), k) {
				deps[k] = true
			}
		}
	case "pyproject.toml", "pipfile":
		for _, k := range []string{"flask", "django", "fastapi", "sqlalchemy", "pydantic", "celery", "requests", "psycopg", "pymongo", "redis", "boto3", "jwt"} {
			if strings.Contains(strings.ToLower(content), k) {
				deps[k] = true
			}
		}
	}
}

func detectFrameworks(deps map[string]bool, content map[string]string) []string {
	has := func(keys ...string) bool {
		for _, k := range keys {
			for d := range deps {
				if strings.Contains(d, k) {
					return true
				}
			}
		}
		return false
	}
	frameworks := []string{}
	if has("flask") || contentHas(content, "from flask") {
		frameworks = append(frameworks, "Flask")
	}
	if has("django") || contentHas(content, "django") {
		frameworks = append(frameworks, "Django")
	}
	if has("fastapi") || contentHas(content, "FastAPI(") {
		frameworks = append(frameworks, "FastAPI")
	}
	if has("express") {
		frameworks = append(frameworks, "Express")
	}
	if has("next") {
		frameworks = append(frameworks, "Next.js")
	}
	if has("react") {
		frameworks = append(frameworks, "React")
	}
	if has("spring-boot") || contentHas(content, "@RestController") {
		frameworks = append(frameworks, "Spring")
	}
	if has("laravel/framework") {
		frameworks = append(frameworks, "Laravel")
	}
	if has("rails") {
		frameworks = append(frameworks, "Rails")
	}
	if has("gin-gonic") {
		frameworks = append(frameworks, "Gin")
	}
	if contentHas(content, "net/http") && len(frameworks) == 0 {
		frameworks = append(frameworks, "Go net/http")
	}
	return frameworks
}

func contentHas(content map[string]string, needle string) bool {
	for _, text := range content {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}

func detectAuth(deps map[string]bool, content map[string]string) []string {
	has := func(keys ...string) bool {
		for _, k := range keys {
			for d := range deps {
				if strings.Contains(d, k) {
					return true
				}
			}
			if contentHas(content, k) {
				return true
			}
		}
		return false
	}
	out := []string{}
	if has("jsonwebtoken", "jwt.decode", "jwt.encode", "pyjwt", "jjwt") {
		out = append(out, "JWT")
	}
	if has("session", "express-session", "flask-login", "flask_login") {
		out = append(out, "Server sessions")
	}
	if has("passport", "oauth", "authlib", "openid") {
		out = append(out, "OAuth/OIDC")
	}
	if has("bcrypt", "argon2", "scrypt", "password_hash") {
		out = append(out, "Password hashing")
	}
	if has("api_key", "api-key", "x-api-key", "apikey") {
		out = append(out, "API keys")
	}
	return out
}

func detectStores(deps map[string]bool, content map[string]string, manifestFiles []string) []string {
	hasDep := func(keys ...string) bool {
		for _, k := range keys {
			for d := range deps {
				if strings.Contains(d, k) {
					return true
				}
			}
		}
		return false
	}
	out := []string{}
	if hasDep("psycopg", "pg", "pgx", "postgres", "jdbc") {
		out = append(out, "PostgreSQL")
	}
	if hasDep("mysql") {
		out = append(out, "MySQL")
	}
	if hasDep("sqlite", "sqlite3") || contentHas(content, "sqlite3") {
		out = append(out, "SQLite")
	}
	if hasDep("mongoose", "mongo", "pymongo") {
		out = append(out, "MongoDB")
	}
	if hasDep("redis") {
		out = append(out, "Redis")
	}
	if hasDep("sqlalchemy", "sequelize", "gorm", "hibernate", "activerecord") {
		out = append(out, "Relational DB via ORM ("+condFirst(hasDep("sqlalchemy"), "SQLAlchemy", hasDep("sequelize"), "Sequelize", hasDep("gorm"), "GORM", hasDep("hibernate"), "Hibernate", "ActiveRecord")+")")
	}
	if hasDep("boto3", "aws-sdk", "minio", "s3") {
		out = append(out, "Object storage (S3-compatible)")
	}
	if hasDep("celery", "bullmq", "sidekiq") {
		out = append(out, "Background job queue")
	}
	// De-duplicate and drop redundant ORM entry if concrete DB is known.
	seen := map[string]bool{}
	final := []string{}
	for _, s := range out {
		if seen[s] {
			continue
		}
		seen[s] = true
		final = append(final, s)
	}
	_ = manifestFiles
	return final
}

func condFirst(pairs ...any) string {
	for i := 0; i+1 < len(pairs); i += 2 {
		if b, _ := pairs[i].(bool); b {
			return pairs[i+1].(string)
		}
	}
	return "ORM"
}

var extPatterns = []struct {
	re   *regexp.Regexp
	name string
}{
	{regexp.MustCompile(`stripe`), "Stripe"},
	{regexp.MustCompile(`paystack|flutterwave|paypal|razorpay`), "Payment provider"},
	{regexp.MustCompile(`smtp\.|sendgrid|mailgun|ses\b`), "Email service"},
	{regexp.MustCompile(`redis://|amqp://|kafka|rabbitmq`), "Message broker"},
	{regexp.MustCompile(`https://hooks\.slack\.com|slack\.com/api`), "Slack webhook"},
	{regexp.MustCompile(`s3\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows`), "Cloud storage"},
	{regexp.MustCompile(`https://api\.github\.com|oauth2\.googleapis\.com`), "External identity API"},
}

func detectExternals(deps map[string]bool, content map[string]string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, p := range extPatterns {
		if seen[p.name] {
			continue
		}
		for _, text := range content {
			if p.re.MatchString(strings.ToLower(text)) {
				seen[p.name] = true
				out = append(out, p.name)
				break
			}
		}
	}
	_ = deps
	return out
}

func detectControls(deps map[string]bool, content map[string]string, authMethods []string, routes int) []Control {
	has := func(needles ...string) (bool, []string) {
		var ev []string
		seen := map[string]bool{}
		for _, n := range needles {
			for _, text := range content {
				if strings.Contains(strings.ToLower(text), strings.ToLower(n)) {
					for rel, t2 := range content {
						if strings.Contains(strings.ToLower(t2), strings.ToLower(n)) {
							if !seen[rel] && len(ev) < 4 {
								ev = append(ev, rel)
								seen[rel] = true
							}
							break
						}
					}
					break
				}
			}
		}
		return len(ev) > 0, ev
	}
	mk := func(name, note string, needles ...string) Control {
		ok, ev := has(needles...)
		c := Control{Name: name, Present: ok, Evidence: ev}
		if !ok {
			c.Note = note
		}
		return c
	}
	controls := []Control{}
	authPresent := len(authMethods) > 0
	controls = append(controls, Control{Name: "Authentication checks on routes", Present: authPresent || routes == 0,
		Note: "No authentication library or route auth check was detected. Review all routes that mutate data or expose user information."})
	controls = append(controls, mk("Parameterized queries", "No parameterized query usage detected; verify all SQL uses bound parameters.", "?", "execute(", "parameterized", "placeholder", "prepared"))
	controls = append(controls, mk("Password hashing", "No password hashing library detected.", "bcrypt", "argon2", "scrypt", "pbkdf2", "password_hash"))
	controls = append(controls, mk("CSRF protection", "No CSRF tokens or middleware detected for state-changing requests.", "csrf", "xsrf"))
	controls = append(controls, mk("Security headers", "No security header middleware detected (CSP, HSTS, nosniff, frame options).", "x-content-type-options", "content-security-policy", "helmet", "x-frame-options", "strict-transport-security"))
	controls = append(controls, mk("Input validation", "No input validation library or schema validation detected.", "pydantic", "joi", "zod", "validator", "validators", "marshmallow", "@valid"))
	controls = append(controls, mk("Rate limiting", "No rate limiting detected on login or public endpoints.", "ratelimit", "rate_limit", "express-rate-limit", "slowapi", "throttl", "limiter"))
	controls = append(controls, mk("Audit logging", "No audit logging detected for security-relevant actions.", "audit", "auditlog", "audit_log", "security_log"))
	controls = append(controls, mk("Secret management via environment", "No environment-based secret loading detected; verify secrets are not hardcoded.", "os.getenv", "process.env", "os.environ", "env_config", "viper.", "getenv("))
	return controls
}

func filesMentioning(content map[string]string, needle string) []string {
	out := []string{}
	lower := strings.ToLower(needle)
	for rel, text := range content {
		if strings.Contains(strings.ToLower(text), lower) {
			out = append(out, rel)
			if len(out) >= 6 {
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func plural(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

func prettyLang(l string) string {
	switch strings.ToLower(l) {
	case "python":
		return "Python"
	case "javascript", "js":
		return "JavaScript"
	case "typescript", "ts":
		return "TypeScript"
	case "json":
		return "JSON"
	case "yaml", "yml":
		return "YAML"
	case "go":
		return "Go"
	case "java":
		return "Java"
	case "ruby":
		return "Ruby"
	case "php":
		return "PHP"
	case "csharp", "cs":
		return "C#"
	case "bash", "shell", "sh":
		return "Shell"
	case "sql":
		return "SQL"
	case "html":
		return "HTML"
	case "css":
		return "CSS"
	}
	if l == "" {
		return l
	}
	return strings.ToUpper(l[:1]) + l[1:]
}
