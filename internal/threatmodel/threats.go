package threatmodel

import (
	"fmt"
	"sort"
	"strings"

	"vulnera/internal/model"
)

type threatBuilder struct {
	m            *Model
	findings     []model.Finding
	control      func(string) bool
	projectName  string
	publicRoutes int
	content      map[string]string
	fileList     []string
}

type rule struct {
	stride, title, desc, asset string
	likelihood, impact         int
	evidence                   []string
	mitigations                []string
	relatedRules               []string
	keywords                   []string
	engines                    []string
	mitigatedBy                string
}

func (b *threatBuilder) build() {
	hasEp := len(b.m.EntryPoints) > 0
	routesEvidence := func() []string {
		var ev []string
		for i, ep := range b.m.EntryPoints {
			if i >= 6 {
				break
			}
			auth := "no auth check detected"
			if ep.AuthDetected {
				auth = "auth check detected"
			}
			ev = append(ev, fmt.Sprintf("route %s %s at %s:%d (%s)", ep.Method, ep.Path, ep.File, ep.Line, auth))
		}
		return ev
	}
	publicEvidence := func() []string {
		var ev []string
		for _, ep := range b.m.EntryPoints {
			if ep.AuthDetected {
				continue
			}
			ev = append(ev, fmt.Sprintf("unauthenticated route %s %s at %s:%d", ep.Method, ep.Path, ep.File, ep.Line))
			if len(ev) >= 6 {
				break
			}
		}
		return ev
	}
	adminRoutes := func() []EntryPoint {
		var out []EntryPoint
		for _, ep := range b.m.EntryPoints {
			if sensitivePath.MatchString(ep.Path) && strings.Contains(strings.ToLower(ep.Path), "admin") {
				out = append(out, ep)
			}
		}
		return out
	}
	patternEvidence := func(needles ...string) []string {
		var ev []string
		seen := map[string]bool{}
		for _, n := range needles {
			for _, rel := range b.mFilesMention(n) {
				if !seen[rel] {
					seen[rel] = true
					ev = append(ev, fmt.Sprintf("pattern %q referenced in %s", n, rel))
				}
				if len(ev) >= 5 {
					return ev
				}
			}
		}
		return ev
	}

	var rules []rule
	if b.publicRoutes > 0 {
		rules = append(rules, rule{
			stride: "Spoofing", title: "Unauthenticated routes expose application functions",
			desc:  "Routes were discovered without any authentication check in the surrounding handler code. These endpoints can be reached by anonymous internet clients.",
			asset: b.projectName, likelihood: 4, impact: 4,
			evidence:     publicEvidence(),
			mitigations:  []string{"Require authentication on every non-public route", "Apply central auth middleware rather than per-handler checks", "Default deny, then explicitly allow public routes"},
			relatedRules: []string{"auth", "access", "jwt"}, keywords: []string{"auth", "access", "jwt"}, mitigatedBy: "Authentication checks on routes",
		})
	}
	if b.hasAuth("JWT") || b.hasFinding("jwt", "token") {
		rules = append(rules, rule{
			stride: "Spoofing", title: "Token or credential forgery",
			desc:  "Token-based or credential authentication was detected. Weak signature validation, predictable tokens, or hardcoded signing secrets allow an attacker to impersonate users.",
			asset: b.projectName, likelihood: 3, impact: 4,
			evidence:     append([]string{"auth mechanism detected: " + strings.Join(b.m.AuthMethods, ", ")}, patternEvidence("jwt.decode", "jwt.verify", "jsonwebtoken", "jsonwebtokenVerify", "verify_signature")...),
			mitigations:  []string{"Verify algorithm and signature on every token", "Use strong random signing keys from secret storage", "Enforce short token lifetime and rotation"},
			relatedRules: []string{"jwt", "hardcoded", "secret", "weak-random"}, keywords: []string{"jwt", "token", "hardcoded", "secret", "weak-random"}, mitigatedBy: "Password hashing",
		})
	}
	if b.hasAuth("Server sessions") || b.hasFinding("session", "cookie") {
		rules = append(rules, rule{
			stride: "Spoofing", title: "Session hijacking via cookie weaknesses",
			desc:  "Cookie or server session authentication was detected. Missing HttpOnly/Secure/SameSite attributes or weak session IDs allow session theft.",
			asset: b.projectName, likelihood: 2, impact: 3,
			evidence:     patternEvidence("session", "set_cookie", "cookie", "express-session"),
			mitigations:  []string{"Set HttpOnly, Secure and SameSite attributes", "Rotate session identifiers on login", "Expire sessions on logout and idle timeout"},
			relatedRules: []string{"session", "cookie"}, keywords: []string{"session", "cookie"},
		})
	}
	if hasEp || b.hasFinding("sql", "nosql", "injection") {
		rules = append(rules, rule{
			stride: "Tampering", title: "Injection through untrusted request input",
			desc:  "Request parameters and bodies flow into queries and interpreters. String-built queries allow attackers to alter data or read records they should not see.",
			asset: b.projectName, likelihood: 4, impact: 5,
			evidence:     append(routesEvidence(), b.findingEvidence("sql", "nosql", "injection")...),
			mitigations:  []string{"Use parameterized queries or an ORM query builder", "Validate input types against strict schemas", "Run the database account with least privilege"},
			relatedRules: []string{"sql", "nosql", "injection", "sqli"}, keywords: []string{"sql", "nosql", "injection", "sqli"}, mitigatedBy: "Parameterized queries",
		})
	}
	if b.hasFinding("command", "cmd", "rce", "code", "eval", "deserialization", "pickle", "yaml", "unserialize") || len(patternEvidence("os.system", "subprocess", "child_process", "eval(", "exec(", "shell_exec", "pickle.loads", "yaml.load", "unserialize", "ObjectInputStream")) > 0 {
		rules = append(rules, rule{
			stride: "Tampering", title: "Command injection or unsafe code execution",
			desc:  "Code execution primitives or unsafe deserialization sinks are reachable from application input. Crafted input can execute commands or objects on the server.",
			asset: b.projectName, likelihood: 3, impact: 5,
			evidence:     append(b.findingEvidence("command", "cmd", "rce", "code", "eval", "deserialization", "pickle", "yaml", "unserialize"), patternEvidence("os.system", "subprocess", "child_process", "eval(", "exec(", "shell_exec", "pickle.loads", "yaml.load", "unsafe_load", "unserialize")...),
			mitigations:  []string{"Avoid shell invocation; use argument arrays", "Use safe serializers (JSON, yaml.safe_load)", "Run the service with minimal OS permissions"},
			relatedRules: []string{"command", "cmd", "code", "deserialization", "pickle", "yaml"}, keywords: []string{"command", "cmd", "rce", "code", "eval", "deserialization", "pickle", "yaml", "unserialize"}, mitigatedBy: "Input validation",
		})
	}
	if b.hasFinding("xss", "cross-site") || len(patternEvidence("innerHTML", "document.write", "dangerouslySetInnerHTML", "render_template_string", "|safe")) > 0 {
		rules = append(rules, rule{
			stride: "Tampering", title: "Cross-site scripting in rendered responses",
			desc:  "User-controlled values are rendered into HTML without consistent output encoding, letting attackers run script in victim browsers.",
			asset: b.projectName, likelihood: 3, impact: 3,
			evidence:     append(b.findingEvidence("xss", "cross-site"), patternEvidence("innerHTML", "document.write", "dangerouslySetInnerHTML", "render_template_string", "| safe")...),
			mitigations:  []string{"Escape output by default in templates", "Apply a strict Content-Security-Policy", "Sanitize any unavoidable rich HTML server-side"},
			relatedRules: []string{"xss", "cross-site"}, keywords: []string{"xss", "cross-site"}, mitigatedBy: "Security headers",
		})
	}
	if b.hasFinding("mass", "assignment", "idor", "bola", "access", "privilege") || len(patternEvidence("**request", "Object.assign", "req.body", "$request->all()")) > 0 {
		rules = append(rules, rule{
			stride: "Tampering", title: "Mass assignment or object parameter tampering",
			desc:  "Request bodies may bind directly to data models or object identifiers. Attackers can set privileged fields or access objects owned by other users.",
			asset: b.projectName, likelihood: 3, impact: 4,
			evidence:     append(b.findingEvidence("mass", "assignment", "idor", "bola", "access", "privilege"), patternEvidence("**request", "Object.assign", "$request->all()")...),
			mitigations:  []string{"Bind only explicit allow-listed fields", "Enforce object ownership checks on every lookup", "Never trust client-supplied role or owner fields"},
			relatedRules: []string{"mass", "assignment", "idor", "bola", "access", "privilege"}, keywords: []string{"mass", "assignment", "idor", "bola", "access", "privilege"},
		})
	}
	if len(b.m.Nodes) > 0 && b.hasKind("datastore") {
		rules = append(rules, rule{
			stride: "Information disclosure", title: "Sensitive data exposure from data stores",
			desc:  "Application data stores were identified. Weak access control, verbose errors, or unencrypted storage can expose personal and business data.",
			asset: b.firstKind("datastore"), likelihood: 3, impact: 4,
			evidence:     patternEvidence("password", "token", "card", "ssn", "credit"),
			mitigations:  []string{"Encrypt sensitive columns at rest", "Return minimal fields in API responses", "Disable detailed database errors in production"},
			relatedRules: []string{"secret", "exposure", "sensitive", "disclosure", "crypto"}, keywords: []string{"secret", "exposure", "sensitive", "disclosure", "crypto"}, mitigatedBy: "Secret management via environment",
		})
	}
	if b.hasKind("external") || b.hasFinding("ssrf") {
		rules = append(rules, rule{
			stride: "Information disclosure", title: "SSRF or unsafe outbound requests",
			desc:  "The application calls external services. If URLs are influenced by user input they can be pointed at internal services or metadata endpoints.",
			asset: b.firstKind("external"), likelihood: 3, impact: 4,
			evidence:     append(b.findingEvidence("ssrf"), patternEvidence("requests.get", "urllib", "axios", "fetch(", "http.Get", "curl_exec")...),
			mitigations:  []string{"Allow-list outbound hosts", "Block private IP ranges and cloud metadata endpoints", "Require separate egress credentials"},
			relatedRules: []string{"ssrf"}, keywords: []string{"ssrf"},
		})
	}
	if b.hasFinding("secret", "hardcoded", "credential", "exposure") || len(patternEvidence(".env", "API_KEY", "SECRET_KEY", "private_key")) > 0 {
		rules = append(rules, rule{
			stride: "Information disclosure", title: "Hardcoded secrets or credentials in source",
			desc:  "Credential material, API keys or .env files are present in the repository. Leaked secrets allow direct access to backing systems.",
			asset: b.projectName, likelihood: 3, impact: 4,
			evidence:     append(b.findingEvidence("secret", "hardcoded", "credential", "exposure"), patternEvidence(".env", "SECRET_KEY", "API_KEY", "-----BEGIN")...),
			mitigations:  []string{"Move secrets to a secret manager or environment injection", "Rotate any committed credentials", "Add pre-commit secret scanning"},
			relatedRules: []string{"secret", "hardcoded", "credential"}, keywords: []string{"secret", "hardcoded", "credential", "exposure"}, mitigatedBy: "Secret management via environment",
		})
	}
	if b.hasFinding("payment", "price", "amount", "business", "race") || b.hasKindLabel("Payment provider") {
		rules = append(rules, rule{
			stride: "Tampering", title: "Payment or business logic manipulation",
			desc:  "Payment flows, order totals or multi-step business actions exist. Client-controlled amounts, race conditions, or missing idempotency let attackers pay less or duplicate actions.",
			asset: b.projectName, likelihood: 3, impact: 5,
			evidence:     append(b.findingEvidence("payment", "price", "amount", "business", "race", "logic"), patternEvidence("stripe", "charge", "amount", "balance", "withdraw", "order")...),
			mitigations:  []string{"Compute prices and totals server-side from trusted data", "Use transactions and idempotency keys for state changes", "Verify ownership and state at each step"},
			relatedRules: []string{"payment", "business", "race", "mass", "logic"}, keywords: []string{"payment", "price", "amount", "business", "race", "logic"},
		})
	}
	if len(b.m.Stack) > 0 && (b.hasFindingEngine("sca") || b.hasFiles("requirements.txt", "package.json", "go.mod", "pom.xml", "composer.json", "Gemfile", "Cargo.toml")) {
		rules = append(rules, rule{
			stride: "Tampering", title: "Vulnerable or compromised dependencies",
			desc:  "Third-party packages are consumed via package manifests. Known vulnerable or malicious versions increase supply chain exposure.",
			asset: b.projectName, likelihood: 3, impact: 4,
			evidence:     append(b.findingEvidenceEngine("sca"), b.manifestEvidence()...),
			mitigations:  []string{"Pin and lock dependencies with integrity hashes", "Monitor advisories and update vulnerable packages", "Remove unused packages and prefer maintained libraries"},
			relatedRules: []string{}, engines: []string{"sca"},
		})
	}
	if b.hasFiles("Dockerfile", "docker-compose.yml", "docker-compose.yaml", ".tf") || b.hasFindingEngine("iac") {
		rules = append(rules, rule{
			stride: "Elevation of privilege", title: "Container or infrastructure misconfiguration",
			desc:  "Deployment manifests exist. Privileged containers, permissive cloud policies or exposed services can turn an application bug into host or cloud compromise.",
			asset: "Runtime infrastructure", likelihood: 3, impact: 4,
			evidence:    b.findingEvidenceEngine("iac"),
			mitigations: []string{"Run containers as non-root with dropped capabilities", "Restrict network exposure and cloud IAM to least privilege", "Scan IaC on every change"},
			engines:     []string{"iac"},
		})
	}
	if b.hasFinding("auth", "access", "privilege", "idor", "bola") || hasEp {
		rules = append(rules, rule{
			stride: "Elevation of privilege", title: "Broken access control on user or admin functions",
			desc:  "Role checks and object ownership enforcement are the main barrier between users and privileged actions. Missing server-side checks allow horizontal and vertical privilege escalation.",
			asset: b.projectName, likelihood: 3, impact: 5,
			evidence:     append(b.findingEvidence("auth", "access", "privilege", "idor", "bola", "jwt", "authorization"), routesEvidence()...),
			mitigations:  []string{"Enforce authorization server-side on every request", "Deny by default and test with multiple roles", "Never rely on hidden UI controls for access control"},
			relatedRules: []string{"auth", "access", "privilege", "idor", "bola", "jwt"}, keywords: []string{"auth", "access", "privilege", "idor", "bola", "jwt", "authorization"}, mitigatedBy: "Authentication checks on routes",
		})
	}
	if len(adminRoutes()) > 0 {
		var ev []string
		noAuth := false
		for _, ep := range adminRoutes() {
			ev = append(ev, fmt.Sprintf("admin route %s %s at %s:%d", ep.Method, ep.Path, ep.File, ep.Line))
			if !ep.AuthDetected {
				noAuth = true
			}
		}
		lik := 2
		if noAuth {
			lik = 4
		}
		rules = append(rules, rule{
			stride: "Elevation of privilege", title: "Administrative endpoints exposed to lower-privileged users",
			desc:  "Administrative routes were detected. Missing role checks allow regular users or anonymous clients to perform administrative actions.",
			asset: b.projectName, likelihood: lik, impact: 5,
			evidence:    ev,
			mitigations: []string{"Require an administrator role check on admin routes", "Add server-side unit tests for role boundaries", "Log and alert on administrative actions"},
		})
	}
	if b.hasFinding("path", "traversal", "lfi", "file") || len(patternEvidence("send_file", "sendFile", "readFile", "file_get_contents", "open(", "include(")) > 0 {
		rules = append(rules, rule{
			stride: "Tampering", title: "Path traversal or unsafe file handling",
			desc:  "File paths derived from user input can escape the intended directory and read or overwrite arbitrary files.",
			asset: b.projectName, likelihood: 3, impact: 4,
			evidence:    append(b.findingEvidence("path", "traversal", "lfi", "file"), patternEvidence("send_file", "sendFile", "readFile", "file_get_contents", "include(")...),
			mitigations: []string{"Resolve and validate paths against an allow-listed base directory", "Reject path separators and encoded traversal sequences", "Store uploads outside the web root with random names"},
		})
	}
	auditPresent := b.control("Audit logging")
	if !auditPresent {
		rules = append(rules, rule{
			stride: "Repudiation", title: "Security-relevant actions lack audit logging",
			desc:  "No audit logging mechanism was detected. Authentication, authorization and data-changing actions may not be attributable after an incident.",
			asset: b.projectName, likelihood: 3, impact: 3,
			evidence:     []string{"no audit logging patterns detected in scanned source"},
			mitigations:  []string{"Log authentication events, admin actions and data changes with actor, timestamp and source", "Protect logs from tampering and centralize retention", "Alert on repeated failures and unusual access patterns"},
			relatedRules: []string{"log"}, mitigatedBy: "Audit logging",
		})
	}
	if b.publicRoutes > 0 || hasEp {
		rules = append(rules, rule{
			stride: "Denial of service", title: "Resource exhaustion on exposed endpoints",
			desc:  "Public endpoints can be invoked repeatedly. Missing rate limits, payload caps or timeouts allow request floods and expensive operations to exhaust resources.",
			asset: b.projectName, likelihood: 3, impact: 3,
			evidence:     routesEvidence(),
			mitigations:  []string{"Apply rate limits per IP and per account", "Cap request body size and pagination limits", "Move heavy work to background queues with timeouts"},
			relatedRules: []string{"dos", "race"}, mitigatedBy: "Rate limiting",
		})
	}
	if b.hasKindLabel("Payment provider") || b.hasAuth("Password hashing") || hasEp {
		rules = append(rules, rule{
			stride: "Repudiation", title: "Transaction or login actions without reliable attribution",
			desc:  "Authentication or transaction flows exist. Without structured logging of actor and outcome, disputes and intrusions cannot be reconstructed.",
			asset: b.projectName, likelihood: 2, impact: 3,
			evidence:    b.findingEvidence("payment", "auth", "login", "transaction"),
			mitigations: []string{"Record actor, IP, outcome and resource for login and transaction events", "Ship logs to append-only storage", "Monitor anomalies such as impossible travel or sudden volume"},
			mitigatedBy: "Audit logging",
		})
	}

	for _, r := range rules {
		b.add(r)
	}
	// De-duplicate exact titles and sort by risk.
	seen := map[string]bool{}
	var out []Threat
	for _, t := range b.m.Threats {
		key := t.STRIDE + "|" + t.Title
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, t)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Risk != out[j].Risk {
			return out[i].Risk > out[j].Risk
		}
		return out[i].Title < out[j].Title
	})
	for i := range out {
		out[i].ID = fmt.Sprintf("TM-%03d", i+1)
	}
	b.m.Threats = out
}

func (b *threatBuilder) add(r rule) {
	related := b.relatedFindings(r)
	status := "open"
	if r.mitigatedBy != "" && b.control(r.mitigatedBy) {
		status = "partially_mitigated"
	}
	if len(related) == 0 && r.mitigatedBy != "" && b.control(r.mitigatedBy) && len(r.evidence) == 0 {
		status = "partially_mitigated"
	}
	// observed controls do not prove a threat is closed; findings push likelihood up.
	if len(related) > 0 {
		status = "open"
		if r.mitigatedBy != "" && b.control(r.mitigatedBy) {
			status = "partially_mitigated"
		}
	}
	risk := r.likelihood * r.impact
	if risk > 25 {
		risk = 25
	}
	ev := append([]string{}, r.evidence...)
	for i, f := range related {
		if i >= 5 {
			break
		}
		ev = append(ev, fmt.Sprintf("finding %s at %s:%d (%s)", f.Title, f.Location.File, f.Location.Line, f.Severity))
	}
	th := Threat{
		STRIDE: r.stride, Title: r.title, Description: r.desc, Asset: r.asset,
		Likelihood: r.likelihood, Impact: r.impact, Risk: risk, RiskLabel: riskLabel(risk),
		Status: status, Evidence: ev, Mitigations: r.mitigations, RelatedRules: r.relatedRules,
		RelatedFindings: len(related),
	}
	for _, f := range related {
		if model.SeverityRank(f.Severity) > model.SeverityRank(th.MaxSeverity) {
			th.MaxSeverity = f.Severity
		}
		th.RelatedFindingIDs = append(th.RelatedFindingIDs, f.ID)
	}
	b.m.Threats = append(b.m.Threats, th)
}

func riskLabel(risk int) string {
	switch {
	case risk >= 15:
		return "critical"
	case risk >= 10:
		return "high"
	case risk >= 5:
		return "medium"
	default:
		return "low"
	}
}

func (b *threatBuilder) relatedFindings(r rule) []model.Finding {
	var out []model.Finding
	for _, f := range b.findings {
		if len(r.engines) > 0 {
			match := false
			for _, e := range r.engines {
				if f.Engine == e {
					match = true
					break
				}
			}
			if match {
				out = append(out, f)
			}
			continue
		}
		hay := strings.ToLower(f.Category + " " + f.RuleID + " " + f.Title)
		for _, k := range r.keywords {
			if strings.Contains(hay, strings.ToLower(k)) {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

func (b *threatBuilder) hasFinding(keywords ...string) bool {
	return len(b.findingEvidence(keywords...)) > 0
}

func (b *threatBuilder) findingEvidence(keywords ...string) []string {
	out := []string{}
	for _, f := range b.findings {
		hay := strings.ToLower(f.Category + " " + f.RuleID + " " + f.Title)
		for _, k := range keywords {
			if strings.Contains(hay, strings.ToLower(k)) {
				out = append(out, fmt.Sprintf("finding %s at %s:%d", f.Title, f.Location.File, f.Location.Line))
				break
			}
		}
		if len(out) >= 5 {
			break
		}
	}
	return out
}

func (b *threatBuilder) findingEvidenceEngine(engine string) []string {
	out := []string{}
	for _, f := range b.findings {
		if f.Engine == engine {
			out = append(out, fmt.Sprintf("finding %s at %s:%d", f.Title, f.Location.File, f.Location.Line))
			if len(out) >= 5 {
				break
			}
		}
	}
	return out
}

func (b *threatBuilder) hasFindingEngine(engine string) bool {
	for _, f := range b.findings {
		if f.Engine == engine {
			return true
		}
	}
	return false
}

func (b *threatBuilder) hasAuth(kind string) bool {
	for _, a := range b.m.AuthMethods {
		if strings.Contains(strings.ToLower(a), strings.ToLower(kind)) {
			return true
		}
	}
	return false
}

func (b *threatBuilder) hasKind(kind string) bool {
	for _, n := range b.m.Nodes {
		if n.Kind == kind {
			return true
		}
	}
	return false
}

func (b *threatBuilder) hasKindLabel(label string) bool {
	for _, n := range b.m.Nodes {
		if strings.Contains(strings.ToLower(n.Label), strings.ToLower(label)) {
			return true
		}
	}
	return false
}

func (b *threatBuilder) firstKind(kind string) string {
	for _, n := range b.m.Nodes {
		if n.Kind == kind {
			return n.Label
		}
	}
	return b.projectName
}

func (b *threatBuilder) manifestEvidence() []string {
	return b.mFilesMention("requirements.txt", "package.json", "go.mod", "pom.xml", "composer.json", "gemfile", "cargo.toml", "pyproject.toml")
}

// mFilesMention returns evidence lines for filenames or content patterns.
func (b *threatBuilder) mFilesMention(needles ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, n := range needles {
		low := strings.ToLower(n)
		for _, rel := range b.fileList {
			if strings.Contains(strings.ToLower(filepathBase(rel)), low) && !seen[rel] {
				seen[rel] = true
				out = append(out, rel)
			}
		}
		for rel, text := range b.content {
			if strings.Contains(strings.ToLower(text), low) && !seen[rel] {
				seen[rel] = true
				out = append(out, fmt.Sprintf("pattern %q in %s", n, rel))
			}
			if len(out) >= 5 {
				break
			}
		}
		if len(out) >= 5 {
			break
		}
	}
	return out
}

func filepathBase(p string) string {
	if i := strings.LastIndexAny(p, "/\\"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func (b *threatBuilder) hasFiles(names ...string) bool {
	seen := map[string]bool{}
	for _, f := range b.fileList {
		seen[strings.ToLower(filepathBase(f))] = true
	}
	for _, n := range names {
		if seen[strings.ToLower(n)] {
			return true
		}
	}
	return false
}

func (b *threatBuilder) findingAssets() []Asset { return nil }
