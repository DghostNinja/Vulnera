package sast

import (
	"fmt"
	"regexp"
	"strings"

	"vulnera/internal/fileutil"
	"vulnera/internal/model"
)

type routeInfo struct {
	File       string
	Line       int
	Method     string
	Path       string
	Auth       bool
	Handler    string
	BodyStart  int
	BodyEnd    int
}

var authWordsRe = regexp.MustCompile(`(?i)(login_required|jwt_required|auth_required|requires_auth|require_auth|requireAuth|isAuthenticated|ensureAuth|authenticate|authorize|check_auth|verify_token|verifyToken|permission_required|roles_required|PreAuthorize|Secured|RolesAllowed|current_user|req\.user|request\.user|SecurityContext|middleware\s*\(\s*['"]auth)`)

func runHeuristics(files []fileutil.SourceFile, idx *funcIndex, findings map[string]model.Finding) {
	for i := range files {
		f := &files[i]
		if !fileutil.IsCodeLang(f.Lang) {
			continue
		}
		addPatternRule(f, findings, "SAST-JWT", regexp.MustCompile(`(?i)(?:verify_signature["']?\s*[:=]\s*false|verify_signature\s*:\s*false|verify\s*=\s*false|algorithms\s*[:=]\s*\[[^\]]*["']none["']|parseClaimsJwt\s*\(|jwt\.ParseUnverified\s*\()`), model.StatusConfirmed, true, "insecure JWT configuration")
		runWeakRandom(f, findings)
		runSessionWeakness(f, findings)
		runCryptoWeakness(f, findings)
		runInsecureAPI(f, findings)
		runSensitiveLogging(f, findings)
		runXXEConfig(f, findings)
		runMassAssignment(f, findings)
		runAuthBypass(f, findings)
		runPayment(f, idx, findings)
		runRace(f, idx, findings)
		runOTP(f, idx, findings)
		runRouteHeuristics(f, idx, findings)
	}
}

func addPatternRule(f *fileutil.SourceFile, findings map[string]model.Finding, ruleID string, re *regexp.Regexp, status string, deterministic bool, sourceLabel string) {
	rule := LookupRule(ruleID)
	if rule == nil {
		return
	}
	for i, line := range f.Lines {
		if re.MatchString(line) {
			ln := i + 1
			addHeuristicFinding(findings, f, rule, ln, line, sourceLabel, re.String(), status, deterministic, nil)
		}
	}
}

func addHeuristicFinding(findings map[string]model.Finding, f *fileutil.SourceFile, rule *Rule, ln int, line, source, verifyPattern, status string, deterministic bool, meta map[string]any) model.Finding {
	if status == "" {
		status = rule.Status
	}
	if status == "" {
		status = model.StatusPotential
	}
	conf := 45
	if status == model.StatusPotential {
		conf = 55
	}
	if deterministic || status == model.StatusConfirmed {
		conf = 88
	}
	start := ln - 1
	if start < 1 {
		start = 1
	}
	end := ln + 1
	if end > len(f.Lines) {
		end = len(f.Lines)
	}
	snippet := numberedSnippet(f.Lines, start, end)
	m := map[string]any{
		"rule_kind":      "heuristic",
		"line":           ln,
		"verify_pattern": verifyPattern,
		"deterministic":  deterministic,
		"heuristic":      !deterministic,
	}
	for k, v := range meta {
		m[k] = v
	}
	finding := model.Finding{
		Engine:      model.EngineSAST,
		RuleID:      rule.ID,
		Category:    rule.Category,
		Title:       rule.Title,
		Severity:    rule.Severity,
		Status:      status,
		Confidence:  conf,
		CWEs:        append([]string{}, rule.CWEs...),
		OWASP:       rule.OWASP,
		Location:    model.Location{File: f.RelPath, Line: ln, EndLine: ln},
		Code:        strings.TrimSpace(line),
		Source:      source,
		Sink:        strings.TrimSpace(line),
		Description: rule.Description,
		Impact:      rule.Impact,
		Remediation: rule.Remediation,
		FixExample:  fixExample(rule, f.Lang),
		References:  append([]string{}, rule.References...),
		Evidence: []model.Evidence{
			{Kind: "code", Label: "Matched code", Content: snippet, File: f.RelPath, Line: ln},
		},
		Metadata: m,
	}
	finding.Fingerprint = model.ComputeFingerprint(model.EngineSAST, rule.ID, f.RelPath,
		normalizeWS(source), normalizeWS(fmt.Sprintf("%s|%s", rule.ID, strings.TrimSpace(line))))
	if _, exists := findings[finding.Fingerprint]; !exists {
		findings[finding.Fingerprint] = finding
	}
	return finding
}

var weakRandomRe = regexp.MustCompile(`(?i)(\brandom\.(?:random|randint|randrange|choice|choices|uniform)\s*\(|\bMath\.random\s*\(|\brand\s*\(|\bnew\s+Random\s*\(|math/rand)`)
var securityValueRe = regexp.MustCompile(`(?i)(token|otp|code|secret|password|reset|session|captcha|api[_-]?key|nonce|verification|pin)`)

func runWeakRandom(f *fileutil.SourceFile, findings map[string]model.Finding) {
	rule := LookupRule("SAST-WEAK-RANDOM")
	if rule == nil {
		return
	}
	for i, line := range f.Lines {
		if !weakRandomRe.MatchString(line) {
			continue
		}
		ctx := line
		for j := i - 2; j <= i+2; j++ {
			if j >= 0 && j < len(f.Lines) {
				ctx += " " + f.Lines[j]
			}
		}
		if !securityValueRe.MatchString(ctx) {
			continue
		}
		ln := i + 1
		addHeuristicFinding(findings, f, rule, ln, line, "weak PRNG", weakRandomRe.String(), model.StatusPotential, false, nil)
	}
}

func runSessionWeakness(f *fileutil.SourceFile, findings map[string]model.Finding) {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)SESSION_COOKIE_SECURE\s*=\s*False`),
		regexp.MustCompile(`(?i)SESSION_COOKIE_HTTPONLY\s*=\s*False`),
		regexp.MustCompile(`(?i)SESSION_COOKIE_SAMESITE\s*=\s*["']None["']`),
		regexp.MustCompile(`(?i)(?:secure|httpOnly|sameSite)\s*[:=]\s*(?:false|["']none["'])`),
		regexp.MustCompile(`(?i)set(?:Cookie|_cookie)\s*\([^)]*secure\s*=\s*false`),
		regexp.MustCompile(`(?i)set(?:Cookie|_cookie)\s*\([^)]*httponly\s*=\s*false`),
	}
	rule := LookupRule("SAST-SESSION")
	if rule == nil {
		return
	}
	for i, line := range f.Lines {
		for _, re := range patterns {
			if re.MatchString(line) {
				if re.String() == patterns[3].String() {
					l := strings.ToLower(line)
					if !strings.Contains(l, "cookie") && !strings.Contains(l, "session") && !strings.Contains(l, "sid") && !strings.Contains(l, "token") {
						continue
					}
				}
				ln := i + 1
				addHeuristicFinding(findings, f, rule, ln, line, "session cookie configuration", re.String(), model.StatusConfirmed, true, nil)
				break
			}
		}
	}
}

func runCryptoWeakness(f *fileutil.SourceFile, findings map[string]model.Finding) {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)hashlib\.(?:md5|sha1)\s*\(`),
		regexp.MustCompile(`(?i)\b(?:md5|sha1)\s*\(`),
		regexp.MustCompile(`(?i)createHash\s*\(\s*["'](?:md5|sha1)["']`),
		regexp.MustCompile(`(?i)MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']`),
		regexp.MustCompile(`(?i)Cipher\.getInstance\s*\(\s*["'][^"']*(?:/ECB/|DES)`),
		regexp.MustCompile(`(?i)AES\.MODE_ECB`),
		regexp.MustCompile(`(?i)hash\s*\(\s*["'](?:md5|sha1)["']`),
		regexp.MustCompile(`(?i)\.createCipher(?:iv)?\s*\(\s*["'](?:des|des3|rc4)`),
	}
	rule := LookupRule("SAST-CRYPTO")
	if rule == nil {
		return
	}
	for i, line := range f.Lines {
		for _, re := range patterns {
			if re.MatchString(line) {
				ln := i + 1
				addHeuristicFinding(findings, f, rule, ln, line, "weak cryptographic primitive", re.String(), model.StatusPotential, false, nil)
				break
			}
		}
	}
}

func runInsecureAPI(f *fileutil.SourceFile, findings map[string]model.Finding) {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)["']?Access-Control-Allow-Origin["']?\s*[:=,]\s*["']\*["']`),
		regexp.MustCompile(`(?i)allow_origins\s*=\s*\[[^\]]*["']\*["']`),
		regexp.MustCompile(`(?i)@CrossOrigin\s*\([^)]*origins\s*=\s*["']\*["']`),
		regexp.MustCompile(`(?i)origin\s*:\s*["']\*["']`),
		regexp.MustCompile(`(?i)Access-Control-Allow-Credentials["']?\s*[:=]\s*["']true["']`),
	}
	rule := LookupRule("SAST-API")
	if rule == nil {
		return
	}
	for i, line := range f.Lines {
		for _, re := range patterns {
			if !re.MatchString(line) {
				continue
			}
			if strings.Contains(re.String(), "Allow-Credentials") {
				// Only interesting together with wildcard origin nearby.
				near := line
				for j := i - 2; j <= i+2; j++ {
					if j >= 0 && j < len(f.Lines) {
						near += " " + f.Lines[j]
					}
				}
				if !strings.Contains(near, "*") {
					continue
				}
			}
			ln := i + 1
			addHeuristicFinding(findings, f, rule, ln, line, "permissive API configuration", re.String(), model.StatusConfirmed, true, nil)
			break
		}
	}
}

var sensitiveLogRe = regexp.MustCompile(`(?i)\b(?:print|log(?:ger)?\s*\.\s*\w+|console\s*\.\s*(?:log|error|warn|info)|System\.out\.println|fmt\.Print\w*)\s*\([^)]*(?:password|passwd|secret|token|api[_-]?key|credit_card|ssn)\b`)

func runSensitiveLogging(f *fileutil.SourceFile, findings map[string]model.Finding) {
	rule := LookupRule("SAST-SENSITIVE")
	if rule == nil {
		return
	}
	for i, line := range f.Lines {
		if sensitiveLogRe.MatchString(line) {
			ln := i + 1
			addHeuristicFinding(findings, f, rule, ln, line, "sensitive value in log output", sensitiveLogRe.String(), model.StatusPotential, false, nil)
		}
	}
}

func runXXEConfig(f *fileutil.SourceFile, findings map[string]model.Finding) {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)resolve_entities\s*=\s*True`),
		regexp.MustCompile(`(?i)libxml_disable_entity_loader\s*\(\s*false\s*\)`),
		regexp.MustCompile(`(?i)external-general-entities["']?\s*,\s*["']?true`),
		regexp.MustCompile(`(?i)setFeature\s*\([^)]*FEATURE_SECURE_PROCESSING[^)]*false`),
	}
	rule := LookupRule("SAST-XXE")
	if rule == nil {
		return
	}
	for i, line := range f.Lines {
		for _, re := range patterns {
			if re.MatchString(line) {
				ln := i + 1
				addHeuristicFinding(findings, f, rule, ln, line, "insecure XML parser option", re.String(), model.StatusPotential, false, nil)
				break
			}
		}
	}
}

func runMassAssignment(f *fileutil.SourceFile, findings map[string]model.Finding) {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`\*\*\s*(?:request\.(?:json|form|values|args)|request\.get_json\s*\(\s*\)|req\.body)`),
		regexp.MustCompile(`(?i)\bnew\s+[A-Z]\w*\s*\(\s*(?:req|request)\.body\s*\)`),
		regexp.MustCompile(`(?i)Object\.assign\s*\(\s*[A-Za-z_$][\w$]*\s*,\s*(?:req|request)\.body`),
		regexp.MustCompile(`\$[A-Za-z_]\w*\s*->\s*(?:fill|update|create)\s*\(\s*\$request->all\s*\(`),
		regexp.MustCompile(`(?i)\.fill\s*\(\s*\$request->all\s*\(`),
		regexp.MustCompile(`(?i)\b[A-Z]\w*\s*\.\s*(?:new|create|update)\s*\(\s*params\s*(?:\[|\.to_unsafe_h)`),
		regexp.MustCompile(`(?i)\b(?:create|update)\w*\s*\(\s*\*\*\s*(?:request|req)`),
	}
	rule := LookupRule("SAST-MASS-ASSIGN")
	if rule == nil {
		return
	}
	for i, line := range f.Lines {
		for _, re := range patterns {
			if re.MatchString(line) {
				ln := i + 1
				addHeuristicFinding(findings, f, rule, ln, line, "request data bound to model", re.String(), model.StatusPotential, false, nil)
				break
			}
		}
	}
}

func runAuthBypass(f *fileutil.SourceFile, findings map[string]model.Finding) {
	privRe := regexp.MustCompile(`(?i)(?:[A-Za-z_]\w*\.)?(?:is_admin|isAdmin|admin|role|privilege|is_staff)\s*=\s*.*(?:request\.|req\.(?:query|body|params)|params\[|\$_(?:GET|POST)|getParameter)`)
	bypassRe := regexp.MustCompile(`(?i)\b(?:is_admin|isAdmin|admin|role|is_staff)\s*=\s*.*(?:request\.|req\.(?:query|body|params)|params\[|\$_(?:GET|POST)|getParameter)`)
	rulePriv := LookupRule("SAST-PRIVESC")
	ruleBypass := LookupRule("SAST-AUTH-BYPASS")
	for i, line := range f.Lines {
		ln := i + 1
		if m := privRe.FindStringSubmatch(line); m != nil {
			// Only assignment targets with a dot are privilege escalation; bare vars are auth bypass.
			before := line[:strings.Index(line, "=")]
			if strings.Contains(before, ".") {
				if rulePriv != nil {
					addHeuristicFinding(findings, f, rulePriv, ln, line, "request-controlled privilege field", privRe.String(), model.StatusPotential, false, nil)
				}
				continue
			}
			if ruleBypass != nil {
				addHeuristicFinding(findings, f, ruleBypass, ln, line, "request-controlled role flag", bypassRe.String(), model.StatusPotential, false, nil)
			}
		} else if m := bypassRe.FindStringSubmatch(line); m != nil {
			if ruleBypass != nil {
				addHeuristicFinding(findings, f, ruleBypass, ln, line, "request-controlled role flag", bypassRe.String(), model.StatusPotential, false, nil)
			}
		}
	}
}

var paymentSourceRe = regexp.MustCompile(`(?i)\b(price|amount|qty|quantity|total|cost|discount)\s*=\s*.*(?:request\.|req\.(?:body|query|params)|params\[|\$_(?:GET|POST)|getParameter)`)
var paymentSinkRe = regexp.MustCompile(`(?i)\b(charge|payment|pay|order|purchase|transfer|withdraw|refund|checkout|total)\w*\s*\(`)

func runPayment(f *fileutil.SourceFile, idx *funcIndex, findings map[string]model.Finding) {
	rule := LookupRule("SAST-PAYMENT")
	if rule == nil {
		return
	}
	ranges := rangesForFile(idx, f)
	for i, line := range f.Lines {
		m := paymentSourceRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		varName := m[1]
		startLn := i + 1
		_, end := rangeContaining(ranges, startLn, len(f.Lines))
		if end > len(f.Lines) || end <= startLn {
			end = len(f.Lines)
		}
		maxScan := startLn + 25
		if maxScan > end {
			maxScan = end
		}
		for j := i + 1; j < maxScan && j < len(f.Lines); j++ {
			l2 := f.Lines[j]
			if !strings.Contains(l2, varName) {
				continue
			}
			if paymentSinkRe.MatchString(l2) || regexp.MustCompile(`(?i)(total|amount|price)\s*(?:\+=|\+|\*|=)`).MatchString(l2) {
				ln := j + 1
				addHeuristicFinding(findings, f, rule, ln, l2, fmt.Sprintf("client-controlled %s from line %d", varName, startLn), paymentSinkRe.String(), model.StatusPotential, false, map[string]any{
					"source_line": startLn,
					"sink_line":   ln,
					"variable":    varName,
				})
				break
			}
		}
	}
}

var raceCheckRe = regexp.MustCompile(`(?i)\bif\b.*\b(?:balance|stock|inventory|credits|quantity)\b`)
var raceUpdateRe = regexp.MustCompile(`(?i)(?:\b(?:balance|stock|inventory|credits)\s*-=|\b(?:balance|stock|inventory|credits)\s*=\s*[^=]|UPDATE\s+\w+\s+SET\s+(?:balance|stock|inventory)|\.save\s*\(|\.update\s*\()`)
var raceGuardRe = regexp.MustCompile(`(?i)(for_update|FOR\s+UPDATE|transaction|\.lock\s*\(|synchronized|atomic\.|mutex|Begin\s*\(|with_for_update|select_for_update)`)

func runRace(f *fileutil.SourceFile, idx *funcIndex, findings map[string]model.Finding) {
	rule := LookupRule("SAST-RACE")
	if rule == nil {
		return
	}
	ranges := rangesForFile(idx, f)
	for _, rg := range ranges {
		start, end := rg[0], rg[1]
		if start < 1 {
			start = 1
		}
		if end > len(f.Lines) {
			end = len(f.Lines)
		}
		body := strings.Join(f.Lines[start-1:end], "\n")
		if raceGuardRe.MatchString(body) {
			continue
		}
		checkLine := 0
		checkVar := ""
		for ln := start; ln <= end; ln++ {
			line := f.Lines[ln-1]
			if raceCheckRe.MatchString(line) {
				checkLine = ln
				if m := regexp.MustCompile(`(?i)(balance|stock|inventory|credits|quantity)`).FindStringSubmatch(line); m != nil {
					checkVar = m[1]
				}
			} else if checkLine > 0 && raceUpdateRe.MatchString(line) && (checkVar == "" || strings.Contains(strings.ToLower(line), strings.ToLower(checkVar))) {
				addHeuristicFinding(findings, f, rule, ln, line, fmt.Sprintf("resource checked at line %d then updated without lock", checkLine), raceUpdateRe.String(), model.StatusNeedsInvestigation, false, map[string]any{
					"source_line": checkLine,
					"sink_line":   ln,
				})
				checkLine = 0
				break
			}
		}
	}
}

var otpCompareRe = regexp.MustCompile(`(?i)\b(?:otp|otp_code|verification_code|code)\b\s*==|==\s*\b(?:otp|otp_code|verification_code)\b`)
var otpGuardRe = regexp.MustCompile(`(?i)(expir|attempt|ttl|rate.?limit|lockout|max_attempt|timingSafe|compare_digest|hmac\.compare)`)

func runOTP(f *fileutil.SourceFile, idx *funcIndex, findings map[string]model.Finding) {
	rule := LookupRule("SAST-OTP")
	if rule == nil {
		return
	}
	ranges := rangesForFile(idx, f)
	for _, rg := range ranges {
		start, end := rg[0], rg[1]
		if start < 1 {
			start = 1
		}
		if end > len(f.Lines) {
			end = len(f.Lines)
		}
		body := strings.Join(f.Lines[start-1:end], "\n")
		if otpGuardRe.MatchString(body) {
			continue
		}
		for ln := start; ln <= end; ln++ {
			line := f.Lines[ln-1]
			if otpCompareRe.MatchString(line) {
				addHeuristicFinding(findings, f, rule, ln, line, "plain OTP comparison without expiry or attempt limit", otpCompareRe.String(), model.StatusNeedsInvestigation, false, nil)
				break
			}
		}
	}
}

func rangesForFile(idx *funcIndex, f *fileutil.SourceFile) [][2]int {
	var out [][2]int
	for _, fn := range idx.byFile[f.RelPath] {
		if fn.EndLine > fn.StartLine {
			out = append(out, [2]int{fn.StartLine, fn.EndLine})
		}
	}
	if len(out) == 0 {
		out = append(out, [2]int{1, len(f.Lines)})
	}
	return out
}

func rangeContaining(ranges [][2]int, line, total int) (int, int) {
	for _, r := range ranges {
		if line >= r[0] && line <= r[1] {
			return r[0], r[1]
		}
	}
	return 1, total
}

// ---------- route heuristics ----------

var pyRouteRe = regexp.MustCompile(`^\s*@([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\.(route|get|post|put|delete|patch)\s*\(\s*["']([^"']+)["']`)
var pyDefLineRe = regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`)
var jsRouteRe = regexp.MustCompile(`\b(?:app|router|server)\s*\.\s*(get|post|put|delete|patch|all)\s*\(\s*["']([^"']+)["']\s*,\s*(.*)$`)
var javaMappingRe = regexp.MustCompile(`^\s*@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?["']([^"']+)["']`)
var goRouteRe = regexp.MustCompile(`\b(?:http|mux)\.HandleFunc\s*\(\s*["']([^"']+)["']\s*,\s*([^)]+)\)|\b(?:router|r|mux)\.(GET|POST|PUT|DELETE|PATCH)\s*\(\s*["']([^"']+)["']\s*,\s*([^)]+)\)`)
var phpRouteRe = regexp.MustCompile(`Route\s*::\s*(get|post|put|delete|patch|any)\s*\(\s*["']([^"']+)["']\s*,\s*(.*)$`)

func runRouteHeuristics(f *fileutil.SourceFile, idx *funcIndex, findings map[string]model.Finding) {
	var routes []routeInfo
	switch f.Lang {
	case "python":
		routes = extractPythonRoutes(f, idx)
	case "javascript":
		routes = extractJSRoutes(f, idx)
	case "java":
		routes = extractJavaRoutes(f, idx)
	case "go":
		routes = extractGoRoutes(f, idx)
	case "php":
		routes = extractPHPRoutes(f, idx)
	}
	for _, r := range routes {
		body := ""
		if r.BodyStart >= 1 && r.BodyEnd >= r.BodyStart && r.BodyEnd <= len(f.Lines) {
			body = strings.Join(f.Lines[r.BodyStart-1:r.BodyEnd], "\n")
		}
		routeLine := f.Lines[r.Line-1]
		auth := r.Auth || authWordsRe.MatchString(routeLine) || authWordsRe.MatchString(body)
		pathLower := strings.ToLower(r.Path)
		if !auth && isSensitiveRoute(pathLower, body) {
			rule := LookupRule("SAST-MISSING-AUTH")
			if rule != nil {
				addHeuristicFinding(findings, f, rule, r.Line, routeLine,
					fmt.Sprintf("route %s %s", strings.ToUpper(r.Method), r.Path),
					regexp.QuoteMeta(r.Path), model.StatusNeedsInvestigation, false, map[string]any{
						"route":         r.Path,
						"method":        strings.ToUpper(r.Method),
						"handler":       r.Handler,
						"handler_start": r.BodyStart,
						"handler_end":   r.BodyEnd,
						"route_line":    r.Line,
						"verify_pattern": regexp.QuoteMeta(r.Path),
					})
			}
		}
		// IDOR analysis runs on any handler that takes an id.
		hasID := regexp.MustCompile(`(?i)(?::|[{<])(?:id|[\w]*_id|[\w]*Id)(?:[}>]|$|[^a-z])`).MatchString(r.Path) ||
			regexp.MustCompile(`(?i)(?:request\.(?:args|form|json)|req\.(?:query|params|body)|params\[|@PathVariable|getParameter)[^\n]{0,80}\bid\b`).MatchString(body)
		if hasID && body != "" {
			scanIDOR(f, findings, r, body)
		}
	}
}

func isSensitiveRoute(pathLower, body string) bool {
	for _, pub := range []string{"login", "register", "signup", "signin", "health", "metrics", "static", "public", "favicon"} {
		if strings.Contains(pathLower, pub) {
			return false
		}
	}
	if regexp.MustCompile(`(admin|payment|order|delete|user|account|transfer|refund|withdraw|invoice|billing|profile|settings)`).MatchString(pathLower) {
		return true
	}
	return regexp.MustCompile(`(?i)(select\s+|insert\s+|update\s+|delete\s+|\.query\s*\(|\.execute\s*\(|\.filter|\.find|order|payment|charge|refund|withdraw|transfer|admin)`).MatchString(body)
}

var idorPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"sql_where_id", regexp.MustCompile(`(?i)WHERE\s+id\s*=\s*[?%$:]`)},
	{"findById", regexp.MustCompile(`\.\s*findById\s*\(`)},
	{"findOne", regexp.MustCompile(`\.\s*findOne\s*\(\s*\{[^}]*_?id`)},
	{"get_object_or_404", regexp.MustCompile(`\bget_object_or_404\s*\(`)},
	{"query_get", regexp.MustCompile(`\.\s*query\s*\.\s*get\s*\(`)},
	{"objects_get", regexp.MustCompile(`\.\s*objects\s*\.\s*get\s*\(`)},
	{"get_id", regexp.MustCompile(`\.\s*get\s*\(\s*id\s*=`)},
	{"filter_by_id", regexp.MustCompile(`\.\s*filter_by\s*\(\s*id\s*=`)},
	{"where_id", regexp.MustCompile(`\.\s*where\s*\(\s*["']?id\s*=`)},
	{"params_get", regexp.MustCompile(`\.\s*find\s*\(\s*params\[`)},
	{"repository", regexp.MustCompile(`\.\s*findById\s*\(|\.\s*getById\s*\(`)},
}

var ownershipRe = regexp.MustCompile(`(?i)(user_id|tenant_id|owner_id|account_id|org_id|organization_id|current_user|currentUser|req\.user|request\.user|securityContext|@AuthenticationPrincipal|ownerId|userId)`)

func scanIDOR(f *fileutil.SourceFile, findings map[string]model.Finding, r routeInfo, body string) {
	rule := LookupRule("SAST-IDOR")
	if rule == nil {
		return
	}
	bodyLines := strings.Split(body, "\n")
	for i, line := range bodyLines {
		for _, p := range idorPatterns {
			if !p.re.MatchString(line) {
				continue
			}
			ln := r.BodyStart + i
			if ln < 1 || ln > len(f.Lines) {
				continue
			}
			near := line
			for j := i - 2; j <= i+2; j++ {
				if j >= 0 && j < len(bodyLines) {
					near += " " + bodyLines[j]
				}
			}
			if ownershipRe.MatchString(near) {
				continue
			}
			addHeuristicFinding(findings, f, rule, ln, f.Lines[ln-1],
				fmt.Sprintf("route %s %s fetch by id without ownership scope", strings.ToUpper(r.Method), r.Path),
				p.re.String(), model.StatusNeedsInvestigation, false, map[string]any{
					"route":          r.Path,
					"method":         strings.ToUpper(r.Method),
					"handler":        r.Handler,
					"verify_pattern": p.re.String(),
					"route_line":     r.Line,
					"pattern_name":   p.name,
				})
			break
		}
	}
}

func extractPythonRoutes(f *fileutil.SourceFile, idx *funcIndex) []routeInfo {
	var out []routeInfo
	for i, line := range f.Lines {
		m := pyRouteRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		routeLn := i + 1
		// Find next def line and collect decorator lines.
		defIdx := -1
		auth := false
		for j := i + 1; j < len(f.Lines) && j <= i+12; j++ {
			t := strings.TrimSpace(f.Lines[j])
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if strings.HasPrefix(t, "@") {
				if authWordsRe.MatchString(t) {
					auth = true
				}
				continue
			}
			if mdef := pyDefLineRe.FindStringSubmatch(f.Lines[j]); mdef != nil {
				defIdx = j
				if authWordsRe.MatchString(t) {
					auth = true
				}
				handler := mdef[1]
				start, end := routeLn, len(f.Lines)
				for _, fn := range idx.byName[handler] {
					if fn.File == f.RelPath && fn.StartLine == j+1 {
						start, end = fn.StartLine, fn.EndLine
						break
					}
				}
				out = append(out, routeInfo{
					File: f.RelPath, Line: routeLn, Method: m[2], Path: m[3], Auth: auth,
					Handler: handler, BodyStart: start, BodyEnd: end,
				})
				break
			}
			break
		}
		_ = defIdx
		// Check decorators above route line too.
		for j := i - 1; j >= 0 && strings.HasPrefix(strings.TrimSpace(f.Lines[j]), "@"); j-- {
			if authWordsRe.MatchString(f.Lines[j]) {
				if len(out) > 0 && out[len(out)-1].Line == routeLn {
					out[len(out)-1].Auth = true
				}
			}
		}
	}
	return out
}

func extractJSRoutes(f *fileutil.SourceFile, idx *funcIndex) []routeInfo {
	var out []routeInfo
	for i, line := range f.Lines {
		m := jsRouteRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		routeLn := i + 1
		method := m[1]
		path := m[2]
		rest := m[3]
		auth := authWordsRe.MatchString(rest)
		handler := ""
		start, end := routeLn, len(f.Lines)
		if strings.Contains(rest, "=>") || strings.Contains(rest, "function") {
			if idx := strings.Index(rest, "function"); idx >= 0 {
				if mm := regexp.MustCompile(`function\s+([A-Za-z_$][\w$]*)`).FindStringSubmatch(rest); mm != nil {
					handler = mm[1]
				}
			}
			if strings.Contains(line, "{") {
				start, end = routeLn, findBraceEnd(f.Lines, i)
			}
		} else {
			// Handler name is last identifier before closing paren.
			parts := splitTopLevel(strings.TrimRight(rest, ");"), ',')
			for j := len(parts) - 1; j >= 0; j-- {
				p := strings.TrimSpace(parts[j])
				if regexp.MustCompile(`^[A-Za-z_$][\w$]*$`).MatchString(p) {
					handler = p
					break
				}
			}
			if handler != "" {
				for _, fn := range idx.byName[handler] {
					if fn.File == f.RelPath {
						start, end = fn.StartLine, fn.EndLine
						break
					}
				}
			}
		}
		out = append(out, routeInfo{File: f.RelPath, Line: routeLn, Method: method, Path: path, Auth: auth, Handler: handler, BodyStart: start, BodyEnd: end})
	}
	return out
}

func extractJavaRoutes(f *fileutil.SourceFile, idx *funcIndex) []routeInfo {
	var out []routeInfo
	for i, line := range f.Lines {
		m := javaMappingRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		routeLn := i + 1
		method := strings.ToUpper(m[1])
		path := m[2]
		auth := false
		handler := ""
		start, end := routeLn, len(f.Lines)
		for j := i + 1; j < len(f.Lines) && j <= i+8; j++ {
			t := strings.TrimSpace(f.Lines[j])
			if strings.HasPrefix(t, "@") {
				if authWordsRe.MatchString(t) {
					auth = true
				}
				continue
			}
			if t == "" || strings.HasPrefix(t, "//") {
				continue
			}
			if mm := regexp.MustCompile(`([A-Za-z_]\w*)\s*\([^)]*\)\s*(?:throws [^{]+)?\{`).FindStringSubmatch(t); mm != nil {
				handler = mm[1]
				start, end = j+1, findBraceEnd(f.Lines, j)
				break
			}
			break
		}
		for j := i - 1; j >= 0 && strings.HasPrefix(strings.TrimSpace(f.Lines[j]), "@"); j-- {
			if authWordsRe.MatchString(f.Lines[j]) {
				auth = true
			}
		}
		out = append(out, routeInfo{File: f.RelPath, Line: routeLn, Method: method, Path: path, Auth: auth, Handler: handler, BodyStart: start, BodyEnd: end})
	}
	return out
}

func extractGoRoutes(f *fileutil.SourceFile, idx *funcIndex) []routeInfo {
	var out []routeInfo
	for i, line := range f.Lines {
		m := goRouteRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		routeLn := i + 1
		method, path, handlerRaw := "", "", ""
		if m[1] != "" {
			method, path, handlerRaw = "GET", m[1], m[2]
		} else {
			method, path, handlerRaw = m[3], m[4], m[5]
		}
		if method == "" {
			method = "GET"
		}
		handler := firstIdentifier(strings.TrimSpace(handlerRaw))
		auth := authWordsRe.MatchString(handlerRaw)
		start, end := routeLn, routeLn
		for _, fn := range idx.byName[handler] {
			if fn.File == f.RelPath {
				start, end = fn.StartLine, fn.EndLine
				break
			}
		}
		out = append(out, routeInfo{File: f.RelPath, Line: routeLn, Method: method, Path: path, Auth: auth, Handler: handler, BodyStart: start, BodyEnd: end})
	}
	return out
}

func extractPHPRoutes(f *fileutil.SourceFile, idx *funcIndex) []routeInfo {
	var out []routeInfo
	for i, line := range f.Lines {
		m := phpRouteRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		routeLn := i + 1
		auth := authWordsRe.MatchString(line)
		handler := ""
		if mm := regexp.MustCompile(`([A-Za-z_]\w*)@([A-Za-z_]\w*)`).FindStringSubmatch(m[3]); mm != nil {
			handler = mm[2]
		}
		start, end := routeLn, len(f.Lines)
		for _, fn := range idx.byName[handler] {
			if fn.File == f.RelPath {
				start, end = fn.StartLine, fn.EndLine
				break
			}
		}
		out = append(out, routeInfo{File: f.RelPath, Line: routeLn, Method: m[1], Path: m[2], Auth: auth, Handler: handler, BodyStart: start, BodyEnd: end})
	}
	return out
}
