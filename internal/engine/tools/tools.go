package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"vulnera/internal/engine/secrets"
	"vulnera/internal/model"
)

type Options struct {
	Timeout     time.Duration
	MaxFindings int
	// TargetURL is the live web target for HTTP pass-through tools such as ZAP.
	TargetURL string
}

type Adapter struct {
	Name        string
	Kind        string
	Binary      string
	VersionArgs []string
	BuildArgs   func(target string) []string
	Parse       func(data []byte, target string) ([]model.Finding, []string)
}

func (a Adapter) Available() bool {
	_, err := exec.LookPath(a.Binary)
	return err == nil
}

func (a Adapter) Status() model.ToolStatus {
	st := model.ToolStatus{Name: a.Name, Kind: a.Kind}
	path, err := exec.LookPath(a.Binary)
	if err != nil {
		st.Note = "not found on PATH"
		return st
	}
	st.Installed = true
	st.Path = path
	st.Version = detectVersion(path, a.VersionArgs)
	return st
}

func detectVersion(path string, args []string) string {
	if len(args) == 0 {
		args = []string{"--version"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return "unknown"
	}
	line := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	if len(line) > 120 {
		line = line[:120]
	}
	if line == "" {
		line = "unknown"
	}
	return line
}

func DefaultAdapters() []Adapter {
	return []Adapter{
		{
			Name: "semgrep", Kind: "sast", Binary: "semgrep", VersionArgs: []string{"--version"},
			BuildArgs: func(target string) []string {
				return []string{"scan", "--json", "--quiet", "--config", "auto", target}
			},
			Parse: parseSemgrep,
		},
		{
			Name: "gitleaks", Kind: "secrets", Binary: "gitleaks", VersionArgs: []string{"version"},
			BuildArgs: func(target string) []string {
				return []string{"detect", "--source", target, "--no-git", "--report-format", "json", "--report-path", "-"}
			},
			Parse: parseGitleaks,
		},
		{
			Name: "trivy", Kind: "sca", Binary: "trivy", VersionArgs: []string{"--version"},
			BuildArgs: func(target string) []string {
				args := []string{"fs", "--quiet", "--format", "json", "--scanners", "vuln"}
				if dir, ok := trivyCacheDir(); ok {
					args = append(args, "--cache-dir", dir, "--skip-db-update", "--skip-java-db-update", "--offline-scan")
				}
				return append(args, target)
			},
			Parse: parseTrivy,
		},
		{
			Name: "checkov", Kind: "iac", Binary: "checkov", VersionArgs: []string{"--version"},
			BuildArgs: func(target string) []string {
				return []string{"-d", target, "--output", "json", "--quiet", "--compact"}
			},
			Parse: parseCheckov,
		},
		{
			Name: "osv-scanner", Kind: "sca", Binary: "osv-scanner", VersionArgs: []string{"--version"},
			BuildArgs: func(target string) []string {
				return []string{"scan", "source", "--format", "json", "-r", target}
			},
			Parse: parseOSVScanner,
		},
		{
			Name: "zap-cli", Kind: "dast", Binary: "zap-cli", VersionArgs: []string{"--version"},
			BuildArgs: func(target string) []string {
				return []string{"quick-scan", "--spider", "-r", target}
			},
			Parse: parseZAP,
		},
	}
}

var (
	detectMu      sync.Mutex
	detectCache   []model.ToolStatus
	detectCacheAt time.Time
)

// Detect reports installation status for every supported external tool.
// Status checks spawn each binary to read its version, so results are cached
// briefly and probed concurrently to keep API pages fast.
func Detect() []model.ToolStatus {
	detectMu.Lock()
	defer detectMu.Unlock()
	if detectCache != nil && time.Since(detectCacheAt) < 60*time.Second {
		out := make([]model.ToolStatus, len(detectCache))
		copy(out, detectCache)
		return out
	}
	adapters := DefaultAdapters()
	out := make([]model.ToolStatus, len(adapters))
	var wg sync.WaitGroup
	for i, a := range adapters {
		wg.Add(1)
		go func(i int, a Adapter) {
			defer wg.Done()
			out[i] = a.Status()
		}(i, a)
	}
	wg.Wait()
	detectCache = make([]model.ToolStatus, len(out))
	copy(detectCache, out)
	detectCacheAt = time.Now()
	return out
}

// RunAll runs the named adapters (or all available ones when names is empty).
// Missing tools and tool failures are returned as warnings, never errors.
func RunAll(ctx context.Context, target string, names []string, opts Options) ([]model.Finding, []model.ToolStatus, []string) {
	adapters := DefaultAdapters()
	want := map[string]bool{}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" {
			want[n] = true
		}
	}
	var findings []model.Finding
	var statuses []model.ToolStatus
	var warnings []string
	found := map[string]bool{}
	nativeZapRan := false
	zapWanted := len(want) == 0 || want["zap"] || want["zap-cli"]
	if zapWanted {
		zurl := strings.TrimSpace(opts.TargetURL)
		if zurl == "" && (strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://")) {
			zurl = target
		}
		if zurl != "" && ZapReachable() {
			zf, zw := RunZapAPI(ctx, zurl, opts)
			findings = append(findings, zf...)
			warnings = append(warnings, zw...)
			statuses = append(statuses, model.ToolStatus{Name: "zap", Kind: "dast", Installed: true})
			found["zap"] = true
			found["zap-cli"] = true
			nativeZapRan = true
		} else if want["zap"] || want["zap-cli"] {
			warnings = append(warnings, fmt.Sprintf("tool zap: daemon not reachable at %s; start ZAP daemon or set ZAP_API_URL", zapBaseURL()))
		}
	}
	for _, a := range adapters {
		if nativeZapRan && strings.EqualFold(a.Name, "zap-cli") {
			continue
		}
		if len(want) > 0 && !want[strings.ToLower(a.Name)] {
			continue
		}
		st := a.Status()
		statuses = append(statuses, st)
		if !st.Installed {
			if len(want) > 0 {
				warnings = append(warnings, fmt.Sprintf("tool %s: not installed on PATH", a.Name))
			}
			continue
		}
		found[strings.ToLower(a.Name)] = true
		f, w := runOne(ctx, a, target, opts)
		findings = append(findings, f...)
		warnings = append(warnings, w...)
	}
	for n := range want {
		if !found[n] {
			known := false
			for _, a := range adapters {
				if strings.ToLower(a.Name) == n {
					known = true
					break
				}
			}
			if !known {
				warnings = append(warnings, fmt.Sprintf("tool %s: unsupported adapter", n))
			}
		}
	}
	if opts.MaxFindings > 0 && len(findings) > opts.MaxFindings {
		findings = findings[:opts.MaxFindings]
	}
	return findings, statuses, warnings
}

// Run executes one adapter by name. Missing tools return a warning and no
// findings.
func Run(ctx context.Context, name, target string, opts Options) ([]model.Finding, []string) {
	for _, a := range DefaultAdapters() {
		if strings.EqualFold(a.Name, name) {
			if !a.Available() {
				return nil, []string{fmt.Sprintf("tool %s: not installed on PATH", a.Name)}
			}
			return runOne(ctx, a, target, opts)
		}
	}
	return nil, []string{fmt.Sprintf("tool %s: unsupported adapter", name)}
}

func runOne(ctx context.Context, a Adapter, target string, opts Options) ([]model.Finding, []string) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := a.BuildArgs(target)
	cmd := exec.CommandContext(runCtx, a.Binary, args...)
	cmd.Dir = targetDir(target)
	// Disable color and progress UI so stdout stays valid JSON.
	cmd.Env = append(os.Environ(), "NO_COLOR=1", "TERM=dumb", "CLICOLOR=0", "FORCE_COLOR=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		if runCtx.Err() == context.DeadlineExceeded {
			return nil, []string{fmt.Sprintf("tool %s: timed out after %s", a.Name, timeout)}
		}
		// Some scanners exit non-zero when findings are present but still emit valid JSON.
		if len(strings.TrimSpace(string(out))) == 0 {
			return nil, []string{fmt.Sprintf("tool %s: %v", a.Name, err)}
		}
	}
	findings, warnings := a.Parse(out, target)
	for i := range findings {
		normalizeToolFinding(&findings[i], a)
	}
	if err != nil && len(findings) == 0 {
		warnings = append(warnings, fmt.Sprintf("tool %s: %v", a.Name, err))
	}
	return findings, warnings
}

func targetDir(target string) string {
	if target == "" {
		return "."
	}
	if strings.Contains(target, "://") {
		return "."
	}
	if info, err := filepath.Abs(target); err == nil {
		return info
	}
	return "."
}

func normalizeToolFinding(f *model.Finding, a Adapter) {
	f.Engine = model.EngineTool
	if f.Metadata == nil {
		f.Metadata = map[string]any{}
	}
	f.Metadata["tool"] = a.Name
	f.Metadata["tool_kind"] = a.Kind
	if f.RuleID == "" {
		f.RuleID = "TOOL-" + strings.ToUpper(a.Name)
	}
	if f.Category == "" {
		f.Category = a.Kind
	}
	if f.Title == "" {
		f.Title = f.RuleID + " reported by " + a.Name
	}
	if f.Severity == "" || !model.ValidSeverity(f.Severity) {
		f.Severity = model.SeverityMedium
	}
	if f.Status == "" {
		f.Status = model.StatusPotential
	}
	if f.Confidence == 0 {
		f.Confidence = 65
	}
	if f.Fingerprint == "" {
		f.Fingerprint = model.ComputeFingerprint(f.Engine, f.RuleID, f.Location.File, f.Source, f.Sink)
	}
	if f.FirstSeen.IsZero() {
		f.FirstSeen = model.Now()
		f.LastSeen = f.FirstSeen
	}
}

func normalizeSeverity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "critical", "crit":
		return model.SeverityCritical
	case "high", "error", "blocker":
		return model.SeverityHigh
	case "medium", "moderate", "warning", "warn":
		return model.SeverityMedium
	case "low", "note", "info", "informational":
		return model.SeverityLow
	case "unknown":
		return model.SeverityMedium
	}
	return model.SeverityMedium
}

var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

func stripJSONPreamble(data []byte) []byte {
	s := ansiEscape.ReplaceAllString(string(data), "")
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	// Some wrappers print logs before the JSON document. Find the first { or [.
	for i := 0; i < len(s); i++ {
		if s[i] == '{' || s[i] == '[' {
			// Only skip if prefix looks like log text with a newline.
			if i > 0 && !strings.ContainsAny(s[:i], "\n") {
				break
			}
			return []byte(s[i:])
		}
	}
	return []byte(s)
}

func uniqueRuleID(parts ...string) string {
	seen := map[string]bool{}
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		l := strings.ToLower(p)
		if seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, p)
	}
	return strings.Join(out, "-")
}

var nonSlugRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func slug(s string) string {
	s = nonSlugRe.ReplaceAllString(strings.TrimSpace(s), "-")
	s = strings.Trim(s, "-")
	if s == "" {
		return "rule"
	}
	return s
}

// ---------- semgrep ----------

type semgrepOutput struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line   int `json:"line"`
			Column int `json:"col"`
		} `json:"start"`
		End struct {
			Line int `json:"line"`
		} `json:"end"`
		Extra struct {
			Message  string         `json:"message"`
			Severity string         `json:"severity"`
			Lines    string         `json:"lines"`
			Metadata map[string]any `json:"metadata"`
		} `json:"extra"`
	} `json:"results"`
}

func parseSemgrep(data []byte, target string) ([]model.Finding, []string) {
	data = stripJSONPreamble(data)
	trim := strings.TrimSpace(string(data))
	if trim == "" {
		return nil, []string{"tool semgrep: empty output"}
	}
	var out semgrepOutput
	if err := json.Unmarshal([]byte(trim), &out); err != nil {
		// Some versions return {"results":[...],"errors":[...]} with trailing log lines.
		if idx := strings.LastIndex(trim, "}"); idx > 0 {
			if err2 := json.Unmarshal([]byte(trim[:idx+1]), &out); err2 != nil {
				return nil, []string{"tool semgrep: invalid JSON output"}
			}
		} else {
			return nil, []string{"tool semgrep: invalid JSON output"}
		}
	}
	var findings []model.Finding
	for _, r := range out.Results {
		cat := "sast"
		if md := r.Extra.Metadata; md != nil {
			if c, ok := md["category"].(string); ok && c != "" {
				cat = strings.ToLower(strings.ReplaceAll(c, " ", "_"))
			}
		}
		ruleSlug := semgrepCategory(r.CheckID, cat)
		if ruleSlug != "" {
			cat = ruleSlug
		}
		msg := r.Extra.Message
		if msg == "" {
			msg = r.CheckID
		}
		f := model.Finding{
			RuleID:      "TOOL-SEMGREP-" + slug(r.CheckID),
			Category:    cat,
			Title:       msg,
			Severity:    normalizeSeverity(r.Extra.Severity),
			Status:      model.StatusPotential,
			Location:    model.Location{File: relPath(target, r.Path), Line: r.Start.Line, EndLine: r.End.Line, Column: r.Start.Column},
			Code:        strings.TrimRight(r.Extra.Lines, "\n"),
			Source:      "semgrep",
			Sink:        r.CheckID,
			Description: msg,
			Evidence:    []model.Evidence{{Kind: "tool_output", Label: "semgrep result", Content: fmt.Sprintf("check_id: %s\nseverity: %s\nmessage: %s", r.CheckID, r.Extra.Severity, msg), File: relPath(target, r.Path), Line: r.Start.Line}},
			Metadata:    map[string]any{"tool_rule": r.CheckID, "tool_raw_severity": r.Extra.Severity},
		}
		findings = append(findings, f)
	}
	return findings, nil
}

func semgrepCategory(checkID, fallback string) string {
	l := strings.ToLower(checkID)
	switch {
	case strings.Contains(l, "sqli") || strings.Contains(l, "sql-injection") || strings.Contains(l, "sql_injection"):
		return "sql_injection"
	case strings.Contains(l, "xss"):
		return "xss"
	case strings.Contains(l, "ssrf"):
		return "ssrf"
	case strings.Contains(l, "command") || strings.Contains(l, "cmd"):
		return "command_injection"
	case strings.Contains(l, "path-traversal") || strings.Contains(l, "path_traversal"):
		return "path_traversal"
	case strings.Contains(l, "secret") || strings.Contains(l, "credential"):
		return "hardcoded_secret"
	case strings.Contains(l, "jwt"):
		return "insecure_jwt"
	case strings.Contains(l, "redirect"):
		return "open_redirect"
	case strings.Contains(l, "deserial"):
		return "insecure_deserialization"
	case strings.Contains(l, "redirect"):
		return "open_redirect"
	}
	if fallback != "" {
		return fallback
	}
	return "sast"
}

func relPath(target, p string) string {
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) {
		if abs, err := filepath.Abs(target); err == nil {
			if rel, err := filepath.Rel(abs, p); err == nil && !strings.HasPrefix(rel, "..") {
				return filepath.ToSlash(rel)
			}
		}
		return filepath.ToSlash(p)
	}
	return filepath.ToSlash(p)
}

// ---------- gitleaks ----------

func parseGitleaks(data []byte, target string) ([]model.Finding, []string) {
	data = stripJSONPreamble(data)
	trim := strings.TrimSpace(string(data))
	if trim == "" {
		return nil, nil
	}
	var rows []struct {
		RuleID      string `json:"RuleID"`
		Description string `json:"Description"`
		File        string `json:"File"`
		StartLine   int    `json:"StartLine"`
		EndLine     int    `json:"EndLine"`
		Secret      string `json:"Secret"`
		Match       string `json:"Match"`
		Author      string `json:"Author"`
		Commit      string `json:"Commit"`
	}
	if err := json.Unmarshal([]byte(trim), &rows); err != nil {
		var wrapper struct {
			Findings []json.RawMessage `json:"findings"`
		}
		if err2 := json.Unmarshal([]byte(trim), &wrapper); err2 != nil || len(wrapper.Findings) == 0 {
			return nil, []string{"tool gitleaks: invalid JSON output"}
		}
	}
	var findings []model.Finding
	for _, r := range rows {
		redacted := secrets.RedactValue(r.Secret, nil)
		if r.Secret == "" {
			redacted = "****"
		}
		msg := r.Description
		if msg == "" {
			msg = "Secret detected by gitleaks"
		}
		code := r.Match
		if r.Match != "" {
			code = secrets.RedactText(r.Match)
		}
		f := model.Finding{
			RuleID:      "TOOL-GITLEAKS-" + slug(r.RuleID),
			Category:    "hardcoded_secret",
			Title:       msg,
			Severity:    model.SeverityHigh,
			Status:      model.StatusPotential,
			Location:    model.Location{File: relPath(target, r.File), Line: r.StartLine, EndLine: r.EndLine},
			Code:        code,
			Source:      "gitleaks",
			Sink:        r.RuleID,
			Description: msg,
			Remediation: "Revoke and rotate the credential, remove it from history, and load it from an environment variable or secret manager.",
			Evidence:    []model.Evidence{{Kind: "tool_output", Label: "gitleaks result", Content: fmt.Sprintf("rule: %s\nredacted value: %s", r.RuleID, redacted), File: relPath(target, r.File), Line: r.StartLine, Redacted: true}},
			Metadata:    map[string]any{"tool_rule": r.RuleID, "redacted_value": redacted, "commit": r.Commit, "author": r.Author},
		}
		findings = append(findings, f)
	}
	return findings, nil
}

// ---------- trivy ----------

type trivyOutput struct {
	Results []struct {
		Target          string `json:"Target"`
		Type            string `json:"Type"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Title            string `json:"Title"`
			Description      string `json:"Description"`
			Severity         string `json:"Severity"`
			PrimaryURL       string `json:"PrimaryURL"`
			PkgIdentifier    struct {
				PURL string `json:"PURL"`
			} `json:"PkgIdentifier"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

func parseTrivy(data []byte, target string) ([]model.Finding, []string) {
	trim := strings.TrimSpace(string(stripJSONPreamble(data)))
	if trim == "" {
		return nil, nil
	}
	var out trivyOutput
	if err := json.Unmarshal([]byte(trim), &out); err != nil {
		return nil, []string{"tool trivy: invalid JSON output"}
	}
	var findings []model.Finding
	for _, res := range out.Results {
		for _, v := range res.Vulnerabilities {
			title := v.Title
			if title == "" {
				title = fmt.Sprintf("Vulnerable dependency %s %s (%s)", v.PkgName, v.InstalledVersion, v.VulnerabilityID)
			}
			eco := ecosystemFromType(res.Type)
			pkg := &model.PackageRef{
				Ecosystem: eco, Name: v.PkgName, Version: v.InstalledVersion,
				FixedVersion: v.FixedVersion, Manifest: relPath(target, res.Target),
				AdvisoryIDs: []string{v.VulnerabilityID},
			}
			f := model.Finding{
				RuleID:      "TOOL-TRIVY-" + slug(v.VulnerabilityID),
				Category:    "vulnerable_dependency",
				Title:       title,
				Severity:    normalizeSeverity(v.Severity),
				Status:      model.StatusPotential,
				Location:    model.Location{File: relPath(target, res.Target)},
				Source:      v.PkgName + "@" + v.InstalledVersion,
				Sink:        v.VulnerabilityID,
				Description: firstNonEmpty(v.Description, v.Title, "Known vulnerable dependency reported by trivy"),
				Remediation: fmt.Sprintf("Upgrade %s from %s to %s.", v.PkgName, v.InstalledVersion, firstNonEmpty(v.FixedVersion, "a fixed version")),
				References:  nonEmptySlice(v.PrimaryURL),
				Package:     pkg,
				Evidence:    []model.Evidence{{Kind: "advisory", Label: "trivy advisory", Content: fmt.Sprintf("id: %s\npackage: %s@%s\nfixed: %s\nseverity: %s", v.VulnerabilityID, v.PkgName, v.InstalledVersion, v.FixedVersion, v.Severity), File: relPath(target, res.Target)}},
				Metadata: map[string]any{
					"ecosystem": eco, "package": v.PkgName, "version": v.InstalledVersion,
					"fixed_version": v.FixedVersion, "advisory_ids": []string{v.VulnerabilityID},
					"tool_rule": v.VulnerabilityID, "purl": v.PkgIdentifier.PURL,
				},
			}
			findings = append(findings, f)
		}
	}
	return findings, nil
}

func ecosystemFromType(t string) string {
	l := strings.ToLower(t)
	switch {
	case strings.Contains(l, "pip") || strings.Contains(l, "python") || strings.Contains(l, "poetry"):
		return "PyPI"
	case strings.Contains(l, "npm") || strings.Contains(l, "yarn") || strings.Contains(l, "node"):
		return "npm"
	case strings.Contains(l, "gomod") || strings.Contains(l, "go"):
		return "Go"
	case strings.Contains(l, "maven") || strings.Contains(l, "jar") || strings.Contains(l, "pom"):
		return "Maven"
	case strings.Contains(l, "gem"):
		return "RubyGems"
	case strings.Contains(l, "cargo") || strings.Contains(l, "rust"):
		return "crates.io"
	case strings.Contains(l, "composer"):
		return "Packagist"
	}
	return t
}

// ---------- checkov ----------

type checkovCheck struct {
	CheckID     string         `json:"check_id"`
	CheckName   string         `json:"check_name"`
	CheckResult map[string]any `json:"check_result"`
	File        string         `json:"file_path"`
	FileName    string         `json:"file_name"`
	CodeBlock   [][]any        `json:"code_block"`
	Guideline   string         `json:"guideline"`
	Severity    string         `json:"severity"`
	Resource    string         `json:"resource"`
	Evaluations map[string]any `json:"evaluations"`
}

type checkovReport struct {
	CheckType string `json:"check_type"`
	Results   struct {
		FailedChecks []checkovCheck `json:"failed_checks"`
	} `json:"results"`
}

func parseCheckov(data []byte, target string) ([]model.Finding, []string) {
	trim := strings.TrimSpace(string(stripJSONPreamble(data)))
	if trim == "" {
		return nil, nil
	}
	var reports []checkovReport
	if err := json.Unmarshal([]byte(trim), &reports); err != nil {
		var single checkovReport
		if err2 := json.Unmarshal([]byte(trim), &single); err2 != nil {
			if m := map[string]checkovReport{}; json.Unmarshal([]byte(trim), &m) == nil && len(m) > 0 {
				for _, r := range m {
					reports = append(reports, r)
				}
			} else {
				return nil, []string{"tool checkov: invalid JSON output"}
			}
		} else {
			reports = append(reports, single)
		}
	}
	var findings []model.Finding
	for _, rep := range reports {
		for _, r := range rep.Results.FailedChecks {
			line := firstCodeLine(r.CodeBlock)
			if line == 0 {
				line = 1
			}
			sev := normalizeSeverity(r.Severity)
			if sev == model.SeverityMedium && r.Severity == "" {
				sev = model.SeverityMedium
			}
			file := r.File
			if file == "" {
				file = r.FileName
			}
			title := r.CheckName
			if title == "" {
				title = r.CheckID
			}
			f := model.Finding{
				RuleID:      "TOOL-CHECKOV-" + slug(r.CheckID),
				Category:    "iac_" + strings.ToLower(firstNonEmpty(rep.CheckType, "config")),
				Title:       title,
				Severity:    sev,
				Status:      model.StatusPotential,
				Location:    model.Location{File: relPath(target, file), Line: line},
				Source:      "checkov",
				Sink:        r.CheckID,
				Description: title,
				Remediation: firstNonEmpty(r.Guideline, "Apply the infrastructure configuration fix recommended by the check."),
				References:  nonEmptySlice(r.Guideline),
				Evidence:    []model.Evidence{{Kind: "config", Label: "checkov result", Content: fmt.Sprintf("check: %s\nresource: %s\nresult: %v", r.CheckID, r.Resource, r.CheckResult), File: relPath(target, file), Line: line}},
				Metadata:    map[string]any{"tool_rule": r.CheckID, "check_type": rep.CheckType, "resource": r.Resource},
			}
			findings = append(findings, f)
		}
	}
	return findings, nil
}

func firstCodeLine(cb [][]any) int {
	for _, row := range cb {
		if len(row) > 0 {
			switch n := row[0].(type) {
			case float64:
				return int(n)
			case int:
				return n
			case string:
				if v, err := strconv.Atoi(n); err == nil {
					return v
				}
			}
		}
	}
	return 0
}

// ---------- osv-scanner ----------

type osvScannerOutput struct {
	Results []struct {
		Source struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"source"`
		Packages []struct {
			Package struct {
				Name      string `json:"name"`
				Version   string `json:"version"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Vulnerabilities []struct {
				ID       string   `json:"id"`
				Summary  string   `json:"summary"`
				Details  string   `json:"details"`
				Aliases  []string `json:"aliases"`
				Severity []struct {
					Type  string `json:"type"`
					Score string `json:"score"`
				} `json:"severity"`
				Affected []struct {
					Ranges []struct {
						Events []map[string]string `json:"events"`
					} `json:"ranges"`
				} `json:"affected"`
				DatabaseSpecific map[string]any `json:"database_specific"`
			} `json:"vulnerabilities"`
			Groups []struct {
				IDs         []string `json:"ids"`
				MaxSeverity string   `json:"max_severity"`
			} `json:"groups"`
		} `json:"packages"`
	} `json:"results"`
}

func parseOSVScanner(data []byte, target string) ([]model.Finding, []string) {
	trim := strings.TrimSpace(string(stripJSONPreamble(data)))
	if trim == "" {
		return nil, nil
	}
	var out osvScannerOutput
	if err := json.Unmarshal([]byte(trim), &out); err != nil {
		return nil, []string{"tool osv-scanner: invalid JSON output"}
	}
	var findings []model.Finding
	for _, res := range out.Results {
		for _, pkg := range res.Packages {
			eco := pkg.Package.Ecosystem
			if eco == "" {
				eco = ecosystemFromType(res.Source.Type)
			}
			for _, v := range pkg.Vulnerabilities {
				sev := severityFromOSV(v.DatabaseSpecific, v.Severity)
				ids := append([]string{v.ID}, v.Aliases...)
				manifest := relPath(target, res.Source.Path)
				p := &model.PackageRef{
					Ecosystem: eco, Name: pkg.Package.Name, Version: pkg.Package.Version,
					Manifest: manifest, AdvisoryIDs: ids,
				}
				title := v.Summary
				if title == "" {
					title = fmt.Sprintf("Vulnerable dependency %s %s (%s)", pkg.Package.Name, pkg.Package.Version, v.ID)
				}
				f := model.Finding{
					RuleID:      "TOOL-OSV-" + slug(v.ID),
					Category:    "vulnerable_dependency",
					Title:       title,
					Severity:    sev,
					Status:      model.StatusPotential,
					Location:    model.Location{File: manifest},
					Source:      pkg.Package.Name + "@" + pkg.Package.Version,
					Sink:        v.ID,
					Description: firstNonEmpty(v.Details, v.Summary, "Known vulnerable dependency reported by osv-scanner"),
					Remediation: fmt.Sprintf("Upgrade %s to a fixed version.", pkg.Package.Name),
					References:  nonEmptySlice("https://osv.dev/vulnerability/" + v.ID),
					Package:     p,
					Evidence:    []model.Evidence{{Kind: "advisory", Label: "osv-scanner advisory", Content: fmt.Sprintf("id: %s\npackage: %s@%s\necosystem: %s\nsummary: %s", v.ID, pkg.Package.Name, pkg.Package.Version, eco, v.Summary), File: manifest}},
					Metadata:    map[string]any{"ecosystem": eco, "package": pkg.Package.Name, "version": pkg.Package.Version, "advisory_ids": ids, "tool_rule": v.ID},
				}
				findings = append(findings, f)
			}
		}
	}
	return findings, nil
}

func severityFromOSV(db map[string]any, sevs []struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}) string {
	if db != nil {
		if s, ok := db["severity"].(string); ok {
			return normalizeSeverity(s)
		}
	}
	for _, s := range sevs {
		if strings.EqualFold(s.Type, "CVSS_V3") || strings.EqualFold(s.Type, "CVSS_V2") {
			score := parseCVSSVectorScore(s.Score)
			switch {
			case score >= 9.0:
				return model.SeverityCritical
			case score >= 7.0:
				return model.SeverityHigh
			case score >= 4.0:
				return model.SeverityMedium
			case score > 0:
				return model.SeverityLow
			}
		}
	}
	return model.SeverityMedium
}

var cvssScoreRe = regexp.MustCompile(`/score/(\d+(?:\.\d+)?)`)

func parseCVSSVectorScore(score string) float64 {
	if m := cvssScoreRe.FindStringSubmatch(score); len(m) == 2 {
		v, _ := strconv.ParseFloat(m[1], 64)
		return v
	}
	if strings.HasPrefix(score, "CVSS:") {
		// Without base score in vector, derive a conservative medium score.
		return 7.5
	}
	if v, err := strconv.ParseFloat(score, 64); err == nil {
		return v
	}
	return 0
}

// ---------- zap-cli ----------

func parseZAP(data []byte, target string) ([]model.Finding, []string) {
	trim := strings.TrimSpace(string(data))
	if trim == "" {
		return nil, nil
	}
	// zap-cli quick-scan default output is text. Prefer JSON when present.
	jsonTrim := strings.TrimSpace(string(stripJSONPreamble(data)))
	if strings.HasPrefix(jsonTrim, "{") || strings.HasPrefix(jsonTrim, "[") {
		type zapAlert struct {
			Alert    string `json:"alert"`
			Name     string `json:"name"`
			Risk     string `json:"risk"`
			RiskDesc string `json:"riskdesc"`
			URL      string `json:"url"`
			Param    string `json:"param"`
			Evidence string `json:"evidence"`
			Desc     string `json:"description"`
			CWEID    any    `json:"cweid"`
			PluginID any    `json:"pluginId"`
		}
		var alerts []zapAlert
		if err := json.Unmarshal([]byte(jsonTrim), &alerts); err != nil {
			var wrapper struct {
				Alerts []zapAlert `json:"alerts"`
				Site   []struct {
					Alerts []zapAlert `json:"alerts"`
				} `json:"site"`
			}
			if err2 := json.Unmarshal([]byte(jsonTrim), &wrapper); err2 != nil {
				return nil, []string{"tool zap-cli: could not parse output"}
			}
			alerts = wrapper.Alerts
			for _, s := range wrapper.Site {
				alerts = append(alerts, s.Alerts...)
			}
		}
		var findings []model.Finding
		for _, a := range alerts {
			title := firstNonEmpty(a.Alert, a.Name, "ZAP alert")
			risk := a.RiskDesc
			if risk == "" {
				risk = a.Risk
			}
			sev := normalizeSeverity(strings.SplitN(risk, "(", 2)[0])
			ruleID := slug(fmt.Sprint(a.PluginID))
			f := model.Finding{
				RuleID:      "TOOL-ZAP-" + ruleID,
				Category:    "dast",
				Title:       title,
				Severity:    sev,
				Status:      model.StatusPotential,
				Location:    model.Location{},
				Source:      firstNonEmpty(a.URL, target),
				Sink:        firstNonEmpty(a.Param, ruleID),
				Description: firstNonEmpty(a.Desc, title),
				Evidence:    []model.Evidence{{Kind: "tool_output", Label: "zap-cli alert", Content: fmt.Sprintf("url: %s\nparam: %s\nevidence: %s", a.URL, a.Param, a.Evidence)}},
				Metadata:    map[string]any{"tool_rule": fmt.Sprint(a.PluginID), "url": a.URL, "param": a.Param},
			}
			findings = append(findings, f)
		}
		return findings, nil
	}
	// Fallback: zap-cli alert listing lines like "[High] Alert name".
	re := regexp.MustCompile(`^\s*\[(\w+)\]\s*(.+)$`)
	var findings []model.Finding
	for _, line := range strings.Split(trim, "\n") {
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		title := strings.TrimSpace(m[2])
		f := model.Finding{
			RuleID:      "TOOL-ZAP-" + slug(title),
			Category:    "dast",
			Title:       title,
			Severity:    normalizeSeverity(m[1]),
			Status:      model.StatusPotential,
			Location:    model.Location{},
			Source:      target,
			Sink:        title,
			Description: title,
			Evidence:    []model.Evidence{{Kind: "tool_output", Label: "zap-cli alert", Content: line}},
			Metadata:    map[string]any{"tool_rule": title},
		}
		findings = append(findings, f)
	}
	if len(findings) == 0 {
		return nil, []string{"tool zap-cli: no parsable alerts in output"}
	}
	return findings, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func nonEmptySlice(vals ...string) []string {
	var out []string
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			out = append(out, v)
		}
	}
	return out
}

// trivyCacheDir returns the trivy cache directory when a preloaded vulnerability
// database is present. In that case the adapter runs fully offline instead of
// stalling on a registry download.
func trivyCacheDir() (string, bool) {
	candidates := []string{}
	if env := strings.TrimSpace(os.Getenv("TRIVY_CACHE_DIR")); env != "" {
		candidates = append(candidates, env)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, home+"/.cache/trivy")
	}
	candidates = append(candidates, "/opt/trivy-cache")
	for _, d := range candidates {
		if st, err := os.Stat(d + "/db/trivy.db"); err == nil && !st.IsDir() && st.Size() > 0 {
			meta := d + "/db/metadata.json"
			if _, merr := os.Stat(meta); merr == nil {
				return d, true
			}
		}
	}
	return "", false
}
