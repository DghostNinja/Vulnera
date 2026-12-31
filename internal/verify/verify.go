package verify

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"vulnera/internal/engine/sast"
	"vulnera/internal/engine/sca"
	"vulnera/internal/engine/secrets"
	"vulnera/internal/fileutil"
	"vulnera/internal/model"
	"vulnera/internal/store"
)

type Options struct {
	Root     string
	Store    *store.Store
	IntelDir string
}

// VerifyFindings normalizes, deduplicates, correlates and independently
// re-checks every finding. It ignores the initial status when deciding status.
func VerifyFindings(findings []model.Finding, opts Options) []model.Finding {
	normalized := make([]model.Finding, 0, len(findings))
	seen := map[string]int{}
	for i := range findings {
		f := normalizeFinding(findings[i])
		if idx, ok := seen[f.Fingerprint]; ok {
			// Merge duplicate evidence and keep the stronger confidence.
			existing := &normalized[idx]
			if f.Confidence > existing.Confidence {
				status := existing.Status
				existing = &f
				existing.Status = status
				normalized[idx] = *existing
			}
			continue
		}
		seen[f.Fingerprint] = len(normalized)
		normalized = append(normalized, f)
	}
	correlate(normalized)
	for i := range normalized {
		normalized[i] = VerifyOne(normalized[i], opts)
	}
	return normalized
}

func normalizeFinding(f model.Finding) model.Finding {
	f.Engine = strings.ToLower(strings.TrimSpace(f.Engine))
	if f.Fingerprint == "" {
		f.Fingerprint = model.ComputeFingerprint(f.Engine, f.RuleID, f.Location.File, f.Source, f.Sink)
	}
	if f.Status == "" || !model.ValidStatus(f.Status) {
		f.Status = model.StatusPotential
	}
	if f.Severity == "" || !model.ValidSeverity(f.Severity) {
		f.Severity = model.SeverityMedium
	}
	if f.Metadata == nil {
		f.Metadata = map[string]any{}
	} else {
		cp := map[string]any{}
		for k, v := range f.Metadata {
			cp[k] = v
		}
		f.Metadata = cp
	}
	if f.Confidence < 0 {
		f.Confidence = 0
	}
	if f.Confidence > 100 {
		f.Confidence = 100
	}
	if f.FirstSeen.IsZero() {
		f.FirstSeen = model.Now()
	}
	if f.LastSeen.IsZero() {
		f.LastSeen = f.FirstSeen
	}
	return f
}

func correlate(findings []model.Finding) {
	groups := map[string][]int{}
	for i := range findings {
		f := &findings[i]
		if f.Location.File != "" && f.Location.Line > 0 {
			key := "file:" + f.Location.File + ":" + fmt.Sprint(f.Location.Line)
			groups[key] = append(groups[key], i)
		}
		u := metaString(f.Metadata, "url")
		p := metaString(f.Metadata, "param")
		if u != "" && p != "" {
			key := "url:" + u + ":" + p
			groups[key] = append(groups[key], i)
		}
	}
	for _, idxs := range groups {
		if len(idxs) < 2 {
			continue
		}
		for _, i := range idxs {
			var ids []string
			for _, j := range idxs {
				if i == j {
					continue
				}
				id := findings[j].ID
				if id == "" {
					id = findings[j].Fingerprint
				}
				if id != "" {
					ids = append(ids, id)
				}
			}
			if len(ids) > 0 {
				findings[i].Metadata["correlated_ids"] = ids
			}
		}
	}
}

// VerifyOne performs the independent re-check for a single finding.
func VerifyOne(f model.Finding, opts Options) model.Finding {
	initial := f.Status
	var checks []model.VerifyCheck
	var status string
	var conf int
	var notes string
	switch f.Engine {
	case model.EngineSecrets:
		checks, status, conf, notes = verifySecrets(f, opts)
	case model.EngineSAST:
		checks, status, conf, notes = sast.VerifyFinding(opts.Root, &f)
	case model.EngineIaC:
		checks, status, conf, notes = verifyIaC(f, opts)
	case model.EngineSCA:
		checks, status, conf, notes = verifySCA(f, opts)
	case model.EngineTool:
		checks, status, conf, notes = verifyTool(f, opts)
	case model.EngineDAST, model.EngineAPI:
		checks, status, conf, notes = verifyEvidence(f, opts)
	default:
		checks = []model.VerifyCheck{{Name: "engine_supported", Passed: false, Detail: f.Engine}}
		status = model.StatusNeedsInvestigation
		conf = 30
		notes = "no verification rule for engine"
	}
	// Never allow AI-assisted reasoning to confirm a finding.
	if unverified, _ := f.Metadata["ai_unverified"].(bool); unverified {
		if status == model.StatusConfirmed {
			status = model.StatusNeedsInvestigation
			conf = 35
			notes = "AI-reported advisory remains unverified"
		}
	}
	if status == "" {
		status = model.StatusPotential
	}
	if conf < 0 {
		conf = 0
	}
	if conf > 100 {
		conf = 100
	}
	f.Status = status
	f.Confidence = conf
	f.Verification = &model.Verification{
		Method:            "deterministic",
		Checks:            checks,
		IndependentStatus: status,
		InitialStatus:     initial,
		Notes:             notes,
		VerifiedAt:        model.Now(),
		VerifiedBy:        "verify",
	}
	return f
}

func verifySecrets(f model.Finding, opts Options) ([]model.VerifyCheck, string, int, string) {
	var checks []model.VerifyCheck
	if opts.Root == "" {
		checks = append(checks, model.VerifyCheck{Name: "source_available", Passed: false, Detail: "repository root not available"})
		return checks, model.StatusPotential, 45, "cannot re-check secret without source"
	}
	abs := filepath.Join(opts.Root, filepath.FromSlash(f.Location.File))
	data, err := os.ReadFile(abs)
	if err != nil {
		checks = append(checks, model.VerifyCheck{Name: "file_exists", Passed: false, Detail: err.Error()})
		return checks, model.StatusPotential, 40, "source file missing"
	}
	lines := fileutil.SplitLines(string(data))
	if f.Location.Line < 1 || f.Location.Line > len(lines) {
		checks = append(checks, model.VerifyCheck{Name: "line_exists", Passed: false, Detail: fmt.Sprintf("line %d out of range", f.Location.Line)})
		return checks, model.StatusRejected, 15, "secret line no longer exists"
	}
	checks = append(checks, model.VerifyCheck{Name: "file_exists", Passed: true, Detail: f.Location.File})
	line := lines[f.Location.Line-1]
	matches := secrets.DetectLine(line)
	var matched *secrets.Match
	for i := range matches {
		m := &matches[i]
		if m.Detector.RuleID == f.RuleID || m.Detector.ID == metaString(f.Metadata, "detector") {
			matched = m
			break
		}
	}
	if matched == nil {
		checks = append(checks, model.VerifyCheck{Name: "detector_matches_line", Passed: false, Detail: "no matching secret pattern on line"})
		return checks, model.StatusRejected, 15, "secret pattern no longer matches line"
	}
	checks = append(checks, model.VerifyCheck{Name: "detector_matches_line", Passed: true, Detail: matched.Detector.ID})
	// Confirm that the stored finding does not contain the raw secret value.
	serialized, _ := json.Marshal(f)
	leaked := matched.Value != "" && strings.Contains(string(serialized), matched.Value)
	checks = append(checks, model.VerifyCheck{Name: "secret_redacted_in_finding", Passed: !leaked, Detail: "raw value must not be stored"})
	if leaked {
		return checks, model.StatusRejected, 10, "raw secret value leaked into finding payload"
	}
	if matched.Detector.Confirmed {
		checks = append(checks, model.VerifyCheck{Name: "strong_secret_pattern", Passed: true, Detail: matched.Detector.ID})
		return checks, model.StatusConfirmed, 97, "strong secret pattern re-confirmed on line"
	}
	entropy := secrets.Entropy(matched.Value)
	entropyOK := entropy >= 4.2 && !secrets.Allowlisted(matched.Value)
	checks = append(checks, model.VerifyCheck{Name: "entropy_threshold", Passed: entropyOK, Detail: fmt.Sprintf("entropy %.2f", entropy)})
	if !entropyOK {
		return checks, model.StatusRejected, 15, "generic assignment no longer meets entropy or allowlist rules"
	}
	return checks, model.StatusPotential, 55, "entropy-only secret remains potential"
}

func verifyIaC(f model.Finding, opts Options) ([]model.VerifyCheck, string, int, string) {
	var checks []model.VerifyCheck
	if opts.Root == "" {
		return []model.VerifyCheck{{Name: "source_available", Passed: false}}, model.StatusPotential, 45, "repository root not available"
	}
	abs := filepath.Join(opts.Root, filepath.FromSlash(f.Location.File))
	data, err := os.ReadFile(abs)
	if err != nil {
		return []model.VerifyCheck{{Name: "file_exists", Passed: false, Detail: err.Error()}}, model.StatusPotential, 40, "config file missing"
	}
	lines := fileutil.SplitLines(string(data))
	checks = append(checks, model.VerifyCheck{Name: "file_exists", Passed: true, Detail: f.Location.File})
	if absence, _ := f.Metadata["absence_check"].(string); absence != "" {
		stillMissing := true
		switch absence {
		case "healthcheck":
			stillMissing = !regexp.MustCompile(`(?i)^\s*HEALTHCHECK\b`).MatchString(string(data))
		case "user":
			hasNonRoot := false
			for _, l := range lines {
				if m := regexp.MustCompile(`(?i)^\s*USER\s+(\S+)`).FindStringSubmatch(l); m != nil {
					u := strings.ToLower(m[1])
					if u != "root" && u != "0" {
						hasNonRoot = true
					}
				}
			}
			stillMissing = !hasNonRoot
		case "runAsNonRoot":
			has := false
			for _, l := range lines {
				if regexp.MustCompile(`(?i)^\s*runAsNonRoot\s*:\s*true\b`).MatchString(l) {
					has = true
				}
				if m := regexp.MustCompile(`(?i)^\s*runAsUser\s*:\s*(\d+)`).FindStringSubmatch(l); m != nil && m[1] != "0" {
					has = true
				}
			}
			stillMissing = !has
		case "securityContext":
			stillMissing = !regexp.MustCompile(`(?i)^\s*securityContext\s*:`).MatchString(string(data))
		case "automountServiceAccountToken":
			stillMissing = !regexp.MustCompile(`(?i)^\s*automountServiceAccountToken\s*:\s*false\b`).MatchString(string(data))
		}
		checks = append(checks, model.VerifyCheck{Name: "absence_condition_rechecked", Passed: stillMissing, Detail: absence})
		if !stillMissing {
			return checks, model.StatusRejected, 15, "configuration weakness no longer present"
		}
		checks = append(checks, model.VerifyCheck{Name: "config_snippet_present", Passed: true, Detail: "configuration still missing protection"})
		return checks, model.StatusConfirmed, 88, "configuration weakness re-confirmed by re-reading file"
	}
	pat := metaString(f.Metadata, "verify_pattern")
	if pat == "" {
		return append(checks, model.VerifyCheck{Name: "pattern_defined", Passed: false}), model.StatusNeedsInvestigation, 35, "missing verification pattern"
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return append(checks, model.VerifyCheck{Name: "pattern_valid", Passed: false, Detail: err.Error()}), model.StatusNeedsInvestigation, 35, "invalid verification pattern"
	}
	lineNo := f.Location.Line
	if lineNo < 1 || lineNo > len(lines) {
		return append(checks, model.VerifyCheck{Name: "line_exists", Passed: false}), model.StatusRejected, 15, "line no longer exists"
	}
	matched := re.MatchString(lines[lineNo-1])
	if !matched {
		for d := -1; d <= 1; d++ {
			if d == 0 {
				continue
			}
			n := lineNo + d
			if n >= 1 && n <= len(lines) && re.MatchString(lines[n-1]) {
				matched = true
				break
			}
		}
	}
	checks = append(checks, model.VerifyCheck{Name: "pattern_present_at_line", Passed: matched, Detail: fmt.Sprintf("line %d", lineNo)})
	if !matched {
		return checks, model.StatusRejected, 15, "insecure configuration line no longer matches"
	}
	return checks, model.StatusConfirmed, 90, "insecure configuration re-confirmed on line"
}

func (v *scaVerifier) lookup(id, ecosystem, pkg string) (*model.Advisory, bool) {
	if id == "" {
		return nil, false
	}
	if v.store != nil {
		if a, err := v.store.GetAdvisory(id); err == nil {
			return a, true
		}
		if advs, err := v.store.AdvisoriesForPackage(ecosystem, pkg); err == nil {
			for i := range advs {
				if advisoryHasID(&advs[i], id) {
					return &advs[i], true
				}
			}
		}
	}
	for i := range v.offline {
		if advisoryHasID(&v.offline[i], id) {
			return &v.offline[i], true
		}
	}
	return nil, false
}

type scaVerifier struct {
	root    string
	store   *store.Store
	offline []model.Advisory
}

func advisoryHasID(a *model.Advisory, id string) bool {
	if strings.EqualFold(a.ID, id) {
		return true
	}
	for _, al := range a.Aliases {
		if strings.EqualFold(al, id) {
			return true
		}
	}
	return false
}

func verifySCA(f model.Finding, opts Options) ([]model.VerifyCheck, string, int, string) {
	v := &scaVerifier{root: opts.Root, store: opts.Store}
	intelPath := opts.IntelDir
	if intelPath == "" {
		intelPath = opts.Root
	}
	if advs, err := sca.LoadOfflineIntel(intelPath); err == nil {
		v.offline = advs
	}
	switch f.RuleID {
	case "SCA-TYPOSQUAT":
		eco := metaString(f.Metadata, "ecosystem")
		pkg := metaString(f.Metadata, "package")
		closest, dist, ok := sca.TyposquatMatch(eco, pkg)
		checks := []model.VerifyCheck{{Name: "edit_distance_recomputed", Passed: ok, Detail: fmt.Sprintf("candidate %s distance %d", closest, dist)}}
		if !ok {
			return checks, model.StatusRejected, 20, "name is no longer within edit distance threshold"
		}
		return checks, model.StatusHighConfidence, 75, "typosquat name similarity re-computed"
	case "SCA-EOL":
		eco := metaString(f.Metadata, "ecosystem")
		pkg := metaString(f.Metadata, "package")
		ver := metaString(f.Metadata, "version")
		isEOL, _ := sca.EOLMatch(eco, pkg, ver)
		checks := []model.VerifyCheck{{Name: "eol_table_rechecked", Passed: isEOL, Detail: fmt.Sprintf("%s %s", pkg, ver)}}
		if !isEOL {
			return checks, model.StatusRejected, 20, "dependency is no longer in end-of-life range"
		}
		return checks, model.StatusHighConfidence, 75, "end-of-life status re-confirmed"
	case "SCA-DEPCONFUSION":
		eco := metaString(f.Metadata, "ecosystem")
		pkg := metaString(f.Metadata, "package")
		ok, reason := sca.DependencyConfusion(eco, pkg)
		checks := []model.VerifyCheck{{Name: "name_heuristic_rechecked", Passed: ok, Detail: reason}}
		if !ok {
			return checks, model.StatusRejected, 20, "dependency confusion indicator no longer applies"
		}
		return checks, model.StatusNeedsInvestigation, 42, "dependency name still matches private-looking pattern"
	case "SCA-AI-ADVISORY":
		checks := []model.VerifyCheck{{Name: "ai_advisory_cross_checked", Passed: false, Detail: "AI-reported, unverified"}}
		return checks, model.StatusNeedsInvestigation, 30, "AI-reported advisory is unverified by deterministic intel"
	}
	// Vulnerable or malicious advisory finding.
	eco := metaString(f.Metadata, "ecosystem")
	pkg := metaString(f.Metadata, "package")
	version := metaString(f.Metadata, "version")
	var checks []model.VerifyCheck
	ids := metaStringSlice(f.Metadata, "advisory_ids")
	if len(ids) == 0 {
		ids = metaStringSlice(f.Metadata, "advisory_aliases")
	}
	if opts.Root != "" && metaString(f.Metadata, "manifest") != "" {
		_, err := os.Stat(filepath.Join(opts.Root, filepath.FromSlash(metaString(f.Metadata, "manifest"))))
		checks = append(checks, model.VerifyCheck{Name: "manifest_exists", Passed: err == nil, Detail: metaString(f.Metadata, "manifest")})
	}
	if len(ids) == 0 {
		checks = append(checks, model.VerifyCheck{Name: "advisory_id_present", Passed: false, Detail: "no advisory IDs in finding"})
		return checks, model.StatusNeedsInvestigation, 35, "finding has no advisory identifier"
	}
	foundAny := false
	affectedAny := false
	maliciousFound := false
	for _, id := range ids {
		adv, ok := v.lookup(id, eco, pkg)
		if !ok {
			checks = append(checks, model.VerifyCheck{Name: "advisory_in_cache:" + id, Passed: false, Detail: "not found in cache or offline intel"})
			continue
		}
		foundAny = true
		checks = append(checks, model.VerifyCheck{Name: "advisory_in_cache:" + id, Passed: true, Detail: adv.Source})
		if adv.Malicious {
			maliciousFound = true
			affectedAny = true
		} else if len(adv.Affected) == 0 {
			affectedAny = true
		} else if sca.VersionAffected(adv, version) {
			affectedAny = true
		}
	}
	if f.RuleID == "SCA-MALICIOUS" || maliciousFound {
		if foundAny && maliciousFound {
			return checks, model.StatusConfirmed, 95, "malicious package advisory confirmed from local intel"
		}
		if foundAny {
			return checks, model.StatusHighConfidence, 78, "advisory found; malicious classification needs confirmation"
		}
		return checks, model.StatusPotential, 55, "malicious advisory could not be re-checked from local intel"
	}
	if !foundAny {
		checks = append(checks, model.VerifyCheck{Name: "version_in_affected_range", Passed: false, Detail: "no advisory data available for re-check"})
		return checks, model.StatusPotential, 55, "advisory data not available in cache for independent check"
	}
	checks = append(checks, model.VerifyCheck{Name: "version_in_affected_range", Passed: affectedAny, Detail: fmt.Sprintf("%s %s", pkg, version)})
	if affectedAny {
		return checks, model.StatusConfirmed, 92, "advisory exists and installed version is in affected range"
	}
	return checks, model.StatusRejected, 20, "installed version is not in the advisory affected range"
}

func verifyTool(f model.Finding, opts Options) ([]model.VerifyCheck, string, int, string) {
	var checks []model.VerifyCheck
	if opts.Root == "" {
		checks = append(checks, model.VerifyCheck{Name: "source_available", Passed: false})
		return checks, model.StatusPotential, 45, "root not available"
	}
	if f.Location.File == "" {
		checks = append(checks, model.VerifyCheck{Name: "location_present", Passed: false})
		return checks, model.StatusHighConfidence, 65, "tool finding has no file location"
	}
	if _, err := os.Stat(filepath.Join(opts.Root, filepath.FromSlash(f.Location.File))); err != nil {
		checks = append(checks, model.VerifyCheck{Name: "file_exists", Passed: false, Detail: err.Error()})
		return checks, model.StatusRejected, 15, "file reported by tool no longer exists"
	}
	checks = append(checks, model.VerifyCheck{Name: "file_exists", Passed: true, Detail: f.Location.File})
	if pat := metaString(f.Metadata, "verify_pattern"); pat != "" {
		re, err := regexp.Compile(pat)
		if err == nil {
			data, rerr := os.ReadFile(filepath.Join(opts.Root, filepath.FromSlash(f.Location.File)))
			if rerr == nil {
				matched := re.Match(data)
				checks = append(checks, model.VerifyCheck{Name: "pattern_present", Passed: matched})
				if matched {
					return checks, model.StatusConfirmed, 86, "external tool finding re-confirmed in source"
				}
				return checks, model.StatusRejected, 25, "pattern no longer present"
			}
		}
	}
	return checks, model.StatusHighConfidence, 68, "external tool finding file exists; output cannot be fully re-derived"
}

func verifyEvidence(f model.Finding, opts Options) ([]model.VerifyCheck, string, int, string) {
	var checks []model.VerifyCheck
	has := len(f.Evidence) > 0
	checks = append(checks, model.VerifyCheck{Name: "evidence_present", Passed: has, Detail: fmt.Sprintf("%d evidence entries", len(f.Evidence))})
	if !has {
		return checks, model.StatusPotential, 40, "finding has no evidence"
	}
	deterministic, _ := f.Metadata["deterministic"].(bool)
	token := metaString(f.Metadata, "verify_token")
	if deterministic && token != "" {
		var all strings.Builder
		for _, ev := range f.Evidence {
			if ev.Kind == "response" || ev.Kind == "request" || ev.Kind == "reasoning" || ev.Kind == "advisory" || ev.Kind == "" {
				all.WriteString(ev.Content)
				all.WriteString("\n")
			}
		}
		matched := strings.Contains(all.String(), token)
		checks = append(checks, model.VerifyCheck{Name: "deterministic_marker_present", Passed: matched, Detail: "re-checked stored evidence for deterministic proof"})
		if matched {
			return checks, model.StatusConfirmed, 95, "deterministic evidence re-confirmed from stored response"
		}
		return checks, model.StatusPotential, 55, "deterministic proof marker missing from stored evidence"
	}
	return checks, model.StatusHighConfidence, 70, "evidence present but no deterministic re-check marker"
}

// CompareBaseline marks current findings as new or existing and returns
// baseline findings that disappeared (previously confirmed or high confidence).
func CompareBaseline(current, baseline []model.Finding) ([]model.Finding, []model.Finding, int, int) {
	baseByFP := map[string]model.Finding{}
	for _, f := range baseline {
		fp := f.Fingerprint
		if fp == "" {
			fp = model.ComputeFingerprint(f.Engine, f.RuleID, f.Location.File, f.Source, f.Sink)
		}
		baseByFP[fp] = f
	}
	currentFP := map[string]bool{}
	newCount, existingCount := 0, 0
	out := make([]model.Finding, len(current))
	for i, f := range current {
		fp := f.Fingerprint
		if fp == "" {
			fp = model.ComputeFingerprint(f.Engine, f.RuleID, f.Location.File, f.Source, f.Sink)
		}
		currentFP[fp] = true
		if _, ok := baseByFP[fp]; ok {
			f.BaselineDelta = "existing"
			existingCount++
		} else {
			f.BaselineDelta = "new"
			newCount++
		}
		out[i] = f
	}
	var fixed []model.Finding
	for fp, b := range baseByFP {
		if currentFP[fp] {
			continue
		}
		if b.Status == model.StatusConfirmed || b.Status == model.StatusHighConfidence {
			b.BaselineDelta = "fixed"
			fixed = append(fixed, b)
		}
	}
	return out, fixed, newCount, existingCount
}

func metaString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

func metaStringSlice(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
