package sca

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"vulnera/internal/fileutil"
	"vulnera/internal/model"
	"vulnera/internal/store"
)

// AIAdvisory is an advisory returned by an optional AI-assisted researcher.
// The engine never trusts it without cross-checking against local intel.
type AIAdvisory struct {
	ID       string
	Summary  string
	Severity string
	Aliases  []string
	Provider string
}

// AdvisoryResearcher is the optional Phase B AI hook. Implementations must
// only receive package name, ecosystem, and version, never source code, and
// must go through the provider abstraction and audit log.
type AdvisoryResearcher interface {
	Name() string
	ResearchAdvisories(ctx context.Context, ecosystem, pkg, version string) ([]AIAdvisory, error)
}

type Options struct {
	Excludes     []string
	MaxFileBytes int64
	IncludeTests bool
	Offline      bool
	AllowNetwork bool
	TTL          time.Duration
	Store        *store.Store
	IntelDir     string
	OSVClient    *OSVClient
	NVDClient    *NVDClient
	AI           AdvisoryResearcher
}

type scanState struct {
	opts         Options
	offlineAdvs  []model.Advisory
	warnings     []string
	netAttempted map[string]bool
	netResults   map[string][]model.Advisory
	netErrors    map[string]error
	reach        *reachIndex
	intelStatus  map[string]string // eco|pkg|ver -> source label
	intelStale   map[string]bool
}

func Scan(ctx context.Context, root string, opts Options) ([]model.Finding, fileutil.Stats, []string) {
	files, stats, err := fileutil.Walk(root, fileutil.Options{
		Excludes: opts.Excludes, MaxFileBytes: opts.MaxFileBytes, IncludeTests: opts.IncludeTests,
	})
	if err != nil {
		return nil, stats, []string{fmt.Sprintf("sca: %v", err)}
	}
	deps, manifestWarnings := parseManifests(files)
	if opts.TTL <= 0 {
		opts.TTL = DefaultIntelTTL
	}
	st := &scanState{
		opts: opts, warnings: manifestWarnings,
		netAttempted: map[string]bool{}, netResults: map[string][]model.Advisory{},
		netErrors: map[string]error{}, intelStatus: map[string]string{}, intelStale: map[string]bool{},
		reach: buildReachIndex(files),
	}
	// fix literal map initialization typo safe.
	if opts.IntelDir != "" {
		if advs, err := LoadOfflineIntel(opts.IntelDir); err != nil {
			st.warnings = append(st.warnings, "sca: offline intel: "+err.Error())
		} else {
			st.offlineAdvs = advs
		}
	}
	if len(st.offlineAdvs) == 0 {
		if advs, err := LoadOfflineIntel(root); err == nil {
			st.offlineAdvs = advs
		}
	}
	if len(deps) == 0 {
		return nil, stats, st.warnings
	}
	findings := map[string]model.Finding{}
	for i := range deps {
		select {
		case <-ctx.Done():
			return sortedFindings(findings), stats, append(st.warnings, "sca: cancelled")
		default:
		}
		d := deps[i]
		advisories := st.advisoriesFor(ctx, d)
		applicable := make([]model.Advisory, 0)
		for _, a := range advisories {
			if a.Malicious {
				if VersionAffected(&a, d.Version) || len(a.Affected) == 0 {
					applicable = append(applicable, a)
				}
				continue
			}
			if VersionAffected(&a, d.Version) {
				applicable = append(applicable, a)
			}
		}
		// Optional AI-assisted advisory research.
		if opts.AI != nil && len(deps) <= 500 {
			if aiAdvs, err := opts.AI.ResearchAdvisories(ctx, d.Ecosystem, d.Name, d.Version); err == nil {
				for _, aiAdv := range aiAdvs {
					verified := st.crossCheckAI(aiAdv)
					if verified {
						// Already covered by local intel; keep existing findings.
						continue
					}
					f := st.aiUnverifiedFinding(d, aiAdv)
					addFinding(findings, f)
				}
			} else {
				st.warnings = append(st.warnings, fmt.Sprintf("sca: AI advisory research failed for %s: %v", d.Name, err))
			}
		}
		reach := st.reach.check(d.Ecosystem, d.Name)
		// Partition malicious vs vulnerable advisories.
		var malicious, vulns []model.Advisory
		for _, a := range applicable {
			if a.Malicious {
				malicious = append(malicious, a)
			} else {
				vulns = append(vulns, a)
			}
		}
		if len(malicious) > 0 {
			addFinding(findings, st.maliciousFinding(d, malicious, reach))
		} else if len(vulns) > 0 {
			addFinding(findings, st.vulnFinding(d, vulns, reach))
		}
		if closest, dist, ok := TyposquatMatch(d.Ecosystem, d.Name); ok {
			addFinding(findings, st.typosquatFinding(d, closest, dist, reach))
		}
		if isEOL, rule := EOLMatch(d.Ecosystem, d.Name, d.Version); isEOL {
			addFinding(findings, st.eolFinding(d, rule, reach))
		}
		if ok, reason := DependencyConfusion(d.Ecosystem, d.Name); ok {
			addFinding(findings, st.depConfusionFinding(d, reason, reach))
		}
	}
	return sortedFindings(findings), stats, st.warnings
}

func addFinding(m map[string]model.Finding, f model.Finding) {
	if f.Fingerprint == "" {
		f.Fingerprint = model.ComputeFingerprint(f.Engine, f.RuleID, f.Location.File, f.Source, f.Sink)
	}
	if _, ok := m[f.Fingerprint]; !ok {
		m[f.Fingerprint] = f
	}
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

func keyFor(d Dependency) string {
	return strings.ToLower(d.Ecosystem) + "|" + strings.ToLower(d.Name) + "|" + d.Version
}

func (st *scanState) advisoriesFor(ctx context.Context, d Dependency) []model.Advisory {
	result := map[string]model.Advisory{}
	sourceLabels := map[string]bool{}
	staleAny := false
	add := func(a model.Advisory, label string) {
		if a.ID == "" {
			return
		}
		if _, exists := result[a.ID]; !exists {
			result[a.ID] = a
			if label != "" {
				sourceLabels[label] = true
			}
			if a.FetchedAt != "" {
				if t, err := time.Parse(time.RFC3339, a.FetchedAt); err == nil {
					if time.Since(t) > st.opts.TTL {
						staleAny = true
					}
				} else if t, err := time.Parse(time.RFC3339Nano, a.FetchedAt); err == nil {
					if time.Since(t) > st.opts.TTL {
						staleAny = true
					}
				}
			}
		}
	}
	// Offline fixtures.
	for _, a := range st.offlineAdvs {
		if advisoryMatchesPackage(a, d) {
			add(a, "offline")
		}
	}
	// Cached advisories in SQLite.
	if st.opts.Store != nil {
		if cached, err := st.opts.Store.AdvisoriesForPackage(d.Ecosystem, d.Name); err == nil {
			for _, a := range cached {
				if a.Source == "nvd" {
					continue
				}
				// Only include cached advisory if it has affected data for this package.
				add(a, "cache")
			}
		}
	}
	networkUsed := false
	netErr := error(nil)
	if st.opts.AllowNetwork && !st.opts.Offline {
		key := keyFor(d)
		// Use package query cache if fresh.
		cacheFresh := false
		if st.opts.Store != nil {
			if ids, fetched, ok := st.opts.Store.PackageCache(d.Ecosystem, d.Name, d.Version); ok {
				if time.Since(fetched) <= st.opts.TTL {
					cacheFresh = true
					for _, id := range ids {
						if a, err := st.opts.Store.GetAdvisory(id); err == nil {
							add(*a, "cache")
						}
					}
				}
			}
		}
		if !cacheFresh {
			if st.netAttempted[key] {
				netErr = st.netErrors[key]
				for _, a := range st.netResults[key] {
					add(a, "osv")
				}
				networkUsed = len(st.netResults[key]) > 0
			} else {
				st.netAttempted[key] = true
				client := st.opts.OSVClient
				if client == nil {
					client = &OSVClient{}
				}
				advs, err := client.Query(ctx, d.Ecosystem, d.Name, d.Version)
				st.netErrors[key] = err
				if err != nil {
					netErr = err
				} else {
					st.netResults[key] = advs
					ids := make([]string, 0, len(advs))
					for i := range advs {
						add(advs[i], "osv")
						ids = append(ids, advs[i].ID)
						if st.opts.Store != nil {
							_ = st.opts.Store.UpsertAdvisory(&advs[i])
						}
					}
					if st.opts.Store != nil {
						_ = st.opts.Store.SetPackageCache(d.Ecosystem, d.Name, d.Version, "osv", ids)
					}
					networkUsed = true
				}
			}
		}
	}
	if netErr != nil {
		st.warnings = append(st.warnings, fmt.Sprintf("sca: OSV query failed for %s %s@%s, using cached intel: %v", d.Ecosystem, d.Name, d.Version, netErr))
		if len(result) > 0 {
			staleAny = true
		}
	}
	// NVD/KEV enrichment for CVE aliases.
	if st.opts.Store != nil {
		ids := make([]string, 0, len(result))
		for id := range result {
			ids = append(ids, id)
		}
		for _, id := range ids {
			a := result[id]
			for _, alias := range append([]string{a.ID}, a.Aliases...) {
				if !strings.HasPrefix(strings.ToUpper(alias), "CVE-") {
					continue
				}
				if nvd, err := st.opts.Store.GetAdvisory(strings.ToUpper(alias)); err == nil && nvd.Source == "nvd" {
					if model.SeverityRank(nvd.Severity) > model.SeverityRank(a.Severity) {
						a.Severity = nvd.Severity
					}
					if a.Summary == "" {
						a.Summary = nvd.Summary
					}
					result[id] = a
				}
			}
		}
	}
	label := "cache"
	if len(sourceLabels) > 0 {
		var labels []string
		for l := range sourceLabels {
			labels = append(labels, l)
		}
		sort.Strings(labels)
		label = strings.Join(labels, "+")
	}
	if networkUsed && label == "cache" {
		label = "osv"
	}
	// Record intel status for findings.
	k := keyFor(d)
	st.intelStatus[k] = label
	if staleAny {
		st.intelStale[k] = true
	}
	out := make([]model.Advisory, 0, len(result))
	for _, a := range result {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func advisoryMatchesPackage(a model.Advisory, d Dependency) bool {
	if a.Ecosystem != "" && !strings.EqualFold(a.Ecosystem, d.Ecosystem) {
		return false
	}
	if a.Package != "" && !strings.EqualFold(a.Package, d.Name) {
		return false
	}
	return a.Ecosystem != "" && a.Package != ""
}

func (st *scanState) crossCheckAI(ai AIAdvisory) bool {
	if st.opts.Store != nil {
		if _, err := st.opts.Store.GetAdvisory(ai.ID); err == nil {
			return true
		}
		for _, alias := range ai.Aliases {
			if _, err := st.opts.Store.GetAdvisory(alias); err == nil {
				return true
			}
			if _, ok := st.opts.Store.GetKEV(alias); ok {
				return true
			}
		}
	}
	for _, a := range st.offlineAdvs {
		if a.ID == ai.ID {
			return true
		}
		for _, alias := range a.Aliases {
			for _, aiAlias := range ai.Aliases {
				if alias == aiAlias {
					return true
				}
			}
		}
	}
	return false
}

func maxSeverity(advs []model.Advisory) string {
	best := model.SeverityLow
	bestRank := 0
	for _, a := range advs {
		r := model.SeverityRank(a.Severity)
		if r == 0 {
			a.Severity = model.SeverityMedium
			r = model.SeverityRank(model.SeverityMedium)
		}
		if r > bestRank {
			bestRank = r
			best = a.Severity
		}
	}
	if bestRank == 0 {
		return model.SeverityMedium
	}
	return best
}

func collectAdvisoryIDs(advs []model.Advisory) ([]string, []string) {
	var ids, aliases []string
	seen := map[string]bool{}
	seenAlias := map[string]bool{}
	for _, a := range advs {
		if a.ID != "" && !seen[a.ID] {
			seen[a.ID] = true
			ids = append(ids, a.ID)
		}
		for _, al := range a.Aliases {
			if !seen[al] && !seenAlias[al] {
				seenAlias[al] = true
				aliases = append(aliases, al)
			}
		}
	}
	return ids, aliases
}

func exploitKnownFor(st *scanState, advs []model.Advisory) bool {
	if st.opts.Store == nil {
		return false
	}
	for _, a := range advs {
		for _, id := range append([]string{a.ID}, a.Aliases...) {
			if _, ok := st.opts.Store.GetKEV(strings.ToUpper(id)); ok {
				return true
			}
		}
	}
	return false
}

func maxFixedVersion(advs []model.Advisory) string {
	best := ""
	for _, a := range advs {
		cands := []string{a.FixedVersion}
		for _, ar := range a.Affected {
			if ar.Fixed != "" {
				cands = append(cands, ar.Fixed)
			}
		}
		for _, c := range cands {
			if c == "" {
				continue
			}
			if best == "" || CompareVersions(c, best) > 0 {
				best = c
			}
		}
	}
	return best
}

func rangeLabels(advs []model.Advisory, version string) string {
	var parts []string
	for i := range advs {
		if l := AffectedRangeLabel(&advs[i], version); l != "" {
			parts = append(parts, l)
		}
	}
	return strings.Join(uniqueStrings(parts), "; ")
}

func advisoryEvidence(advs []model.Advisory) string {
	var b strings.Builder
	for _, a := range advs {
		fmt.Fprintf(&b, "%s", a.ID)
		if len(a.Aliases) > 0 {
			fmt.Fprintf(&b, " (aliases: %s)", strings.Join(a.Aliases, ", "))
		}
		fmt.Fprintf(&b, " [%s]\n", a.Severity)
		if a.Summary != "" {
			fmt.Fprintf(&b, "  %s\n", a.Summary)
		}
		for _, ar := range a.Affected {
			if ar.Fixed != "" {
				fmt.Fprintf(&b, "  affected until %s\n", ar.Fixed)
			} else if ar.LastAffected != "" {
				fmt.Fprintf(&b, "  affected through %s\n", ar.LastAffected)
			}
		}
		if a.Source != "" {
			fmt.Fprintf(&b, "  source: %s\n", a.Source)
		}
	}
	s := strings.TrimRight(b.String(), "\n")
	if len(s) > 6000 {
		s = s[:6000] + "\n..."
	}
	return s
}

func (st *scanState) vulnFinding(d Dependency, advs []model.Advisory, reach string) model.Finding {
	sev := maxSeverity(advs)
	exploit := exploitKnownFor(st, advs)
	if exploit {
		if model.SeverityRank(sev) < model.SeverityRank(model.SeverityHigh) {
			sev = model.SeverityHigh
		}
	}
	fixed := maxFixedVersion(advs)
	ids, aliases := collectAdvisoryIDs(advs)
	allIDs := append(append([]string{}, ids...), aliases...)
	rangeLabel := rangeLabels(advs, d.Version)
	k := keyFor(d)
	sourceLabel := st.intelStatus[k]
	if sourceLabel == "" {
		sourceLabel = "cache"
	}
	stale := st.intelStale[k]
	pkg := &model.PackageRef{
		Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version, FixedVersion: fixed,
		Manifest: d.Manifest, AdvisoryIDs: allIDs, VulnerableRange: rangeLabel,
		Direct: d.Direct, Reachable: reach, ExploitKnown: exploit,
	}
	firstID := ""
	if len(ids) > 0 {
		firstID = ids[0]
	} else if len(allIDs) > 0 {
		firstID = allIDs[0]
	}
	title := fmt.Sprintf("Vulnerable dependency %s %s (%s)", d.Name, d.Version, firstID)
	rem := fmt.Sprintf("Upgrade %s to %s or later and regenerate the lockfile.", d.Name, fixed)
	if fixed == "" {
		rem = fmt.Sprintf("No fixed version is listed for %s %s. Remove the dependency, replace it, or isolate its use until a fix is available.", d.Name, d.Version)
	}
	fix := upgradeExample(d, fixed)
	refs := []string{}
	for _, id := range allIDs {
		if strings.HasPrefix(strings.ToUpper(id), "CVE-") {
			refs = append(refs, "https://nvd.nist.gov/vuln/detail/"+id)
		} else if id != "" {
			refs = append(refs, "https://osv.dev/vulnerability/"+id)
		}
	}
	advisoryMeta := make([]map[string]any, 0, len(advs))
	for _, a := range advs {
		advisoryMeta = append(advisoryMeta, map[string]any{
			"id": a.ID, "aliases": a.Aliases, "severity": a.Severity,
			"summary": a.Summary, "fixed_version": a.FixedVersion, "affected": a.Affected,
			"malicious": a.Malicious, "source": a.Source,
		})
	}
	f := model.Finding{
		Engine: model.EngineSCA, RuleID: "SCA-VULN", Category: "vulnerable_dependency",
		Title: title, Severity: sev, Status: model.StatusPotential, Confidence: 78,
		CWEs: []string{"CWE-1395"}, OWASP: "A06:2021 Vulnerable and Outdated Components",
		Location:    model.Location{File: d.Manifest, Line: d.Line},
		Source:      fmt.Sprintf("%s:%s@%s", d.Ecosystem, d.Name, d.Version),
		Sink:        strings.Join(ids, ","),
		Description: fmt.Sprintf("Dependency %s %s (%s) is affected by %d known advisories.", d.Name, d.Version, d.Ecosystem, len(advs)),
		Impact:      "An attacker can exploit a publicly known vulnerability in this dependency if the vulnerable code path is reachable.",
		Remediation: rem, FixExample: fix, References: refs,
		Package: pkg,
		Evidence: []model.Evidence{
			{Kind: "advisory", Label: "Matched advisories", Content: advisoryEvidence(advs), File: d.Manifest, Line: d.Line},
		},
		Metadata: map[string]any{
			"ecosystem": d.Ecosystem, "package": d.Name, "version": d.Version,
			"manifest": d.Manifest, "advisory_ids": ids, "advisory_aliases": aliases,
			"advisories": advisoryMeta, "fixed_version": fixed, "vulnerable_range": rangeLabel,
			"direct": d.Direct, "reachable": reach, "exploit_known": exploit,
			"intel_source": sourceLabel, "stale": stale,
			"offline_intel":  strings.Contains(sourceLabel, "offline"),
			"classification": "vulnerable",
		},
	}
	f.Fingerprint = model.ComputeFingerprint(model.EngineSCA, f.RuleID, d.Manifest,
		fmt.Sprintf("%s:%s@%s", d.Ecosystem, d.Name, d.Version), "vulnerable_dependency")
	return f
}

func (st *scanState) maliciousFinding(d Dependency, advs []model.Advisory, reach string) model.Finding {
	ids, aliases := collectAdvisoryIDs(advs)
	allIDs := append(append([]string{}, ids...), aliases...)
	k := keyFor(d)
	sourceLabel := st.intelStatus[k]
	if sourceLabel == "" {
		sourceLabel = "cache"
	}
	pkg := &model.PackageRef{
		Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version, Manifest: d.Manifest,
		AdvisoryIDs: allIDs, Direct: d.Direct, Reachable: reach, ExploitKnown: true,
		Malicious: "confirmed_malicious",
	}
	f := model.Finding{
		Engine: model.EngineSCA, RuleID: "SCA-MALICIOUS", Category: "malicious_package",
		Title:    fmt.Sprintf("Malicious package %s %s", d.Name, d.Version),
		Severity: model.SeverityCritical, Status: model.StatusPotential, Confidence: 90,
		CWEs: []string{"CWE-506"}, OWASP: "A08:2021 Software and Data Integrity Failures",
		Location:    model.Location{File: d.Manifest, Line: d.Line},
		Source:      fmt.Sprintf("%s:%s@%s", d.Ecosystem, d.Name, d.Version),
		Sink:        strings.Join(ids, ","),
		Description: fmt.Sprintf("Package %s %s matches a malicious package advisory (%s).", d.Name, d.Version, strings.Join(ids, ", ")),
		Impact:      "The package may execute arbitrary code during install or runtime, exfiltrate credentials, or tamper with build outputs.",
		Remediation: "Remove the package immediately, regenerate lockfiles, rotate credentials exposed to the build or runtime, and audit the dependency tree for related packages.",
		FixExample:  fmt.Sprintf("# remove %s from %s and install from a trusted replacement", d.Name, d.Manifest),
		References:  []string{"https://osv.dev/vulnerability/" + firstOr(ids, "MAL"), "CWE-506"},
		Package:     pkg,
		Evidence: []model.Evidence{
			{Kind: "advisory", Label: "Malicious package advisory", Content: advisoryEvidence(advs), File: d.Manifest, Line: d.Line},
		},
		Metadata: map[string]any{
			"ecosystem": d.Ecosystem, "package": d.Name, "version": d.Version,
			"manifest": d.Manifest, "advisory_ids": ids, "advisory_aliases": aliases,
			"intel_source": sourceLabel, "stale": st.intelStale[k],
			"offline_intel":  strings.Contains(sourceLabel, "offline"),
			"classification": "malicious", "malicious": "confirmed_malicious",
			"direct": d.Direct, "reachable": reach,
		},
	}
	f.Fingerprint = model.ComputeFingerprint(model.EngineSCA, f.RuleID, d.Manifest,
		fmt.Sprintf("%s:%s@%s", d.Ecosystem, d.Name, d.Version), "malicious_package")
	return f
}

func (st *scanState) typosquatFinding(d Dependency, closest string, dist int, reach string) model.Finding {
	pkg := &model.PackageRef{
		Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version, Manifest: d.Manifest,
		Direct: d.Direct, Reachable: reach, Malicious: "typosquat",
	}
	f := model.Finding{
		Engine: model.EngineSCA, RuleID: "SCA-TYPOSQUAT", Category: "typosquat",
		Title:    fmt.Sprintf("Possible typosquat package %s", d.Name),
		Severity: model.SeverityHigh, Status: model.StatusPotential, Confidence: 65,
		CWEs: []string{"CWE-1357"}, OWASP: "A08:2021 Software and Data Integrity Failures",
		Location:    model.Location{File: d.Manifest, Line: d.Line},
		Source:      fmt.Sprintf("%s:%s@%s", d.Ecosystem, d.Name, d.Version),
		Sink:        "typosquat:" + closest,
		Description: fmt.Sprintf("Package name %s is within edit distance %d of the popular package %s in %s.", d.Name, dist, closest, d.Ecosystem),
		Impact:      "Lookalike packages are commonly used for supply chain attacks and can execute malicious install scripts.",
		Remediation: fmt.Sprintf("Confirm the intended dependency name. If the legitimate package is %s, replace %s and regenerate the lockfile.", closest, d.Name),
		FixExample:  fmt.Sprintf("# replace %s with the legitimate package %s", d.Name, closest),
		References:  []string{"CWE-1357", "https://osv.dev/vulnerability/MAL"},
		Package:     pkg,
		Evidence: []model.Evidence{
			{Kind: "advisory", Label: "Name similarity", Content: fmt.Sprintf("candidate: %s\nclosest popular package: %s\necosystem: %s\nedit distance: %d", d.Name, closest, d.Ecosystem, dist), File: d.Manifest, Line: d.Line},
		},
		Metadata: map[string]any{
			"ecosystem": d.Ecosystem, "package": d.Name, "version": d.Version,
			"manifest": d.Manifest, "closest_package": closest, "distance": dist,
			"classification": "typosquat", "malicious": "typosquat",
			"direct": d.Direct, "reachable": reach,
		},
	}
	f.Fingerprint = model.ComputeFingerprint(model.EngineSCA, f.RuleID, d.Manifest,
		fmt.Sprintf("%s:%s@%s", d.Ecosystem, d.Name, d.Version), "typosquat:"+closest)
	return f
}

func (st *scanState) eolFinding(d Dependency, rule eolRule, reach string) model.Finding {
	pkg := &model.PackageRef{
		Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version, Manifest: d.Manifest,
		Direct: d.Direct, Reachable: reach,
	}
	f := model.Finding{
		Engine: model.EngineSCA, RuleID: "SCA-EOL", Category: "eol_framework",
		Title:    fmt.Sprintf("End-of-life dependency %s %s", d.Name, d.Version),
		Severity: model.SeverityMedium, Status: model.StatusPotential, Confidence: 72,
		CWEs: []string{"CWE-1104"}, OWASP: "A06:2021 Vulnerable and Outdated Components",
		Location:    model.Location{File: d.Manifest, Line: d.Line},
		Source:      fmt.Sprintf("%s:%s@%s", d.Ecosystem, d.Name, d.Version),
		Sink:        "eol:" + rule.minSafe,
		Description: rule.note,
		Impact:      "End-of-life components no longer receive security patches and may have known unfixed vulnerabilities.",
		Remediation: fmt.Sprintf("Upgrade %s to %s or later, or migrate to a maintained alternative.", d.Name, rule.minSafe),
		FixExample:  upgradeExample(d, rule.minSafe),
		References:  []string{"CWE-1104"},
		Package:     pkg,
		Evidence: []model.Evidence{
			{Kind: "advisory", Label: "End-of-life threshold", Content: fmt.Sprintf("%s %s is below the maintained version %s", d.Name, d.Version, rule.minSafe), File: d.Manifest, Line: d.Line},
		},
		Metadata: map[string]any{
			"ecosystem": d.Ecosystem, "package": d.Name, "version": d.Version,
			"manifest": d.Manifest, "eol_min_version": rule.minSafe,
			"classification": "eol", "direct": d.Direct, "reachable": reach,
		},
	}
	f.Fingerprint = model.ComputeFingerprint(model.EngineSCA, f.RuleID, d.Manifest,
		fmt.Sprintf("%s:%s@%s", d.Ecosystem, d.Name, d.Version), "eol:"+rule.minSafe)
	return f
}

func (st *scanState) depConfusionFinding(d Dependency, reason, reach string) model.Finding {
	pkg := &model.PackageRef{
		Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version, Manifest: d.Manifest,
		Direct: d.Direct, Reachable: reach, Malicious: "dependency_confusion",
	}
	f := model.Finding{
		Engine: model.EngineSCA, RuleID: "SCA-DEPCONFUSION", Category: "dependency_confusion",
		Title:    fmt.Sprintf("Dependency confusion indicator for %s", d.Name),
		Severity: model.SeverityMedium, Status: model.StatusNeedsInvestigation, Confidence: 45,
		CWEs: []string{"CWE-1357"}, OWASP: "A08:2021 Software and Data Integrity Failures",
		Location:    model.Location{File: d.Manifest, Line: d.Line},
		Source:      fmt.Sprintf("%s:%s@%s", d.Ecosystem, d.Name, d.Version),
		Sink:        "private-name-unscoped",
		Description: reason,
		Impact:      "An attacker may publish a public package with the same name and have it resolved instead of the private package.",
		Remediation: "Use a scoped or namespaced package name, configure the private registry for the scope, and pin integrity hashes in lockfiles.",
		FixExample:  "# npm: @company/internal-utils\n# pip: --index-url https://private.example/simple + hash pinning",
		References:  []string{"CWE-1357"},
		Package:     pkg,
		Evidence: []model.Evidence{
			{Kind: "advisory", Label: "Dependency confusion indicator", Content: reason, File: d.Manifest, Line: d.Line},
		},
		Metadata: map[string]any{
			"ecosystem": d.Ecosystem, "package": d.Name, "version": d.Version,
			"manifest": d.Manifest, "classification": "dependency_confusion",
			"direct": d.Direct, "reachable": reach, "reason": reason,
		},
	}
	f.Fingerprint = model.ComputeFingerprint(model.EngineSCA, f.RuleID, d.Manifest,
		fmt.Sprintf("%s:%s@%s", d.Ecosystem, d.Name, d.Version), "depconfusion")
	return f
}

func (st *scanState) aiUnverifiedFinding(d Dependency, ai AIAdvisory) model.Finding {
	sev := normalizeSeverity(ai.Severity)
	if sev == "" {
		sev = model.SeverityMedium
	}
	provider := ai.Provider
	if provider == "" && st.opts.AI != nil {
		provider = st.opts.AI.Name()
	}
	pkg := &model.PackageRef{Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version, Manifest: d.Manifest, Direct: d.Direct}
	f := model.Finding{
		Engine: model.EngineSCA, RuleID: "SCA-AI-ADVISORY", Category: "advisory_research",
		Title:    fmt.Sprintf("AI-reported, unverified advisory for %s %s", d.Name, d.Version),
		Severity: sev, Status: model.StatusNeedsInvestigation, Confidence: 30,
		CWEs: []string{"CWE-1395"}, OWASP: "A06:2021 Vulnerable and Outdated Components",
		Location:    model.Location{File: d.Manifest, Line: d.Line},
		Source:      fmt.Sprintf("%s:%s@%s", d.Ecosystem, d.Name, d.Version),
		Sink:        "ai:" + ai.ID,
		Description: fmt.Sprintf("AI-reported, unverified advisory %s: %s", ai.ID, ai.Summary),
		Impact:      "This advisory has not been cross-checked against OSV, NVD, or KEV and must be verified manually.",
		Remediation: "Cross-check the advisory identifier against OSV, NVD, and the package vendor before acting on it.",
		FixExample:  "Verify the advisory and upgrade the package if confirmed.",
		References:  []string{"AI-reported, unverified"},
		Package:     pkg,
		Evidence: []model.Evidence{
			{Kind: "reasoning", Label: "AI-reported, unverified", Content: fmt.Sprintf("provider: %s\nadvisory: %s\nsummary: %s", provider, ai.ID, ai.Summary)},
		},
		Metadata: map[string]any{
			"ecosystem": d.Ecosystem, "package": d.Name, "version": d.Version,
			"manifest": d.Manifest, "ai_unverified": true, "ai_provider": provider,
			"ai_advisory_id": ai.ID, "classification": "ai_unverified",
			"direct": d.Direct,
		},
	}
	f.Fingerprint = model.ComputeFingerprint(model.EngineSCA, f.RuleID, d.Manifest,
		fmt.Sprintf("%s:%s@%s", d.Ecosystem, d.Name, d.Version), "ai:"+ai.ID)
	return f
}

func upgradeExample(d Dependency, fixed string) string {
	if fixed == "" {
		fixed = "<fixed-version>"
	}
	switch d.Ecosystem {
	case "PyPI":
		return fmt.Sprintf("%s==%s", d.Name, fixed)
	case "npm":
		return fmt.Sprintf("\"%s\": \"%s\"", d.Name, fixed)
	case "Go":
		return fmt.Sprintf("go get %s@v%s", d.Name, strings.TrimPrefix(fixed, "v"))
	case "Maven":
		parts := strings.SplitN(d.Name, ":", 2)
		artifact := d.Name
		if len(parts) == 2 {
			artifact = parts[1]
		}
		return fmt.Sprintf("<artifactId>%s</artifactId>\n<version>%s</version>", artifact, fixed)
	case "RubyGems":
		return fmt.Sprintf("gem '%s', '>= %s'", d.Name, fixed)
	case "Packagist":
		return fmt.Sprintf("\"%s\": \"^%s\"", d.Name, fixed)
	case "crates.io":
		return fmt.Sprintf("%s = \"%s\"", d.Name, fixed)
	}
	return fmt.Sprintf("Upgrade %s to %s", d.Name, fixed)
}

func firstOr(list []string, def string) string {
	if len(list) > 0 && list[0] != "" {
		return list[0]
	}
	return def
}
