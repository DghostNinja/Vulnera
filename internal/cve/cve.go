// Package cve aggregates dependency findings into CVE-centric exposure data
// enriched with vulnerability intelligence: advisory cache (OSV/NVD/offline),
// CISA KEV known-exploited entries, exploit availability and advisory IDs from
// external scanners such as Trivy.
package cve

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"vulnera/internal/model"
)

type Options struct {
	ProjectNames map[string]string
	Advisories   []model.Advisory
	KEV          []model.KEVEntry
	Now          time.Time
}

var cveRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

func isCVE(id string) bool { return cveRe.MatchString(strings.ToUpper(strings.TrimSpace(id))) }

// ClassifyType turns a CVE title/summary into a short vulnerability type label.
func ClassifyType(text string) string {
	h := strings.ToLower(text)
	switch {
	case containsAny(h, "sql injection", "sqli"):
		return "SQL injection"
	case containsAny(h, "cross-site scripting", "cross site scripting", "xss"):
		return "Cross-site scripting"
	case containsAny(h, "remote code execution", "arbitrary code", "code execution", "command injection"):
		return "Remote code execution"
	case containsAny(h, "denial of service", "denial-of-service", " dos", "dos "):
		return "Denial of service"
	case containsAny(h, "path traversal", "directory traversal", "directory traversal"):
		return "Path traversal"
	case containsAny(h, "request smuggling"):
		return "HTTP request smuggling"
	case containsAny(h, "deserialization", "deserialisation", "unsafe deserialization"):
		return "Insecure deserialization"
	case containsAny(h, "prototype pollution"):
		return "Prototype pollution"
	case containsAny(h, "authentication bypass", "auth bypass", "improper authentication"):
		return "Authentication bypass"
	case containsAny(h, "privilege escalation", "permission bypass", "authorization bypass"):
		return "Privilege escalation"
	case containsAny(h, "open redirect", "url redirection"):
		return "Open redirect"
	case containsAny(h, "cross-site request forgery", "csrf"):
		return "CSRF"
	case containsAny(h, "information disclosure", "information exposure", "sensitive data", "data exposure", "leak"):
		return "Information disclosure"
	case containsAny(h, "session", "cookie"):
		return "Session management"
	case containsAny(h, "use after free", "buffer overflow", "memory corruption", "out-of-bounds", "heap overflow"):
		return "Memory corruption"
	case containsAny(h, "xml external entity", "xxe"):
		return "XXE"
	default:
		return "Vulnerable dependency"
	}
}

func containsAny(hay string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(hay, n) {
			return true
		}
	}
	return false
}

func severityRank(s string) int { return model.SeverityRank(strings.ToLower(strings.TrimSpace(s))) }

// Aggregate builds CVE exposure from findings that carry package data.
func Aggregate(findings []model.Finding, opt Options) model.CVEExposure {
	if opt.Now.IsZero() {
		opt.Now = time.Now().UTC()
	}
	advByID := map[string]model.Advisory{}
	for _, a := range opt.Advisories {
		if a.ID != "" {
			advByID[strings.ToUpper(a.ID)] = a
		}
		for _, al := range a.Aliases {
			if al != "" {
				advByID[strings.ToUpper(al)] = a
			}
		}
	}
	kevByCVE := map[string]model.KEVEntry{}
	for _, k := range opt.KEV {
		if k.CVEID != "" {
			kevByCVE[strings.ToUpper(k.CVEID)] = k
		}
	}
	type acc struct {
		info     model.CVEInfo
		aliases  map[string]bool
		sources  map[string]bool
		pkgs     map[string]bool
		projects map[string]model.CVEProject
		sevRank  int
		findings map[string]bool
	}
	items := map[string]*acc{}
	projectStats := map[string]*model.CVEProjectStat{}
	processedFindings := 0
	openFilter := func(f model.Finding) bool {
		if f.Package == nil || strings.TrimSpace(f.Package.Name) == "" {
			return false
		}
		if f.Status == model.StatusRejected || f.Status == model.StatusFixed {
			return false
		}
		return true
	}
	for _, f := range findings {
		if !openFilter(f) {
			continue
		}
		pkg := f.Package
		ids := append([]string{}, pkg.AdvisoryIDs...)
		if len(ids) == 0 {
			if v, ok := f.Metadata["advisory_ids"].([]any); ok {
				for _, x := range v {
					if s, ok := x.(string); ok {
						ids = append(ids, s)
					}
				}
			}
			if v, ok := f.Metadata["advisory_ids"].([]string); ok {
				ids = append(ids, v...)
			}
		}
		// Canonical keys: every CVE ID found, else GHSA/other advisory IDs,
		// else the rule ID so the exposure is never silently dropped.
		var keys []string
		for _, id := range ids {
			id = strings.TrimSpace(id)
			if isCVE(id) {
				keys = append(keys, strings.ToUpper(id))
			}
		}
		if len(keys) == 0 {
			for _, id := range ids {
				id = strings.TrimSpace(id)
				if id != "" {
					keys = append(keys, strings.ToUpper(id))
					break
				}
			}
		}
		if len(keys) == 0 {
			// No CVE or advisory identifier: not a CVE record (for example a
			// typosquat or end-of-life finding). Skip it here.
			continue
		}
		processedFindings++
		// Deduplicate keys within one finding.
		seenKey := map[string]bool{}
		var uniqKeys []string
		for _, k := range keys {
			if !seenKey[k] {
				seenKey[k] = true
				uniqKeys = append(uniqKeys, k)
			}
		}
		projID := f.ProjectID
		projName := opt.ProjectNames[projID]
		if projName == "" {
			projName = projID
		}
		if projName == "" {
			projName = "default"
		}
		for _, key := range uniqKeys {
			a := items[key]
			if a == nil {
				a = &acc{
					info:     model.CVEInfo{CVE: key, Severity: strings.ToLower(f.Severity)},
					aliases:  map[string]bool{},
					sources:  map[string]bool{},
					pkgs:     map[string]bool{},
					projects: map[string]model.CVEProject{},
					findings: map[string]bool{},
					sevRank:  severityRank(f.Severity),
				}
				items[key] = a
			}
			for _, id := range ids {
				id = strings.TrimSpace(id)
				if id == "" {
					continue
				}
				up := strings.ToUpper(id)
				if up != key {
					a.aliases[id] = true
				}
			}
			// Severity: keep the highest reported.
			if r := severityRank(f.Severity); r > a.sevRank {
				a.sevRank = r
				a.info.Severity = strings.ToLower(f.Severity)
			}
			// Advisory enrichment.
			var adv *model.Advisory
			if v, ok := advByID[strings.ToUpper(key)]; ok {
				adv = &v
			} else {
				for al := range a.aliases {
					if v, ok := advByID[strings.ToUpper(al)]; ok {
						adv = &v
						break
					}
				}
			}
			if a.info.Title == "" {
				a.info.Title = strings.TrimSpace(f.Title)
			}
			if adv != nil {
				if strings.TrimSpace(adv.Summary) != "" && a.info.Title == strings.TrimSpace(f.Title) {
					a.info.Title = strings.TrimSpace(adv.Summary)
				} else if a.info.Title == "" {
					a.info.Title = strings.TrimSpace(adv.Summary)
				}
				if adv.Severity != "" && severityRank(adv.Severity) > a.sevRank {
					a.info.Severity = strings.ToLower(adv.Severity)
					a.sevRank = severityRank(adv.Severity)
				}
				if adv.FixedVersion != "" && a.info.FixedVersion == "" {
					a.info.FixedVersion = adv.FixedVersion
				}
				if adv.Published != "" && a.info.Published == "" {
					a.info.Published = adv.Published
				}
				switch strings.ToLower(adv.Source) {
				case "osv":
					a.sources["OSV"] = true
				case "nvd":
					a.sources["NVD"] = true
				case "offline", "offline_intel", "fixture":
					a.sources["Offline advisory feed"] = true
				case "":
				default:
					a.sources[strings.ToUpper(adv.Source[:1])+adv.Source[1:]] = true
				}
			}
			// KEV enrichment.
			if k, ok := kevByCVE[strings.ToUpper(key)]; ok {
				a.info.KEV = true
				a.sources["CISA KEV"] = true
				if strings.TrimSpace(k.RequiredAction) != "" {
					if a.info.Remediation != "" {
						a.info.Remediation += " "
					}
					a.info.Remediation += "CISA KEV required action: " + strings.TrimSpace(k.RequiredAction)
				}
				if strings.Contains(strings.ToLower(k.KnownRansomware), "known") {
					a.info.Ransomware = true
				}
			}
			if pkg.ExploitKnown {
				a.info.Exploited = true
				a.sources["Exploit intelligence"] = true
			}
			// Source heuristics from the reporting engine and advisory IDs.
			switch strings.ToLower(f.Engine) {
			case "tool":
				if strings.HasPrefix(strings.ToUpper(f.RuleID), "TOOL-TRIVY") {
					a.sources["Trivy DB"] = true
				} else {
					a.sources["External tool"] = true
				}
			case "sca":
				a.sources["Built-in SCA"] = true
			}
			for _, id := range ids {
				if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(id)), "GHSA-") {
					a.sources["GitHub Advisory"] = true
				}
			}
			// Package record.
			p := model.CVEPackage{Ecosystem: pkg.Ecosystem, Name: pkg.Name, Version: pkg.Version, FixedVersion: pkg.FixedVersion}
			pk := p.Ecosystem + "|" + p.Name + "|" + p.Version
			if !a.pkgs[pk] {
				a.pkgs[pk] = true
				a.info.Packages = append(a.info.Packages, p)
			}
			if pkg.FixedVersion != "" {
				if a.info.FixedVersion == "" {
					a.info.FixedVersion = pkg.FixedVersion
				} else if compareLoose(pkg.FixedVersion, a.info.FixedVersion) > 0 {
					a.info.FixedVersion = pkg.FixedVersion
				}
			}
			a.projects[projID] = model.CVEProject{ID: projID, Name: projName}
			a.findings[f.ID] = true
			if a.info.FindingID == "" {
				a.info.FindingID = f.ID
			}
			// Project stats.
			ps := projectStats[projID]
			if ps == nil {
				ps = &model.CVEProjectStat{ProjectID: projID, ProjectName: projName}
				projectStats[projID] = ps
			}
			// marker to avoid double counting a finding per project per key later; use finding set on acc per project? Simplest count once per finding occurrence processed.
			_ = ps
		}
	}
	// Finalize items.
	exposure := model.CVEExposure{Items: []model.CVEInfo{}}
	sourceCounts := map[string]int{}
	projectsAll := map[string]bool{}
	for _, a := range items {
		a.info.Aliases = sortedKeys(a.aliases)
		a.info.Sources = sortedKeys(a.sources)
		for _, p := range a.projects {
			a.info.Projects = append(a.info.Projects, p)
			projectsAll[p.ID] = true
		}
		sort.Slice(a.info.Projects, func(i, j int) bool { return a.info.Projects[i].Name < a.info.Projects[j].Name })
		a.info.ProjectCount = len(a.info.Projects)
		sort.Slice(a.info.Packages, func(i, j int) bool {
			if a.info.Packages[i].Name != a.info.Packages[j].Name {
				return a.info.Packages[i].Name < a.info.Packages[j].Name
			}
			return a.info.Packages[i].Version < a.info.Packages[j].Version
		})
		a.info.FindingCount = len(a.findings)
		a.info.Title = cleanCVETitle(a.info.Title)
		a.info.Type = ClassifyType(a.info.Title + " " + a.info.CVE)
		// Remediation sentence.
		var rem []string
		for _, p := range a.info.Packages {
			fixed := p.FixedVersion
			if fixed == "" {
				fixed = a.info.FixedVersion
			}
			if fixed != "" {
				rem = append(rem, fmt.Sprintf("Upgrade %s %s to %s or later.", p.Name, p.Version, fixed))
			} else {
				rem = append(rem, fmt.Sprintf("Update or replace %s %s (no fixed version listed in current intel).", p.Name, p.Version))
			}
		}
		remediation := strings.Join(rem, " ")
		if a.info.Remediation != "" {
			if remediation != "" {
				remediation += " "
			}
			remediation += a.info.Remediation
		}
		a.info.Remediation = remediation
		exposure.Items = append(exposure.Items, a.info)
		for _, s := range a.info.Sources {
			sourceCounts[s]++
		}
		switch a.info.Severity {
		case model.SeverityCritical:
			exposure.Totals.Critical++
		case model.SeverityHigh:
			exposure.Totals.High++
		case model.SeverityMedium:
			exposure.Totals.Medium++
		case model.SeverityLow:
			exposure.Totals.Low++
		}
		if a.info.KEV {
			exposure.Totals.KEV++
		}
		if a.info.Exploited {
			exposure.Totals.Exploited++
		}
		// Per-project stats from finalized item.
		for _, p := range a.info.Projects {
			ps := projectStats[p.ID]
			if ps == nil {
				continue
			}
			ps.CVEs++
			switch a.info.Severity {
			case model.SeverityCritical:
				ps.Critical++
			case model.SeverityHigh:
				ps.High++
			case model.SeverityMedium:
				ps.Medium++
			case model.SeverityLow:
				ps.Low++
			}
			if a.info.KEV {
				ps.KEV++
			}
			if a.info.Exploited {
				ps.Exploited++
			}
			if ps.TopCVE == "" {
				ps.TopCVE = a.info.CVE
			}
		}
	}
	exposure.Totals.Unique = len(exposure.Items)
	exposure.Totals.Findings = processedFindings
	exposure.Totals.Projects = len(projectsAll)
	sort.Slice(exposure.Items, func(i, j int) bool {
		a, b := exposure.Items[i], exposure.Items[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if a.Exploited != b.Exploited {
			return a.Exploited
		}
		if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.ProjectCount != b.ProjectCount {
			return a.ProjectCount > b.ProjectCount
		}
		return a.CVE < b.CVE
	})
	for _, ps := range projectStats {
		exposure.ByProject = append(exposure.ByProject, *ps)
	}
	sort.Slice(exposure.ByProject, func(i, j int) bool {
		a, b := exposure.ByProject[i], exposure.ByProject[j]
		if a.CVEs != b.CVEs {
			return a.CVEs > b.CVEs
		}
		if a.Critical != b.Critical {
			return a.Critical > b.Critical
		}
		return a.ProjectName < b.ProjectName
	})
	for name, n := range sourceCounts {
		exposure.Sources = append(exposure.Sources, model.CVESourceCount{Name: name, Count: n})
	}
	sort.Slice(exposure.Sources, func(i, j int) bool {
		if exposure.Sources[i].Count != exposure.Sources[j].Count {
			return exposure.Sources[i].Count > exposure.Sources[j].Count
		}
		return exposure.Sources[i].Name < exposure.Sources[j].Name
	})
	if exposure.ByProject == nil {
		exposure.ByProject = []model.CVEProjectStat{}
	}
	return exposure
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// compareLoose compares dotted version strings numerically where possible so
// the highest listed fixed version is reported. Non-numeric parts compare
// lexically; the result is only used to pick a display value.
func compareLoose(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y string
		if i < len(as) {
			x = digitsPrefix(as[i])
		}
		if i < len(bs) {
			y = digitsPrefix(bs[i])
		}
		ix, iy := atoiSafe(x), atoiSafe(y)
		if ix != iy {
			if ix > iy {
				return 1
			}
			return -1
		}
	}
	if a > b {
		return 1
	}
	if a < b {
		return -1
	}
	return 0
}

func digitsPrefix(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			break
		}
	}
	return b.String()
}

func atoiSafe(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// cleanCVETitle strips trailing advisory IDs from finding titles such as
// "Vulnerable dependency requests 2.19.0 (GHSA-xxxx)" because the alias is
// already shown separately.
func cleanCVETitle(t string) string {
	t = strings.TrimSpace(t)
	for {
		i := strings.LastIndex(t, " (")
		if i < 0 || !strings.HasSuffix(t, ")") {
			return t
		}
		inner := strings.ToUpper(strings.TrimSuffix(t[i+2:], ")"))
		if strings.HasPrefix(inner, "GHSA-") || strings.HasPrefix(inner, "CVE-") {
			t = strings.TrimSpace(t[:i])
			continue
		}
		return t
	}
}
