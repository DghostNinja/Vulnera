package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"vulnera/internal/engine/sca"
)

// CycloneDX 1.5 JSON structures (minimal but valid subset).
type cdxBOM struct {
	BOMFormat       string         `json:"bomFormat"`
	SpecVersion     string         `json:"specVersion"`
	SerialNum       string         `json:"serialNumber,omitempty"`
	Version         int            `json:"version"`
	Metadata        cdxMetadata    `json:"metadata"`
	Components      []cdxComponent `json:"components"`
	Vulnerabilities []cdxVuln      `json:"vulnerabilities,omitempty"`
}

type cdxMetadata struct {
	Timestamp string       `json:"timestamp"`
	Tools     []cdxTool    `json:"tools"`
	Component cdxComponent `json:"component"`
}

type cdxTool struct {
	Vendor  string `json:"vendor,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cdxComponent struct {
	Type       string        `json:"type"`
	BOMRef     string        `json:"bom-ref,omitempty"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	Group      string        `json:"group,omitempty"`
	Purl       string        `json:"purl,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxVuln struct {
	ID          string        `json:"id"`
	Description string        `json:"description,omitempty"`
	Ratings     []cdxRating   `json:"ratings,omitempty"`
	Affects     []cdxAffect   `json:"affects,omitempty"`
	Advisories  []cdxAdvisory `json:"advisories,omitempty"`
	Properties  []cdxProperty `json:"properties,omitempty"`
}

type cdxRating struct {
	Severity string `json:"severity,omitempty"`
}

type cdxAffect struct {
	Ref string `json:"ref"`
}

type cdxAdvisory struct {
	Title string `json:"title,omitempty"`
}

func ecosystemType(ecosystem string) string {
	switch strings.ToLower(ecosystem) {
	case "pypi", "npm", "maven", "nuget", "cargo", "gem", "composer":
		return "library"
	}
	return "library"
}

func purlFor(ecosystem, name, version string) string {
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	var prefix string
	switch eco {
	case "pypi":
		prefix = "pypi"
	case "npm", "node", "javascript":
		prefix = "npm"
	case "maven", "java":
		prefix = "maven"
	case "nuget", "dotnet":
		prefix = "nuget"
	case "rubygems", "gem", "ruby":
		prefix = "gem"
	case "cargo", "rust":
		prefix = "cargo"
	case "packagist", "composer", "php":
		prefix = "composer"
	case "go", "golang":
		prefix = "golang"
	default:
		prefix = "generic"
	}
	if prefix == "generic" {
		return fmt.Sprintf("pkg:generic/%s@%s", name, version)
	}
	if prefix == "maven" || prefix == "composer" {
		// group/name form when present
		return fmt.Sprintf("pkg:%s/%s@%s", prefix, strings.ReplaceAll(name, ":", "/"), version)
	}
	return fmt.Sprintf("pkg:%s/%s@%s", prefix, name, version)
}

// buildSBOM renders a CycloneDX 1.5 JSON bill of materials for the project,
// listing every dependency parsed from manifests and lockfiles plus known
// vulnerabilities from the scan findings.
func buildSBOM(doc *Document, in Input) ([]byte, error) {
	root := ""
	projectName := "project"
	if in.Project != nil {
		root = in.Project.Path
		if in.Project.Name != "" {
			projectName = in.Project.Name
		}
	}
	if root == "" {
		root = in.Scan.Path
	}
	var deps []sca.Dependency
	if root != "" {
		if list, err := sca.ListDependencies(root, sca.Options{}); err == nil {
			deps = list
		}
	}
	// Fall back to packages seen in findings when manifests cannot be read.
	type key struct{ eco, name, version string }
	seen := map[string]bool{}
	var comps []cdxComponent
	addComp := func(eco, name, version, manifest string, direct bool) string {
		p := purlFor(eco, name, version)
		if seen[p] {
			return p
		}
		seen[p] = true
		var props []cdxProperty
		if manifest != "" {
			props = append(props, cdxProperty{Name: "vulnera:manifest", Value: manifest})
		}
		props = append(props, cdxProperty{Name: "vulnera:direct", Value: fmt.Sprintf("%t", direct)})
		comps = append(comps, cdxComponent{
			Type: ecosystemType(eco), BOMRef: p, Name: name, Version: version, Purl: p, Properties: props,
		})
		return p
	}
	for _, d := range deps {
		addComp(d.Ecosystem, d.Name, d.Version, d.Manifest, d.Direct)
	}
	for _, f := range doc.Findings {
		if f.Package != nil && f.Package.Name != "" {
			addComp(f.Package.Ecosystem, f.Package.Name, f.Package.Version, f.Package.Manifest, f.Package.Direct)
		}
	}
	sort.Slice(comps, func(i, j int) bool { return comps[i].Purl < comps[j].Purl })
	// dedupe vulnerability entries by advisory id + package ref
	vulnSeen := map[string]bool{}
	var vulns []cdxVuln
	for _, f := range doc.Findings {
		if f.Package == nil || f.Package.Name == "" {
			continue
		}
		ref := purlFor(f.Package.Ecosystem, f.Package.Name, f.Package.Version)
		ids := f.Package.AdvisoryIDs
		if len(ids) == 0 {
			ids = []string{f.RuleID}
		}
		for _, id := range ids {
			k := id + "|" + ref
			if vulnSeen[k] {
				continue
			}
			vulnSeen[k] = true
			v := cdxVuln{
				ID:          id,
				Description: f.Title,
				Ratings:     []cdxRating{{Severity: strings.ToLower(f.Severity)}},
				Affects:     []cdxAffect{{Ref: ref}},
				Properties: []cdxProperty{
					{Name: "vulnera:finding_id", Value: f.ID},
					{Name: "vulnera:fixed_version", Value: f.Package.FixedVersion},
				},
			}
			if f.Description != "" {
				v.Description = f.Description
			}
			vulns = append(vulns, v)
		}
	}
	sort.Slice(vulns, func(i, j int) bool {
		if vulns[i].ID != vulns[j].ID {
			return vulns[i].ID < vulns[j].ID
		}
		return vulns[i].Affects[0].Ref < vulns[j].Affects[0].Ref
	})
	ts := doc.GeneratedAt.UTC().Format(time.RFC3339)
	if ts == "1970-01-01T00:00:00Z" {
		ts = time.Unix(0, 0).UTC().Format(time.RFC3339)
	}
	bom := cdxBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: cdxMetadata{
			Timestamp: ts,
			Tools:     []cdxTool{{Vendor: "Vulnera", Name: "Vulnera AppSec Platform", Version: "1.0.0"}},
			Component: cdxComponent{Type: "application", BOMRef: "project:" + projectName, Name: projectName},
		},
		Components:      comps,
		Vulnerabilities: vulns,
	}
	if comps == nil {
		comps = []cdxComponent{}
		bom.Components = comps
	}
	out, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		return nil, err
	}
	return ensureNewline(out), nil
}
