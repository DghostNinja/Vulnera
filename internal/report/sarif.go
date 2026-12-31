package report

import (
	"encoding/json"
	"strings"

	"vulnera/internal/model"
)

type sarifReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name,omitempty"`
	ShortDescription map[string]string `json:"shortDescription,omitempty"`
	FullDescription  map[string]string `json:"fullDescription,omitempty"`
	Help             map[string]string `json:"help,omitempty"`
	Properties       map[string]any    `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             map[string]string `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation map[string]string `json:"artifactLocation"`
	Region           map[string]int    `json:"region,omitempty"`
}

func sarifLevel(severity string) string {
	switch severity {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func buildSARIF(doc *Document) ([]byte, error) {
	findings := doc.Findings
	if len(findings) == 0 && len(doc.TopFindings) > 0 {
		findings = doc.TopFindings
	}
	rules := []sarifRule{}
	ruleIdx := map[string]int{}
	results := []sarifResult{}
	for _, f := range findings {
		ruleID := f.RuleID
		if ruleID == "" {
			ruleID = f.Category
		}
		idx, ok := ruleIdx[ruleID]
		if !ok {
			idx = len(rules)
			ruleIdx[ruleID] = idx
			desc := f.Description
			if desc == "" {
				desc = f.Title
			}
			rule := sarifRule{
				ID:               ruleID,
				Name:             sanitizeSARIFName(ruleID),
				ShortDescription: map[string]string{"text": nonEmpty(f.Title, ruleID)},
				FullDescription:  map[string]string{"text": nonEmpty(desc, ruleID)},
				Properties: map[string]any{
					"category": f.Category,
					"severity": f.Severity,
					"tags":     append([]string{"security", f.Category}, f.CWEs...),
				},
			}
			if f.Remediation != "" {
				rule.Help = map[string]string{"text": f.Remediation}
			}
			rules = append(rules, rule)
		}
		msg := f.Title
		if f.Description != "" {
			msg = f.Title + ": " + f.Description
		}
		if f.Remediation != "" {
			msg += " Remediation: " + f.Remediation
		}
		res := sarifResult{
			RuleID:    ruleID,
			RuleIndex: idx,
			Level:     sarifLevel(f.Severity),
			Message:   map[string]string{"text": strings.TrimSpace(msg)},
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash": f.Fingerprint,
			},
			Properties: map[string]any{
				"severity":   f.Severity,
				"status":     f.Status,
				"confidence": f.Confidence,
				"engine":     f.Engine,
				"category":   f.Category,
			},
		}
		if f.Location.File != "" {
			phys := sarifPhysical{
				ArtifactLocation: map[string]string{"uri": f.Location.File},
			}
			if f.Location.Line > 0 {
				region := map[string]int{"startLine": f.Location.Line}
				if f.Location.EndLine > 0 && f.Location.EndLine >= f.Location.Line {
					region["endLine"] = f.Location.EndLine
				}
				phys.Region = region
			}
			res.Locations = []sarifLocation{{PhysicalLocation: phys}}
		}
		results = append(results, res)
	}
	rep := sarifReport{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "Vulnera",
				Version:        "1.0.0",
				InformationURI: "https://github.com/anomalyco/opencode",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	return ensureNewline(b), nil
}

func nonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func sanitizeSARIFName(s string) string {
	var b strings.Builder
	for i, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || (i > 0 && r == '.') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "rule"
	}
	return b.String()
}
