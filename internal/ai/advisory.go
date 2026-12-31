package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"vulnera/internal/engine/sca"
	"vulnera/internal/model"
)

// AdvisoryResearcher implements sca.AdvisoryResearcher using the configured AI
// router. Only package name, ecosystem and version are sent; every call is
// redacted, gated, and audited by the router.
type AdvisoryResearcher struct {
	Router *Router
	UserID string
	ScanID string
}

func (a *AdvisoryResearcher) Name() string {
	if a == nil || a.Router == nil {
		return ""
	}
	infos := a.Router.ProviderInfos()
	for _, p := range infos {
		if p.Usable && p.Name == a.Router.Config().AI.DefaultProvider {
			return p.Name
		}
	}
	if len(infos) > 0 && infos[0].Usable {
		return infos[0].Name
	}
	return "ai"
}

func (a *AdvisoryResearcher) ResearchAdvisories(ctx context.Context, ecosystem, pkg, version string) ([]sca.AIAdvisory, error) {
	if a == nil || a.Router == nil {
		return nil, fmt.Errorf("AI router not configured")
	}
	if !a.Router.HasUsableProvider() {
		return nil, ErrNoProvider
	}
	system := "You are an application security advisory researcher. Return only a JSON array. Each item must have fields: id (CVE, GHSA, OSV, or PYSEC identifier), summary (short text), severity (critical, high, medium, low, or info), and aliases (array of strings). Do not include prose. Do not invent identifiers. If you do not know any advisories, return []."
	prompt := fmt.Sprintf("Package: %s\nEcosystem: %s\nVersion: %s\nList known security advisories that affect this package version.", pkg, ecosystem, version)
	resp, err := a.Router.Complete(ctx, Request{
		Task: "intel", System: system, Prompt: prompt, UserID: a.UserID, ScanID: a.ScanID,
	})
	if err != nil {
		return nil, err
	}
	content := strings.TrimSpace(resp.Content)
	content = stripCodeFence(content)
	start := strings.Index(content, "[")
	end := strings.LastIndex(content, "]")
	if start < 0 || end <= start {
		return nil, fmt.Errorf("AI advisory response was not a JSON array")
	}
	content = content[start : end+1]
	var items []struct {
		ID       string   `json:"id"`
		Summary  string   `json:"summary"`
		Severity string   `json:"severity"`
		Aliases  []string `json:"aliases"`
	}
	if err := json.Unmarshal([]byte(content), &items); err != nil {
		return nil, fmt.Errorf("parse AI advisory response: %w", err)
	}
	out := make([]sca.AIAdvisory, 0, len(items))
	for _, it := range items {
		if strings.TrimSpace(it.ID) == "" {
			continue
		}
		out = append(out, sca.AIAdvisory{
			ID: it.ID, Summary: it.Summary, Severity: it.Severity,
			Aliases: it.Aliases, Provider: resp.Provider,
		})
		if len(out) >= 50 {
			break
		}
	}
	return out, nil
}

func stripCodeFence(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		if idx := strings.Index(s, "\n"); idx >= 0 {
			s = s[idx+1:]
		}
		s = strings.TrimSuffix(strings.TrimSpace(s), "```")
	}
	return strings.TrimSpace(s)
}

// InvestigationReviewer generates redacted AI hypotheses for a finding.
// Results are always recorded as reasoning evidence and never confirm a
// finding.
type InvestigationReviewer struct {
	Router *Router
	UserID string
	ScanID string
}

func (r *InvestigationReviewer) Name() string {
	if r == nil || r.Router == nil {
		return ""
	}
	return "ai"
}

func (r *InvestigationReviewer) ReviewFinding(ctx context.Context, f model.Finding, excerpt string) (string, error) {
	if r == nil || r.Router == nil {
		return "", fmt.Errorf("AI router not configured")
	}
	if !r.Router.HasUsableProvider() {
		return "", ErrNoProvider
	}
	system := "You are an application security analyst. Use only the supplied evidence. Return concise hypotheses as short lines beginning with '- '. Do not claim a finding is confirmed without deterministic evidence. Do not invent files or code. Never repeat secrets."
	var b strings.Builder
	fmt.Fprintf(&b, "Finding: %s (%s)\nRule: %s\nCategory: %s\nSeverity: %s\nStatus: %s\nLocation: %s:%d\n",
		f.Title, f.ID, f.RuleID, f.Category, f.Severity, f.Status, f.Location.File, f.Location.Line)
	if f.Description != "" {
		fmt.Fprintf(&b, "Description: %s\n", f.Description)
	}
	if f.Source != "" {
		fmt.Fprintf(&b, "Source: %s\n", f.Source)
	}
	if f.Sink != "" {
		fmt.Fprintf(&b, "Sink: %s\n", f.Sink)
	}
	if excerpt != "" {
		fmt.Fprintf(&b, "Code excerpt (redacted, at most 120 lines):\n%s\n", excerpt)
	}
	b.WriteString("List hypotheses and the evidence needed to confirm or reject this finding.")
	resp, err := r.Router.Complete(ctx, Request{
		Task: "reasoning", System: system, Prompt: b.String(), UserID: r.UserID, ScanID: r.ScanID,
	})
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(resp.Content), nil
}
