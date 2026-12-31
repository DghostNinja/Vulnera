package scan

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"vulnera/internal/model"
)

// defaultSLA maps severity to remediation days when no custom policy is set.
func defaultSLA() map[string]int {
	return map[string]int{
		model.SeverityCritical: 7,
		model.SeverityHigh:     14,
		model.SeverityMedium:   30,
		model.SeverityLow:      90,
		model.SeverityInfo:     180,
	}
}

// applyWorkflowDefaults fills due dates from the severity SLA policy and
// derives reproduction proof for HTTP-based findings.
func applyWorkflowDefaults(findings []model.Finding, sla map[string]int, now time.Time) {
	if len(sla) == 0 {
		sla = defaultSLA()
	}
	for i := range findings {
		f := &findings[i]
		if f.DueDate == nil && f.Status != model.StatusRejected && f.Status != model.StatusFixed {
			days := sla[strings.ToLower(f.Severity)]
			if days <= 0 {
				days = sla[model.SeverityLow]
				if days <= 0 {
					days = 90
				}
			}
			base := f.FirstSeen
			if base.IsZero() {
				base = f.CreatedAt
			}
			if base.IsZero() {
				base = now
			}
			due := base.AddDate(0, 0, days)
			f.DueDate = &due
		}
		if f.Proof == nil {
			if p := deriveProof(f); p != nil {
				f.Proof = p
				if f.Verification == nil {
					f.Verification = &model.Verification{Method: "deterministic", VerifiedAt: now, VerifiedBy: "verifier"}
				}
				f.Verification.Checks = append(f.Verification.Checks, model.VerifyCheck{
					Name:   "reproduced_proof",
					Passed: p.Reproduced,
					Detail: fmt.Sprintf("%s %s returned HTTP %d in %dms", p.Method, p.URL, p.StatusCode, p.DurationMS),
				})
			}
		}
	}
}

// deriveProof builds reproduction proof from HTTP evidence recorded by the DAST
// and API security engines. It requires a request evidence block and a URL in
// metadata or the request line.
func deriveProof(f *model.Finding) *model.Proof {
	if f == nil {
		return nil
	}
	var reqEvidence, respEvidence string
	for _, ev := range f.Evidence {
		switch strings.ToLower(ev.Kind) {
		case "request":
			if reqEvidence == "" {
				reqEvidence = ev.Content
			}
		case "response":
			if respEvidence == "" {
				respEvidence = ev.Content
			}
		}
	}
	rawURL, _ := f.Metadata["url"].(string)
	method := "GET"
	reqLine := ""
	if reqEvidence != "" {
		first := strings.SplitN(reqEvidence, "\n", 2)[0]
		parts := strings.Fields(first)
		if len(parts) >= 2 {
			method = strings.ToUpper(parts[0])
			reqLine = first
			if rawURL == "" {
				rawURL = parts[1]
			}
		}
	}
	if rawURL == "" || (!strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://")) {
		if f.Engine != model.EngineDAST && f.Engine != "api" && f.Engine != "apisec" {
			return nil
		}
		if rawURL == "" {
			return nil
		}
	}
	p := &model.Proof{
		Method:     method,
		URL:        rawURL,
		Request:    truncate(reqEvidence, 1500),
		Replayable: method == "GET",
		CheckedAt:  time.Now().UTC(),
	}
	if respEvidence != "" {
		p.ResponseExcerpt = truncate(respEvidence, 900)
		for _, line := range strings.Split(respEvidence, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(strings.ToLower(line), "status:") {
				code := strings.TrimSpace(line[len("status:"):])
				if n, err := strconv.Atoi(code); err == nil {
					p.StatusCode = n
				}
				break
			}
		}
	}
	// Reproduced means we have a concrete request line and an observed response
	// status. This is observed proof, not an exploit claim.
	p.Reproduced = reqLine != "" && p.StatusCode > 0
	return p
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n... (truncated)"
}
