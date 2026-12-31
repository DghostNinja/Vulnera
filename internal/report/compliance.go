package report

import (
	"sort"
	"strings"

	"vulnera/internal/model"
)

var owaspTop10 = []struct{ code, name string }{
	{"A01:2021", "Broken Access Control"},
	{"A02:2021", "Cryptographic Failures"},
	{"A03:2021", "Injection"},
	{"A04:2021", "Insecure Design"},
	{"A05:2021", "Security Misconfiguration"},
	{"A06:2021", "Vulnerable and Outdated Components"},
	{"A07:2021", "Identification and Authentication Failures"},
	{"A08:2021", "Software and Data Integrity Failures"},
	{"A09:2021", "Security Logging and Monitoring Failures"},
	{"A10:2021", "Server-Side Request Forgery (SSRF)"},
}

// complianceCategory maps a finding to an OWASP Top 10 2021 code. Explicit
// OWASP fields win; otherwise category, rule and CWE are matched heuristically.
func complianceCategory(f model.Finding) string {
	o := strings.ToUpper(f.OWASP)
	for _, row := range owaspTop10 {
		prefix := strings.Split(row.code, ":")[0] // A01
		if strings.Contains(o, prefix) {
			return row.code
		}
	}
	hay := strings.ToLower(f.Category + " " + f.RuleID + " " + f.Title + " " + strings.Join(f.CWEs, " "))
	switch {
	case strings.Contains(hay, "access") || strings.Contains(hay, "idor") || strings.Contains(hay, "bola") || strings.Contains(hay, "mass assignment") || strings.Contains(hay, "authorization") || strings.Contains(hay, "path traversal") || strings.Contains(hay, "directory traversal") || strings.Contains(hay, "csrf"):
		return "A01:2021"
	case strings.Contains(hay, "crypto") || strings.Contains(hay, "jwt") || strings.Contains(hay, "tls") || strings.Contains(hay, "weak random") || strings.Contains(hay, "cwe-327") || strings.Contains(hay, "cwe-347"):
		return "A02:2021"
	case strings.Contains(hay, "injection") || strings.Contains(hay, "ssti") || strings.Contains(hay, "xss") || strings.Contains(hay, "sql") || strings.Contains(hay, "command") || strings.Contains(hay, "xxe"):
		return "A03:2021"
	case strings.Contains(hay, "secret") || strings.Contains(hay, "hardcoded") || strings.Contains(hay, "credential") || strings.Contains(hay, "auth") || strings.Contains(hay, "password") || strings.Contains(hay, "cwe-798"):
		return "A07:2021"
	case strings.Contains(hay, "misconfig") || strings.Contains(hay, "header") || strings.Contains(hay, "cookie") || strings.Contains(hay, "docker") || strings.Contains(hay, "kubernetes") || strings.Contains(hay, "terraform") || strings.Contains(hay, "cors") || strings.Contains(hay, "tls"):
		return "A05:2021"
	case strings.Contains(hay, "deserial") || strings.Contains(hay, "pickle") || strings.Contains(hay, "integrity") || strings.Contains(hay, "unserialize"):
		return "A08:2021"
	case strings.Contains(hay, "ssrf") || strings.Contains(hay, "cwe-918"):
		return "A10:2021"
	case strings.Contains(hay, "cwe-1395") || strings.Contains(hay, "dependency") || strings.Contains(hay, "typosquat") || strings.Contains(hay, "end-of-life") || strings.Contains(hay, "eol"):
		return "A06:2021"
	case strings.Contains(hay, "race") || strings.Contains(hay, "payment") || strings.Contains(hay, "business logic") || strings.Contains(hay, "design"):
		return "A04:2021"
	case strings.Contains(hay, "log") || strings.Contains(hay, "monitor"):
		return "A09:2021"
	}
	return "A04:2021"
}

// buildCompliance aggregates findings into OWASP Top 10 2021 alignment rows.
// This is a heuristic mapping for reporting, not a certification.
func buildCompliance(findings []model.Finding) []ComplianceRow {
	idx := map[string]*ComplianceRow{}
	var rows []ComplianceRow
	for _, o := range owaspTop10 {
		rows = append(rows, ComplianceRow{Framework: "OWASP Top 10 2021", Control: strings.Split(o.code, ":")[0], Name: o.name})
	}
	for i := range rows {
		idx[strings.Split(rows[i].Control, ":")[0]] = &rows[i]
	}
	// Map full codes to row pointers via code prefix lookup.
	findByCode := func(code string) *ComplianceRow {
		prefix := strings.Split(code, ":")[0]
		if r, ok := idx[prefix]; ok {
			return r
		}
		return nil
	}
	for _, f := range findings {
		row := findByCode(complianceCategory(f))
		if row == nil {
			continue
		}
		row.Findings++
		if f.Status != model.StatusRejected && f.Status != model.StatusFixed {
			row.Open++
		}
		if row.Highest == "" || model.SeverityRank(f.Severity) > model.SeverityRank(row.Highest) {
			row.Highest = f.Severity
		}
	}
	// Deterministic sort by control code.
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Control < rows[j].Control })
	return rows
}
