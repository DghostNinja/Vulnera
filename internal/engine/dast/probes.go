package dast

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"vulnera/internal/engine/secrets"
	"vulnera/internal/model"
)

// Exchange is one observed HTTP request/response pair used by probes and
// evidence generation.
type Exchange struct {
	Method      string
	URL         string
	ReqHeaders  map[string]string
	ReqBody     string
	Status      int
	RespHeaders http.Header
	RespCookies []*http.Cookie
	Body        string
}

// ProbeFunc sends a request with the probe value substituted into the target
// parameter and returns the observed exchange.
type ProbeFunc func(ctx context.Context, value string) (*Exchange, error)

type sqlSignature struct {
	name string
	re   *regexp.Regexp
}

var sqlSignatures = []sqlSignature{
	{"sqlite", regexp.MustCompile(`(?i)(sqlite3?[^\n]{0,40}(error|syntax)|near\s+".{0,40}"\s*:\s*syntax error|SQLITE_ERROR)`)},
	{"mysql", regexp.MustCompile(`(?i)(you have an error in your sql syntax|mysql_fetch|mysqli_|warning:\s*mysql|mysql server version)`)},
	{"postgresql", regexp.MustCompile(`(?i)(pg_query\(\)|postgresql.*error|syntax error at or near|unterminated quoted string at or near|psql:)`)},
	{"mssql", regexp.MustCompile(`(?i)(microsoft ole db provider for sql server|unclosed quotation mark after the character string|incorrect syntax near|sqlserver jdbc)`)},
	{"oracle", regexp.MustCompile(`(?i)(ora-\d{5}|oracle error|quoted string not properly terminated|ojdbc)`)},
}

var redirectParamNames = map[string]bool{
	"next": true, "redirect": true, "redirect_uri": true, "redirect_url": true,
	"url": true, "return": true, "returnurl": true, "return_url": true,
	"to": true, "dest": true, "destination": true, "target": true,
	"continue": true, "callback": true, "goto": true, "forward": true, "r": true,
}

var fileParamNames = map[string]bool{
	"file": true, "filename": true, "filepath": true, "path": true, "dir": true,
	"directory": true, "page": true, "template": true, "doc": true, "document": true,
	"download": true, "img": true, "image": true, "attachment": true, "resource": true,
	"include": true, "load": true, "name": true, "file_name": true, "file_path": true,
}

func isRedirectParam(name string) bool {
	return redirectParamNames[strings.ToLower(strings.TrimSpace(name))]
}

func isFileParam(name string) bool {
	return fileParamNames[strings.ToLower(strings.TrimSpace(name))]
}

func sensitiveHeader(name string) bool {
	l := strings.ToLower(name)
	switch l {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key", "x-auth-token":
		return true
	}
	return strings.Contains(l, "token") || strings.Contains(l, "secret") || strings.Contains(l, "password")
}

// RedactHeaders returns a copy of headers with secrets masked.
func RedactHeaders(h map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		if sensitiveHeader(k) {
			out[k] = "****"
		} else {
			out[k] = v
		}
	}
	return out
}

func formatRequest(ex *Exchange) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", ex.Method, ex.URL)
	keys := make([]string, 0, len(ex.ReqHeaders))
	for k := range ex.ReqHeaders {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := ex.ReqHeaders[k]
		if sensitiveHeader(k) {
			v = "****"
		}
		fmt.Fprintf(&b, "%s: %s\n", k, v)
	}
	if ex.ReqBody != "" {
		b.WriteString("\n")
		b.WriteString(capText(secrets.RedactText(ex.ReqBody), 2000))
	}
	return strings.TrimRight(b.String(), "\n")
}

func formatResponse(ex *Exchange) string {
	var b strings.Builder
	fmt.Fprintf(&b, "status: %d\n", ex.Status)
	keys := make([]string, 0, len(ex.RespHeaders))
	for k := range ex.RespHeaders {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		vals := ex.RespHeaders[k]
		if sensitiveHeader(k) {
			fmt.Fprintf(&b, "%s: ****\n", k)
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	b.WriteString("\n")
	b.WriteString(capText(secrets.RedactText(ex.Body), 2000))
	return strings.TrimRight(b.String(), "\n")
}

// FormatRequest renders an exchange request as redacted evidence text.
func FormatRequest(ex *Exchange) string { return formatRequest(ex) }

// FormatResponse renders an exchange response as redacted evidence text.
func FormatResponse(ex *Exchange) string { return formatResponse(ex) }

func capText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 0 {
		return ""
	}
	return s[:max] + "\n[truncated]"
}

func exchangePath(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil && u.Path != "" {
		return u.Path
	}
	return rawURL
}

func probeFinding(category, ruleID, title, severity, param, payload, token, desc string, ex *Exchange, deterministic bool) model.Finding {
	path := exchangePath(ex.URL)
	method := ex.Method
	f := model.Finding{
		Engine:      model.EngineDAST,
		RuleID:      ruleID,
		Category:    category,
		Title:       title,
		Severity:    severity,
		Status:      model.StatusConfirmed,
		Confidence:  95,
		Location:    model.Location{File: path},
		Source:      method,
		Sink:        param,
		Description: desc,
		Impact:      "An attacker can exploit this behavior through a crafted request to the endpoint.",
		Remediation: "Validate and encode input on the server, use parameterized queries, restrict redirect targets and filesystem paths, and return safe error messages.",
		References:  []string{"OWASP Web Security Testing Guide"},
		Evidence: []model.Evidence{
			{Kind: "request", Label: "Request", Content: formatRequest(ex)},
			{Kind: "response", Label: "Response", Content: formatResponse(ex), Redacted: true},
		},
		Metadata: map[string]any{
			"url": ex.URL, "method": method, "param": param, "payload": payload,
			"deterministic": deterministic,
		},
	}
	if !deterministic {
		f.Status = model.StatusHighConfidence
		f.Confidence = 80
	}
	if token != "" {
		f.Metadata["verify_token"] = token
	}
	f.Fingerprint = model.ComputeFingerprint(f.Engine, f.RuleID, path, method, param)
	return f
}

func sqlErrorSignature(body string) (string, string) {
	for _, sig := range sqlSignatures {
		if m := sig.re.FindString(body); m != "" {
			return sig.name, m
		}
	}
	return "", ""
}

// ProbeParameter runs the safe DAST probes (reflected XSS, SQL error
// injection, open redirect, path traversal) for one parameter. It is shared by
// the DAST and API security engines.
func ProbeParameter(ctx context.Context, name, original string, do ProbeFunc) []model.Finding {
	var findings []model.Finding
	name = strings.TrimSpace(name)
	if name == "" || do == nil {
		return findings
	}
	// Reflected XSS marker probe.
	marker := "<vx" + model.RandomToken(4) + ">"
	if ex, err := do(ctx, marker); err == nil && ex != nil {
		if strings.Contains(ex.Body, marker) {
			findings = append(findings, probeFinding(
				"xss", "DAST-XSS-REFLECTED", "Reflected cross-site scripting", model.SeverityHigh,
				name, marker, marker,
				fmt.Sprintf("Parameter %q reflected an unencoded HTML marker in the response.", name),
				ex, true,
			))
		}
	}
	// SQL error signature probe.
	sqliPayload := original + "'"
	if ex, err := do(ctx, sqliPayload); err == nil && ex != nil {
		if sigName, sigText := sqlErrorSignature(ex.Body); sigText != "" {
			skip := false
			if base, berr := do(ctx, original); berr == nil && base != nil {
				if _, baseSig := sqlErrorSignature(base.Body); baseSig != "" {
					skip = true
				}
			}
			if !skip {
				f := probeFinding(
					"sql_injection", "DAST-SQLI-ERROR", "SQL injection error response", model.SeverityHigh,
					name, sqliPayload, sigText,
					fmt.Sprintf("Parameter %q triggered a %s database error signature.", name, sigName),
					ex, true,
				)
				findings = append(findings, f)
			}
		}
	}
	// Open redirect probe.
	if isRedirectParam(name) {
		for _, target := range []string{"//evil.example", "https://evil.example"} {
			ex, err := do(ctx, target)
			if err != nil || ex == nil {
				continue
			}
			loc := strings.ToLower(strings.TrimSpace(ex.RespHeaders.Get("Location")))
			if loc != "" && strings.Contains(loc, "evil.example") {
				findings = append(findings, probeFinding(
					"open_redirect", "DAST-OPEN-REDIRECT", "Open redirect", model.SeverityMedium,
					name, target, "evil.example",
					fmt.Sprintf("Parameter %q controlled the Location header to an external host.", name),
					ex, true,
				))
				break
			}
		}
	}
	// Path traversal probe.
	if isFileParam(name) {
		payload := "../../../../../../../../etc/passwd"
		if ex, err := do(ctx, payload); err == nil && ex != nil {
			for _, proof := range []string{"root:x:0:0", "root:*:0:0", "root::0:0"} {
				if strings.Contains(ex.Body, proof) {
					findings = append(findings, probeFinding(
						"path_traversal", "DAST-PATH-TRAVERSAL", "Path traversal", model.SeverityHigh,
						name, payload, proof,
						fmt.Sprintf("Parameter %q returned the contents of /etc/passwd.", name),
						ex, true,
					))
					break
				}
			}
		}
	}
	return findings
}
