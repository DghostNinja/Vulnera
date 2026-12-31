package secrets

import (
	"math"
	"regexp"
	"strings"
)

type Detector struct {
	ID          string
	RuleID      string
	Title       string
	Severity    string
	Confirmed   bool
	PrivateKey  bool
	Description string
	Remediation string
	FixExample  string
	Pattern     *regexp.Regexp
	Group       int
	Check       func(value string) bool
}

type Match struct {
	Detector     *Detector
	Value        string
	Start        int
	End          int
	Line         int
	RawLine      string
	Redacted     string
	RedactedLine string
}

var placeholderTokens = []string{
	"example", "changeme", "your_", "your-", "yourkey", "xxxx", "${", "dummy",
	"sample", "test", "placeholder", "replace_me", "replaceme", "insert_",
	"<your", "not_a_secret", "redacted", "todo",
}

var Detectors = []*Detector{
	{
		ID: "aws_access_key", RuleID: "SEC-AWS-AK", Title: "AWS access key ID exposed",
		Severity: "critical", Confirmed: true,
		Description: "An AWS access key identifier was found in source. Access keys are long-lived credentials that can be used to access cloud resources.",
		Remediation: "Revoke the key in AWS IAM immediately, rotate credentials, and load secrets from environment variables or a secrets manager instead of committing them.",
		FixExample:  "import os\n\nAWS_ACCESS_KEY_ID = os.environ[\"AWS_ACCESS_KEY_ID\"]",
		Pattern:     regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	},
	{
		ID: "github_token", RuleID: "SEC-GITHUB-TOKEN", Title: "GitHub token exposed",
		Severity: "critical", Confirmed: true,
		Description: "A GitHub personal access token or installation token was found. It may grant read or write access to repositories.",
		Remediation: "Revoke the token in GitHub settings, rotate it, and inject it from the environment or a secret manager.",
		FixExample:  "const token = process.env.GITHUB_TOKEN;",
		Pattern:     regexp.MustCompile(`\b(?:(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
	},
	{
		ID: "gitlab_token", RuleID: "SEC-GITLAB-TOKEN", Title: "GitLab token exposed",
		Severity: "high", Confirmed: true,
		Description: "A GitLab personal access token was found in source.",
		Remediation: "Revoke and rotate the token, then load it from environment configuration at runtime.",
		FixExample:  "export GITLAB_TOKEN=... # load from secret manager",
		Pattern:     regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`),
	},
	{
		ID: "slack_token", RuleID: "SEC-SLACK-TOKEN", Title: "Slack token exposed",
		Severity: "high", Confirmed: true,
		Description: "A Slack API token was found in source.",
		Remediation: "Revoke the token in the Slack app dashboard and rotate it through environment-based configuration.",
		FixExample:  "SLACK_TOKEN = process.env.SLACK_TOKEN",
		Pattern:     regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
	},
	{
		ID: "stripe_key", RuleID: "SEC-STRIPE-KEY", Title: "Stripe live key exposed",
		Severity: "critical", Confirmed: true,
		Description: "A Stripe live secret or restricted key was found. Live keys can create charges and read customer data.",
		Remediation: "Roll the key in the Stripe dashboard immediately and store the replacement in a secret manager.",
		FixExample:  "stripe.api_key = os.environ[\"STRIPE_SECRET_KEY\"]",
		Pattern:     regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b`),
	},
	{
		ID: "google_api_key", RuleID: "SEC-GOOGLE-API-KEY", Title: "Google API key exposed",
		Severity: "high", Confirmed: true,
		Description: "A Google API key was found in source.",
		Remediation: "Restrict and rotate the key in Google Cloud Console, and load it from environment variables.",
		FixExample:  "GOOGLE_API_KEY = os.environ[\"GOOGLE_API_KEY\"]",
		Pattern:     regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
	},
	{
		ID: "anthropic_key", RuleID: "SEC-ANTHROPIC-KEY", Title: "Anthropic API key exposed",
		Severity: "critical", Confirmed: true,
		Description: "An Anthropic API key was found in source.",
		Remediation: "Revoke the key in the Anthropic console and inject the new key via environment variables or a secret manager.",
		FixExample:  "client = Anthropic(api_key=os.environ[\"ANTHROPIC_API_KEY\"])",
		Pattern:     regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`),
	},
	{
		ID: "openai_key", RuleID: "SEC-OPENAI-KEY", Title: "OpenAI API key exposed",
		Severity: "critical", Confirmed: true,
		Description: "An OpenAI style secret key was found in source.",
		Remediation: "Revoke the key in the provider dashboard and load the replacement from the environment.",
		FixExample:  "client = OpenAI(api_key=os.environ[\"OPENAI_API_KEY\"])",
		Pattern:     regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`),
	},
	{
		ID: "jwt", RuleID: "SEC-JWT", Title: "JSON Web Token in source",
		Severity: "high", Confirmed: true,
		Description: "A serialized JWT was found in source. Tokens in repositories can be replayed if not expired or revoked.",
		Remediation: "Remove the token from source, avoid committing issued tokens, and use short-lived tokens injected at runtime.",
		FixExample:  "token = os.environ[\"SERVICE_TOKEN\"]",
		Pattern:     regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
	},
	{
		ID: "private_key", RuleID: "SEC-PRIVATE-KEY", Title: "Private key material committed",
		Severity: "critical", Confirmed: true, PrivateKey: true,
		Description: "A PEM private key block was found in the repository. Private keys must never be distributed in source.",
		Remediation: "Treat the key as compromised, revoke or rotate it, and store keys in a secrets manager or mounted secret volume.",
		FixExample:  "key = open(os.environ[\"TLS_KEY_PATH\"]).read()",
		Pattern:     regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
	},
	{
		ID: "database_uri", RuleID: "SEC-DB-URI", Title: "Database URI with embedded credentials",
		Severity: "high", Confirmed: true,
		Description: "A database connection URI containing a username and password was found.",
		Remediation: "Rotate the database password and pass connection details through environment variables or a secret manager.",
		FixExample:  "DATABASE_URL = os.environ[\"DATABASE_URL\"]",
		Pattern:     regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:'"<>]+:[^\s@'"<>]+@[^\s'"<>]+`),
	},
	{
		ID: "basic_auth_url", RuleID: "SEC-BASIC-AUTH-URL", Title: "Basic credentials embedded in URL",
		Severity: "high", Confirmed: true,
		Description: "A URL contains embedded basic authentication credentials.",
		Remediation: "Remove credentials from the URL, rotate them, and use headers or a secret manager at runtime.",
		FixExample:  "url = os.environ[\"SERVICE_URL\"]  # credentials sent via Authorization header",
		Pattern:     regexp.MustCompile(`(?i)\bhttps?://[^\s:'"<>/@]+:[^\s@'"<>]+@[^\s'"<>]+`),
	},
}

var genericAssignRe = regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth[_-]?key|client[_-]?secret)\b\s*[:=]\s*["']([^"'\s]{12,})["']`)

var GenericDetector = &Detector{
	ID: "generic_secret", RuleID: "SEC-GENERIC", Title: "High entropy hardcoded secret",
	Severity: "high", Confirmed: false,
	Description: "A variable named like a credential is assigned a high entropy string literal.",
	Remediation: "Move the value into an environment variable or secrets manager and rotate it if it was ever real.",
	FixExample:  "API_KEY = os.environ[\"API_KEY\"]",
}

func AllDetectors() []*Detector {
	out := make([]*Detector, 0, len(Detectors)+1)
	out = append(out, Detectors...)
	out = append(out, GenericDetector)
	return out
}

func DetectorByID(id string) *Detector {
	for _, d := range AllDetectors() {
		if d.ID == id || d.RuleID == id {
			return d
		}
	}
	return nil
}

func Allowlisted(value string) bool {
	lv := strings.ToLower(value)
	for _, p := range placeholderTokens {
		if strings.Contains(lv, p) {
			return true
		}
	}
	if strings.HasPrefix(lv, "<") && strings.HasSuffix(lv, ">") {
		return true
	}
	if strings.HasPrefix(lv, "{{") || strings.HasPrefix(lv, "%(") || strings.HasPrefix(lv, "$") {
		return true
	}
	if strings.Trim(lv, "0123456789abcdef") == "" {
		return true // all hex small could still be secret, but placeholder guards
	}
	return false
}

func Entropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := map[rune]int{}
	for _, r := range s {
		freq[r]++
	}
	var e float64
	n := float64(len([]rune(s)))
	for _, c := range freq {
		p := float64(c) / n
		e -= p * math.Log2(p)
	}
	return e
}

// DetectLine finds all secret matches on a single line, skipping overlaps and
// placeholder values. Specific detectors take precedence over generic entropy.
func DetectLine(line string) []Match {
	var matches []Match
	var occupied []span
	for _, d := range Detectors {
		locs := d.Pattern.FindAllStringSubmatchIndex(line, -1)
		for _, loc := range locs {
			grp := d.Group
			if grp*2+1 >= len(loc) {
				grp = 0
			}
			start, end := loc[grp*2], loc[grp*2+1]
			if start < 0 || end <= start {
				continue
			}
			val := line[start:end]
			if d.Check != nil && !d.Check(val) {
				continue
			}
			if hasOverlap(occupied, start, end) {
				continue
			}
			occupied = append(occupied, span{start, end})
			m := Match{Detector: d, Value: val, Start: start, End: end, RawLine: line}
			m.Redacted = RedactValue(val, d)
			m.RedactedLine = line[:start] + m.Redacted + line[end:]
			matches = append(matches, m)
		}
	}
	// Generic entropy-assigned secret.
	for _, loc := range genericAssignRe.FindAllStringSubmatchIndex(line, -1) {
		if len(loc) < 4 {
			continue
		}
		start, end := loc[2], loc[3]
		if hasOverlap(occupied, start, end) {
			continue
		}
		val := line[start:end]
		if len(val) < 12 || Allowlisted(val) || Entropy(val) < 4.2 {
			continue
		}
		// Skip values that are obvious code / paths / URLs.
		lv := strings.ToLower(val)
		if strings.Contains(lv, "://") || strings.Contains(val, "/") && strings.Count(val, "/") > 2 {
			continue
		}
		m := Match{Detector: GenericDetector, Value: val, Start: start, End: end, RawLine: line}
		m.Redacted = RedactValue(val, GenericDetector)
		m.RedactedLine = line[:start] + m.Redacted + line[end:]
		matches = append(matches, m)
		occupied = append(occupied, span{start, end})
	}
	return matches
}

type span struct{ start, end int }

func hasOverlap(occupied []span, start, end int) bool {
	for _, s := range occupied {
		if start < s.end && end > s.start {
			return true
		}
	}
	return false
}

// RedactValue masks a secret value. Private keys are fully masked. Otherwise
// the first 4 and last 2 characters are kept.
func RedactValue(value string, d *Detector) string {
	if d != nil && d.PrivateKey {
		return "****[REDACTED PRIVATE KEY]****"
	}
	r := []rune(value)
	if len(r) <= 8 {
		return "****"
	}
	prefix := 4
	suffix := 2
	return string(r[:prefix]) + "****" + string(r[len(r)-suffix:])
}

// RedactLine replaces every detected secret value on the line.
func RedactLine(line string) string {
	ms := DetectLine(line)
	if len(ms) == 0 {
		return line
	}
	out := line
	// Replace from right to left to keep offsets valid.
	for i := len(ms) - 1; i >= 0; i-- {
		m := ms[i]
		if m.Start >= 0 && m.End <= len(out) && m.End >= m.Start {
			out = out[:m.Start] + m.Redacted + out[m.End:]
		}
	}
	return out
}
