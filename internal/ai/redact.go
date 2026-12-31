package ai

import (
	"regexp"
	"strings"

	"vulnera/internal/engine/secrets"
)

var (
	emailRe        = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	envSecretRe    = regexp.MustCompile(`(?i)^(\s*(?:export\s+)?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS|PASSWORD|CREDENTIAL)[A-Z0-9_]*\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s#]+)`)
	bearerRe       = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-~/+=]+`)
	cookieHeaderRe = regexp.MustCompile(`(?i)^(\s*(?:Set-)?Cookie\s*:\s*).*$`)
	privateKeyRe   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// Redact removes secrets, private keys, emails, bearer tokens, cookies, and
// secret-looking env assignments from text. It returns the redacted text and
// the number of redactions performed.
func Redact(text string) (string, int) {
	if text == "" {
		return text, 0
	}
	count := 0
	out := text
	if locs := privateKeyRe.FindAllStringIndex(out, -1); len(locs) > 0 {
		count += len(locs)
		out = privateKeyRe.ReplaceAllString(out, "****[REDACTED PRIVATE KEY]****")
	}
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		orig := line
		if m := secrets.DetectLine(line); len(m) > 0 {
			count += len(m)
			line = secrets.RedactLine(line)
		}
		if bearerRe.MatchString(line) {
			count += len(bearerRe.FindAllString(line, -1))
			line = bearerRe.ReplaceAllString(line, "Bearer ****")
		}
		if cookieHeaderRe.MatchString(line) {
			count++
			line = cookieHeaderRe.ReplaceAllString(line, "${1}****")
		}
		if envSecretRe.MatchString(line) {
			if m := envSecretRe.FindStringSubmatch(line); m != nil {
				val := m[2]
				if !strings.Contains(val, "****") && !strings.HasPrefix(val, "[") && !strings.HasPrefix(val, "$") && !strings.HasPrefix(val, "${") {
					count++
					line = envSecretRe.ReplaceAllString(line, "${1}****")
				}
			}
		}
		if emailRe.MatchString(line) {
			count += len(emailRe.FindAllString(line, -1))
			line = emailRe.ReplaceAllString(line, "[email]")
		}
		if line != orig {
			lines[i] = line
		}
	}
	return strings.Join(lines, "\n"), count
}

// PostRedactionScan checks for any surviving secret pattern after redaction.
func PostRedactionScan(text string) error {
	if privateKeyRe.MatchString(text) {
		return ErrSecretSurvived
	}
	for _, line := range strings.Split(text, "\n") {
		if len(secrets.DetectLine(line)) > 0 {
			return ErrSecretSurvived
		}
	}
	return nil
}
