package secrets

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"vulnera/internal/fileutil"
	"vulnera/internal/model"
)

type Options struct {
	Excludes     []string
	MaxFileBytes int64
	IncludeTests bool
}

var varAssignRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=|:)\s*["']`)

// Scan walks root and returns findings for detected secrets. Every stored
// string is redacted; the raw secret value is never placed in a finding.
func Scan(ctx context.Context, root string, opts Options) ([]model.Finding, fileutil.Stats, []string) {
	files, stats, err := fileutil.Walk(root, fileutil.Options{
		Excludes: opts.Excludes, MaxFileBytes: opts.MaxFileBytes, IncludeTests: opts.IncludeTests,
	})
	if err != nil {
		return nil, stats, []string{fmt.Sprintf("secrets: %v", err)}
	}
	var findings []model.Finding
	var warnings []string
	for _, f := range files {
		select {
		case <-ctx.Done():
			return findings, stats, append(warnings, "secrets: cancelled")
		default:
		}
		for i, line := range f.Lines {
			matches := DetectLine(line)
			for _, m := range matches {
				lineNo := i + 1
				redactedSnippet := redactedContext(f.Lines, lineNo, 2)
				code := strings.TrimSpace(m.RedactedLine)
				envName := suggestedEnvName(m.Detector.ID, line, m.Start)
				sev := m.Detector.Severity
				status := model.StatusPotential
				conf := 55
				method := "entropy"
				if m.Detector.Confirmed {
					status = model.StatusConfirmed
					conf = 96
					method = "strong_pattern"
				}
				finding := model.Finding{
					Engine:      model.EngineSecrets,
					RuleID:      m.Detector.RuleID,
					Category:    "hardcoded_secret",
					Title:       m.Detector.Title,
					Severity:    sev,
					Status:      status,
					Confidence:  conf,
					CWEs:        []string{"CWE-798"},
					OWASP:       "A07:2021 Identification and Authentication Failures",
					Location:    model.Location{File: f.RelPath, Line: lineNo, EndLine: lineNo, Column: m.Start + 1},
					Code:        code,
					Source:      method,
					Sink:        m.Detector.ID,
					Description: m.Detector.Description,
					Impact:      "Anyone with repository access can reuse this credential to access the associated service.",
					Remediation: m.Detector.Remediation,
					FixExample:  fixExampleFor(f.Lang, envName, m.Detector),
					References: []string{
						"CWE-798: Use of Hard-coded Credentials",
						"OWASP A07:2021 Identification and Authentication Failures",
					},
					Evidence: []model.Evidence{
						{Kind: "code", Label: "Redacted source", Content: redactedSnippet, File: f.RelPath, Line: lineNo, Redacted: true},
					},
					Metadata: map[string]any{
						"detector":       m.Detector.ID,
						"redacted":       true,
						"verification":   method,
						"env_var":        envName,
						"variable":       tryVariable(line),
						"redacted_value": m.Redacted,
					},
				}
				finding.Fingerprint = model.ComputeFingerprint(finding.Engine, finding.RuleID, finding.Location.File, m.Redacted, m.Detector.ID)
				findings = append(findings, finding)
			}
		}
	}
	return findings, stats, warnings
}

func tryVariable(line string) string {
	if m := varAssignRe.FindStringSubmatch(line); len(m) > 1 {
		return m[1]
	}
	return ""
}

func suggestedEnvName(detectorID, line string, offset int) string {
	v := tryVariable(line)
	if v != "" {
		return strings.ToUpper(v)
	}
	switch detectorID {
	case "aws_access_key":
		return "AWS_ACCESS_KEY_ID"
	case "github_token":
		return "GITHUB_TOKEN"
	case "gitlab_token":
		return "GITLAB_TOKEN"
	case "slack_token":
		return "SLACK_TOKEN"
	case "stripe_key":
		return "STRIPE_SECRET_KEY"
	case "google_api_key":
		return "GOOGLE_API_KEY"
	case "anthropic_key":
		return "ANTHROPIC_API_KEY"
	case "openai_key":
		return "OPENAI_API_KEY"
	case "jwt":
		return "SERVICE_TOKEN"
	case "private_key":
		return "PRIVATE_KEY_PATH"
	case "database_uri":
		return "DATABASE_URL"
	case "basic_auth_url":
		return "SERVICE_URL"
	default:
		return "APP_SECRET"
	}
}

func fixExampleFor(lang, envName string, d *Detector) string {
	if d.PrivateKey {
		return "Load the key file path from an environment variable and grant read access only to the service account."
	}
	switch lang {
	case "python":
		return fmt.Sprintf("import os\n\nvalue = os.environ[%q]", envName)
	case "javascript":
		return fmt.Sprintf("const value = process.env.%s;", envName)
	case "php":
		return fmt.Sprintf("$value = getenv('%s');", envName)
	case "java":
		return fmt.Sprintf("String value = System.getenv(\"%s\");", envName)
	case "go":
		return fmt.Sprintf("value := os.Getenv(\"%s\")", envName)
	case "ruby":
		return fmt.Sprintf("value = ENV[%q]", envName)
	case "csharp":
		return fmt.Sprintf("var value = Environment.GetEnvironmentVariable(\"%s\");", envName)
	default:
		return fmt.Sprintf("Read %s from the environment or a secrets manager at runtime.", envName)
	}
}

func redactedContext(lines []string, lineNo, radius int) string {
	start := lineNo - radius
	if start < 1 {
		start = 1
	}
	end := lineNo + radius
	if end > len(lines) {
		end = len(lines)
	}
	var b strings.Builder
	for n := start; n <= end; n++ {
		line := RedactLine(lines[n-1])
		marker := " "
		if n == lineNo {
			marker = ">"
		}
		fmt.Fprintf(&b, "%s%4d: %s\n", marker, n, line)
	}
	return strings.TrimRight(b.String(), "\n")
}

// RedactText redacts any detected secret patterns in arbitrary text. Used by
// reporting and AI prompt construction.
func RedactText(text string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		lines[i] = RedactLine(l)
	}
	return strings.Join(lines, "\n")
}

// DisplayPath returns a slash-normalized path relative to root.
func DisplayPath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(rel)
}
