// Package prscan supports pull-request scoped scanning: parse git diffs into
// changed files and line ranges, filter findings to changed code, and post
// inline review comments to GitHub pull requests.
package prscan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"vulnera/internal/model"
)

// Scope maps changed file paths to changed line ranges (new side of the diff).
type Scope struct {
	Files map[string][]LineRange
}

// LineRange is an inclusive range of changed lines in the new file.
type LineRange struct{ Start, End int }

// ChangedFiles returns the sorted list of changed paths.
func (s *Scope) ChangedFiles() []string {
	out := make([]string, 0, len(s.Files))
	for f := range s.Files {
		out = append(out, f)
	}
	return out
}

// Includes reports whether a file and line fall inside the changed scope. A
// zero line matches any changed line in the file.
func (s *Scope) Includes(file string, line int) bool {
	if s == nil {
		return true
	}
	ranges, ok := s.Files[file]
	if !ok {
		// tolerate path prefixes such as ./ or repo-name/ from diff headers
		for f, r := range s.Files {
			if strings.HasSuffix(f, "/"+file) || strings.HasSuffix(file, "/"+f) {
				ranges, ok = r, true
				break
			}
		}
	}
	if !ok {
		return false
	}
	if line <= 0 {
		return true
	}
	for _, r := range ranges {
		if line >= r.Start && line <= r.End {
			return true
		}
	}
	return false
}

// ChangedLines runs git diff in root for base...head and parses the unified
// diff into changed line ranges. If base is empty, it compares base to the
// working tree.
func ChangedLines(root, base string) (*Scope, error) {
	if strings.TrimSpace(base) == "" {
		return nil, fmt.Errorf("diff base is empty")
	}
	args := []string{"-C", root, "diff", "--unified=0", "--no-color", "--find-renames", base}
	args = append(args, "--")
	out, err := exec.Command("git", args...).Output()
	if err != nil {
		// Fall back to comparing base with the merge base (PR style).
		if base2, err2 := exec.Command("git", "-C", root, "merge-base", base, "HEAD").Output(); err2 == nil {
			mb := strings.TrimSpace(string(base2))
			if mb != "" {
				out, err = exec.Command("git", "-C", root, "diff", "--unified=0", "--no-color", "--find-renames", mb, "HEAD", "--").Output()
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("git diff failed: %w", err)
	}
	return ParseUnifiedDiff(string(out)), nil
}

var hunkRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)

// ParseUnifiedDiff extracts changed line ranges per file from a unified diff.
func ParseUnifiedDiff(diff string) *Scope {
	sc := &Scope{Files: map[string][]LineRange{}}
	cur := ""
	scanner := bufio.NewScanner(strings.NewReader(diff))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "+++ b/"):
			cur = strings.TrimPrefix(line, "+++ b/")
			if _, ok := sc.Files[cur]; !ok {
				sc.Files[cur] = nil
			}
		case strings.HasPrefix(line, "+++ /dev/null"):
			cur = ""
		case strings.HasPrefix(line, "@@ "):
			if cur == "" {
				continue
			}
			m := hunkRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			start, _ := strconv.Atoi(m[1])
			count := 1
			if m[2] != "" {
				count, _ = strconv.Atoi(m[2])
			}
			if count <= 0 {
				continue
			}
			sc.Files[cur] = append(sc.Files[cur], LineRange{Start: start, End: start + count - 1})
		}
	}
	return sc
}

// Filter scopes findings to changed code. File-level findings (no line) are
// kept when the file changed. Findings outside scope are returned separately.
func Filter(findings []model.Finding, sc *Scope) (inScope, outScope []model.Finding) {
	if sc == nil {
		return findings, nil
	}
	for _, f := range findings {
		if f.Location.File == "" {
			// Repository or target-level findings (e.g. DAST) always stay.
			inScope = append(inScope, f)
			continue
		}
		if sc.Includes(f.Location.File, f.Location.Line) {
			if f.Metadata == nil {
				f.Metadata = map[string]any{}
			}
			f.Metadata["pr_scoped"] = true
			inScope = append(inScope, f)
		} else {
			outScope = append(outScope, f)
		}
	}
	return inScope, outScope
}

// Gate fails when any finding at or above the threshold severity remains. Only
// findings not marked rejected/fixed and without an active waiver count.
func Gate(findings []model.Finding, failOn string, now time.Time) []model.Finding {
	threshold := model.SeverityRank(failOn)
	if threshold == 0 {
		threshold = model.SeverityRank(model.SeverityHigh)
	}
	var hits []model.Finding
	for _, f := range findings {
		if f.Status == model.StatusRejected || f.Status == model.StatusFixed || f.ActiveWaiver(now) {
			continue
		}
		if model.SeverityRank(f.Severity) >= threshold {
			hits = append(hits, f)
		}
	}
	return hits
}

// ReviewComment is one inline GitHub review comment.
type ReviewComment struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Side string `json:"side,omitempty"`
	Body string `json:"body"`
}

// PRRef identifies a GitHub pull request.
type PRRef struct {
	Owner, Repo string
	Number      int
}

// ParsePRRef parses "owner/repo#123" or "owner/repo/123".
func ParsePRRef(s string) (PRRef, error) {
	s = strings.TrimSpace(s)
	var ref PRRef
	if i := strings.LastIndex(s, "#"); i > 0 {
		ref.Owner, ref.Repo = splitRepo(s[:i])
		n, err := strconv.Atoi(strings.TrimSpace(s[i+1:]))
		if err != nil {
			return ref, fmt.Errorf("invalid PR number in %q", s)
		}
		ref.Number = n
	} else {
		parts := strings.Split(strings.Trim(s, "/"), "/")
		if len(parts) < 3 {
			return ref, fmt.Errorf("invalid PR reference %q (use owner/repo#123)", s)
		}
		ref.Owner, ref.Repo = parts[0], parts[1]
		n, err := strconv.Atoi(parts[2])
		if err != nil {
			return ref, fmt.Errorf("invalid PR number in %q", s)
		}
		ref.Number = n
	}
	if ref.Owner == "" || ref.Repo == "" || ref.Number <= 0 {
		return ref, fmt.Errorf("invalid PR reference %q (use owner/repo#123)", s)
	}
	return ref, nil
}

func splitRepo(s string) (string, string) {
	parts := strings.Split(strings.Trim(s, "/"), "/")
	if len(parts) >= 2 {
		return parts[0], parts[1]
	}
	if len(parts) == 1 {
		return "", parts[0]
	}
	return "", ""
}

// Comments turns scoped findings into inline review comments, capped at limit.
func Comments(findings []model.Finding, max int) []ReviewComment {
	if max <= 0 {
		max = 20
	}
	var out []ReviewComment
	for _, f := range findings {
		if len(out) >= max {
			break
		}
		if f.Location.File == "" || f.Location.Line <= 0 {
			continue
		}
		body := fmt.Sprintf("**%s** `%s` (%s, %s)\n\n%s", strings.ToUpper(f.Severity), f.Title, f.RuleID, f.Engine, f.Description)
		if f.Remediation != "" {
			body += "\n\n**Remediation:** " + firstLine(f.Remediation)
		}
		out = append(out, ReviewComment{Path: f.Location.File, Line: f.Location.Line, Side: "RIGHT", Body: body})
	}
	return out
}

func firstLine(s string) string {
	if i := strings.Index(s, "\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 400 {
		s = s[:400] + "..."
	}
	return strings.TrimSpace(s)
}

// PostReview creates a pull request review with inline comments plus a summary
// body. Event is COMMENT (never blocks merges itself; CI exit code gates).
func PostReview(ctx context.Context, token string, ref PRRef, commitID, body string, comments []ReviewComment) (int, string, error) {
	if token == "" {
		return 0, "", fmt.Errorf("GitHub token is required (set GITHUB_TOKEN or pass --token-env)")
	}
	payload := map[string]any{"body": body, "event": "COMMENT", "comments": comments}
	if commitID == "" {
		// Resolve the PR head commit.
		cid, err := prHeadSHA(ctx, token, ref)
		if err != nil {
			return 0, "", err
		}
		commitID = cid
	}
	b, _ := json.Marshal(payload)
	url := fmt.Sprintf("https://api.github.com/repos/%s/%s/pulls/%d/reviews", ref.Owner, ref.Repo, ref.Number)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "vulnera-pr-scan/1.0")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, "", fmt.Errorf("GitHub review API returned %d: %s", resp.StatusCode, strings.TrimSpace(string(rb)))
	}
	var out struct {
		ID      int64  `json:"id"`
		HTMLURL string `json:"html_url"`
	}
	_ = json.Unmarshal(rb, &out)
	if out.ID == 0 {
		return resp.StatusCode, "", fmt.Errorf("GitHub review created but response could not be parsed")
	}
	return resp.StatusCode, out.HTMLURL, nil
}

func prHeadSHA(ctx context.Context, token string, ref PRRef) (string, error) {
	url := fmt.Sprintf("https://api.github.com/repos/%s/%s/pulls/%d", ref.Owner, ref.Repo, ref.Number)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "vulnera-pr-scan/1.0")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("fetch PR failed: HTTP %d", resp.StatusCode)
	}
	var pr struct {
		Head struct {
			SHA string `json:"sha"`
		} `json:"head"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
		return "", err
	}
	if pr.Head.SHA == "" {
		return "", fmt.Errorf("PR head sha missing")
	}
	return pr.Head.SHA, nil
}

// SummaryBody builds the review summary markdown.
func SummaryBody(project string, sc *Scope, inScope, outScope []model.Finding, failOn string, hits []model.Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Vulnera PR security scan: %s\n\n", project)
	if sc != nil {
		fmt.Fprintf(&b, "Scanned %d changed files in this pull request.\n\n", len(sc.Files))
	}
	crit, high := 0, 0
	for _, f := range inScope {
		switch f.Severity {
		case model.SeverityCritical:
			crit++
		case model.SeverityHigh:
			high++
		}
	}
	fmt.Fprintf(&b, "- Findings in changed code: **%d** (%d critical, %d high)\n", len(inScope), crit, high)
	if sc != nil {
		fmt.Fprintf(&b, "- Pre-existing findings outside changed lines: %d (not gating)\n", len(outScope))
	}
	if len(hits) > 0 {
		fmt.Fprintf(&b, "\n**Gate failed** on `%s` or higher: %d new/changed findings need attention before merge.\n", failOn, len(hits))
	} else {
		fmt.Fprintf(&b, "\n**Gate passed.** No findings at `%s` or higher in changed code.\n", failOn)
	}
	b.WriteString("\nGenerated by Vulnera AppSec Platform.\n")
	return b.String()
}
