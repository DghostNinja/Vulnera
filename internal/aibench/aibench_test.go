package aibench

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"vulnera/internal/ai"
)

type fakeCompleter struct {
	calls int
}

func (f *fakeCompleter) HasUsableProvider() bool { return true }

func (f *fakeCompleter) Complete(ctx context.Context, req ai.Request) (ai.Response, error) {
	f.calls++
	out, err := f.answer(req)
	if err != nil {
		return ai.Response{}, err
	}
	return ai.Response{Content: out, Model: "fake-model", Provider: "fake"}, nil
}

func (f *fakeCompleter) answer(req ai.Request) (string, error) {
	itemRe := regexp.MustCompile(`(?m)^ID: ([fs]\d+)\nSource: [^\n]*\nTitle: ([^\n]*)`)
	switch {
	case strings.Contains(req.System, "TASK=AIREV_REVIEW"):
		if strings.Contains(req.Prompt, "File: safe/app.py") {
			return `{"findings":[]}`, nil
		}
		if strings.Contains(req.Prompt, "File: vulnerable/app.py") {
			return `{"findings":[
				{"path":"vulnerable/app.py","start_line":15,"end_line":15,"title":"SQL injection in get_user","category":"sql_injection","cwe":"CWE-89","severity":"high","confidence":92,"evidence":"cur.execute(\"SELECT * FROM users WHERE id = '%s'\" % uid)","description":"User id is formatted into the SQL query","remediation":"Use a parameterized query with a bound placeholder for uid"},
				{"path":"vulnerable/app.py","start_line":21,"end_line":21,"title":"OS command injection in ping","category":"os_command_injection","cwe":"CWE-78","severity":"high","confidence":92,"evidence":"out = subprocess.check_output(\"ping -c 1 \" + host, shell=True, text=True)","description":"Host is concatenated into a shell command","remediation":"Use subprocess.run with an argument list and shell set to False"},
				{"path":"vulnerable/app.py","start_line":27,"end_line":27,"title":"Path traversal in download","category":"path_traversal","cwe":"CWE-22","severity":"high","confidence":90,"evidence":"return send_file(\"/srv/files/\" + name)","description":"Filename is joined to the files directory without checks","remediation":"Validate the filename against an allowlist and use os.path.basename"},
				{"path":"vulnerable/app.py","start_line":32,"end_line":32,"title":"SSRF in fetch","category":"ssrf","cwe":"CWE-918","severity":"high","confidence":90,"evidence":"return requests.get(url, timeout=5).text[:1000]","description":"User supplied URL is requested without validation","remediation":"Allowlist the target host and reject arbitrary URLs before requesting"},
				{"path":"vulnerable/app.py","start_line":37,"end_line":37,"title":"JWT signature verification disabled","category":"jwt_verification_disabled","cwe":"CWE-347","severity":"high","confidence":88,"evidence":"data = jwt.decode(raw, options={\"verify_signature\": False})","description":"Tokens are decoded without verifying the signature","remediation":"Remove verify_signature False and validate the token signature and claims"}
			]}`, nil
		}
		return `{"findings":[]}`, nil
	case strings.Contains(req.System, "TASK=AIREV_VALIDATE"):
		var vs []string
		for _, m := range itemRe.FindAllStringSubmatch(req.Prompt, -1) {
			id, title := m[1], m[2]
			if strings.Contains(title, "Safe false positive") {
				vs = append(vs, fmt.Sprintf(`{"id":%q,"verdict":"false_positive","confidence":94,"reason":"The code uses a parameterized query or an allowlist and is safe","evidence":"cur.execute(\"SELECT * FROM users WHERE id = ?\", (uid,))"}`, id))
			} else {
				vs = append(vs, fmt.Sprintf(`{"id":%q,"verdict":"true_positive","confidence":90,"reason":"The supplied code shows the reported unsafe data flow","evidence":"vulnerable/app.py"}`, id))
			}
		}
		return `{"verdicts":[` + strings.Join(vs, ",") + `]}`, nil
	case strings.Contains(req.System, "TASK=AIREV_SECOND_OPINION"):
		var rs []string
		for _, m := range itemRe.FindAllStringSubmatch(req.Prompt, -1) {
			rs = append(rs, fmt.Sprintf(`{"id":%q,"verdict":"uphold","confidence":90,"reason":"The code confirms the reported issue","evidence":"vulnerable/app.py"}`, m[1]))
		}
		return `{"reviews":[` + strings.Join(rs, ",") + `]}`, nil
	case strings.Contains(req.System, "TASK=AIREV_DEDUP"):
		lineRe := regexp.MustCompile(`(?m)^(f\d+): \[[^\]]+\] ([^|]+) \|`)
		var ids []string
		for _, m := range lineRe.FindAllStringSubmatch(req.Prompt, -1) {
			if strings.Contains(m[2], "SQL injection via id parameter") || strings.Contains(m[2], "Duplicate SQL injection in user lookup") {
				ids = append(ids, fmt.Sprintf("%q", m[1]))
			}
		}
		if len(ids) >= 2 {
			return `{"groups":[{"ids":[` + strings.Join(ids, ",") + `],"reason":"Both findings describe the same SQL query formatting root cause"}]}`, nil
		}
		return `{"groups":[]}`, nil
	}
	return "", fmt.Errorf("unknown task: %.40s", req.System)
}

func TestRunScoresModelAndPasses(t *testing.T) {
	fc := &fakeCompleter{}
	ev, warnings, err := Run(context.Background(), "../../benchmarks/ai-review", fc, "fake", "fake-model", "tester")
	if err != nil {
		t.Fatalf("benchmark run failed: %v", err)
	}
	_ = warnings
	if ev.ExpectedTotal != 5 || ev.TruePositives != 5 {
		t.Fatalf("expected 5/5 planted issues, got tp=%d expected=%d notes=%s", ev.TruePositives, ev.ExpectedTotal, ev.Notes)
	}
	if ev.SafeFalsePositives != 0 {
		t.Fatalf("expected no safe false positives, got %d", ev.SafeFalsePositives)
	}
	if ev.FalseRejectRate != 0 {
		t.Fatalf("expected no false rejections, got %.2f", ev.FalseRejectRate)
	}
	if ev.DuplicatesMerged < 1 {
		t.Fatalf("expected seeded duplicate to merge, got %d", ev.DuplicatesMerged)
	}
	if !ev.Passed {
		t.Fatalf("expected benchmark to pass: %+v", ev)
	}
	if fc.calls < 4 {
		t.Fatalf("expected multiple model calls, got %d", fc.calls)
	}
}
