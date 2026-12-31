package aireview

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"vulnera/internal/ai"
	"vulnera/internal/model"
)

type fakeModel struct {
	fn    func(req ai.Request) (string, error)
	calls int
}

func (f *fakeModel) HasUsableProvider() bool { return true }

func (f *fakeModel) Complete(ctx context.Context, req ai.Request) (ai.Response, error) {
	f.calls++
	out, err := f.fn(req)
	if err != nil {
		return ai.Response{}, err
	}
	return ai.Response{Content: out, Model: "fake-strong", Provider: "fake"}, nil
}

func writeRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestRunReviewsGroundsValidatesAndDeduplicates(t *testing.T) {
	code := "import sqlite3\n\ndef get_user(db, name):\n    q = \"SELECT * FROM users WHERE name = '\" + name + \"'\"\n    return db.execute(q)\n"
	root := writeRepo(t, map[string]string{"app.py": code})

	existing := []model.Finding{
		{ID: "finding_a", Fingerprint: "fpA", Engine: model.EngineSAST, RuleID: "SAST-SQLI", Category: "sql_injection",
			Title: "SQL injection in legacy helper", Severity: model.SeverityHigh, Status: model.StatusPotential,
			Location: model.Location{File: "app.py", Line: 4}, Description: "Input is added to SQL text", Confidence: 60},
		{ID: "finding_b", Fingerprint: "fpB", Engine: model.EngineSecrets, RuleID: "SEC-JWT", Category: "secret",
			Title: "Hardcoded JWT secret", Severity: model.SeverityHigh, Status: model.StatusConfirmed,
			Location: model.Location{File: "app.py", Line: 4}, Confidence: 95},
		{ID: "finding_c", Fingerprint: "fpC", Engine: model.EngineIaC, RuleID: "IAC-TEST", Category: "misconfig",
			Title: "Weak test rule", Severity: model.SeverityMedium, Status: model.StatusPotential,
			Location: model.Location{File: "app.py", Line: 1}, Confidence: 50},
	}

	itemRe := regexp.MustCompile(`(?m)^ID: ([fs]\d+)\nSource: [^\n]*\nTitle: ([^\n]*)`)
	sysMarker := func(sys string) string {
		for _, m := range []string{"TASK=AIREV_REVIEW", "TASK=AIREV_VALIDATE", "TASK=AIREV_SECOND_OPINION", "TASK=AIREV_DEDUP"} {
			if strings.Contains(sys, m) {
				return m
			}
		}
		return ""
	}
	fm := &fakeModel{fn: func(req ai.Request) (string, error) {
		switch sysMarker(req.System) {
		case "TASK=AIREV_REVIEW":
			return `{"findings":[
				{"path":"app.py","start_line":4,"end_line":4,"title":"SQL injection in get_user","category":"sql_injection","cwe":"CWE-89","severity":"high","confidence":91,"evidence":"q = \"SELECT * FROM users WHERE name = '\" + name + \"'\"","description":"User input is concatenated into SQL","remediation":"Use a bound parameter"},
				{"path":"app.py","start_line":2,"end_line":2,"title":"Hallucinated issue","category":"xss","cwe":"CWE-79","severity":"medium","confidence":80,"evidence":"this text does not exist in the file","description":"bad","remediation":"bad"}
			]}`, nil
		case "TASK=AIREV_VALIDATE":
			var vs []string
			for _, m := range itemRe.FindAllStringSubmatch(req.Prompt, -1) {
				id, title := m[1], m[2]
				switch {
				case strings.Contains(title, "legacy helper"):
					vs = append(vs, fmt.Sprintf(`{"id":%q,"verdict":"false_positive","confidence":92,"reason":"the query is built from a constant placeholder in real code","evidence":"db.execute(q)"}`, id))
				case strings.Contains(title, "Hardcoded JWT secret"):
					vs = append(vs, fmt.Sprintf(`{"id":%q,"verdict":"false_positive","confidence":95,"reason":"this should not override deterministic secret proof","evidence":"import sqlite3"}`, id))
				case strings.Contains(title, "Weak test rule"):
					vs = append(vs, fmt.Sprintf(`{"id":%q,"verdict":"false_positive","confidence":90,"reason":"only a local import is used in tests here","evidence":"import sqlite3"}`, id))
				default:
					vs = append(vs, fmt.Sprintf(`{"id":%q,"verdict":"true_positive","confidence":88,"reason":"tainted input reaches the SQL string directly","evidence":"q = ... + name"}`, id))
				}
			}
			return `{"verdicts":[` + strings.Join(vs, ",") + `]}`, nil
		case "TASK=AIREV_SECOND_OPINION":
			var rs []string
			for _, m := range itemRe.FindAllStringSubmatch(req.Prompt, -1) {
				id, title := m[1], m[2]
				if strings.Contains(title, "legacy helper") {
					rs = append(rs, fmt.Sprintf(`{"id":%q,"verdict":"reject","confidence":90,"reason":"second pass confirms the finding is a false positive","evidence":"db.execute(q)"}`, id))
				} else {
					rs = append(rs, fmt.Sprintf(`{"id":%q,"verdict":"uphold","confidence":80,"reason":"finding stands after review","evidence":"q = ... + name"}`, id))
				}
			}
			return `{"reviews":[` + strings.Join(rs, ",") + `]}`, nil
		case "TASK=AIREV_DEDUP":
			return `{"groups":[]}`, nil
		}
		return "{}", nil
	}}

	state := Run(context.Background(), root, existing, fm, "tester", nil, 0)
	byTitle := map[string]model.Finding{}
	for _, f := range state.Findings {
		byTitle[f.Title] = f
	}

	aiFinding, ok := byTitle["SQL injection in get_user"]
	if !ok {
		t.Fatalf("grounded AI candidate missing; findings=%v warnings=%v", titles(state.Findings), state.Warnings)
	}
	if aiFinding.Engine != EngineAI || aiFinding.RuleID == "" || aiFinding.Status != model.StatusNeedsInvestigation {
		t.Fatalf("AI finding metadata wrong: %+v", aiFinding)
	}
	if aiFinding.Confidence > 70 || aiFinding.Confidence < 20 {
		t.Fatalf("AI finding confidence not bounded: %d", aiFinding.Confidence)
	}
	if aiFinding.Verification == nil || aiFinding.Verification.IndependentStatus == model.StatusConfirmed {
		t.Fatalf("AI finding verification must not be confirmed: %+v", aiFinding.Verification)
	}
	if !metaBool(aiFinding.Metadata, "grounded_line") || metaString(aiFinding.Metadata, "ai_model") != "fake-strong" {
		t.Fatalf("AI finding metadata wrong: %+v", aiFinding.Metadata)
	}
	if _, exists := byTitle["Hallucinated issue"]; exists {
		t.Fatalf("ungrounded candidate was accepted")
	}
	if got := state.Stats.CandidatesProposed; got != 2 {
		t.Fatalf("CandidatesProposed=%d want 2", got)
	}
	if got := state.Stats.CandidatesAccepted; got != 1 {
		t.Fatalf("CandidatesAccepted=%d want 1", got)
	}
	if got := state.Stats.CandidatesRejected; got != 1 {
		t.Fatalf("CandidatesRejected=%d want 1", got)
	}

	if f := byTitle["SQL injection in legacy helper"]; f.Status != model.StatusRejected {
		t.Fatalf("high finding rejected by both passes should be rejected, got %s", f.Status)
	}
	if f := byTitle["Weak test rule"]; f.Status != model.StatusRejected {
		t.Fatalf("medium finding with high-confidence rejection should be rejected, got %s", f.Status)
	}
	if f := byTitle["Hardcoded JWT secret"]; f.Status != model.StatusConfirmed {
		t.Fatalf("deterministically confirmed finding must stay confirmed, got %s", f.Status)
	}
	if state.Stats.SecondOpinionRejected == 0 || state.Stats.FalsePositivesRejected == 0 {
		t.Fatalf("rejection stats missing: %+v", state.Stats)
	}
	if len(state.Warnings) == 0 || !strings.Contains(state.Warnings[0], "ai review: model fake-strong") {
		t.Fatalf("missing AI review summary warning: %v", state.Warnings)
	}
}

func TestGroundCandidateRejectsEscapesAndBadQuotes(t *testing.T) {
	root := writeRepo(t, map[string]string{"app.py": "print('hello')\nline two\n"})
	cases := []rawCandidate{
		{Path: "../etc/passwd", StartLine: 1, EndLine: 1, Evidence: "root", Title: "x"},
		{Path: "/etc/passwd", StartLine: 1, EndLine: 1, Evidence: "root", Title: "x"},
		{Path: "app.py", StartLine: 99, EndLine: 99, Evidence: "hello", Title: "x"},
		{Path: "app.py", StartLine: 1, EndLine: 1, Evidence: "not in file", Title: "x"},
		{Path: "app.py", StartLine: 1, EndLine: 1, Evidence: "", Title: "x"},
	}
	for i, c := range cases {
		if _, ok, _ := groundCandidate(root, "app.py", c, "test-model"); ok {
			t.Errorf("case %d should be rejected: %+v", i, c)
		}
	}
	good := rawCandidate{Path: "app.py", StartLine: 1, EndLine: 1, Title: "Echo", Category: "injection", CWE: "cwe-78", Severity: "bogus", Confidence: 150, Evidence: "print('hello')", Description: "d", Remediation: "r"}
	f, ok, _ := groundCandidate(root, "app.py", good, "test-model")
	if !ok {
		t.Fatalf("good candidate rejected")
	}
	if f.Severity != model.SeverityMedium || f.Confidence != 70 || len(f.CWEs) != 1 || f.CWEs[0] != "CWE-78" {
		t.Fatalf("candidate normalization wrong: sev=%s conf=%d cwes=%v", f.Severity, f.Confidence, f.CWEs)
	}
}

func TestMergeDuplicatesUsesSafeGroups(t *testing.T) {
	findings := []model.Finding{
		{ID: "p1", Fingerprint: "fp1", Engine: model.EngineSAST, Category: "sql_injection", Title: "SQL injection", Severity: model.SeverityHigh, Status: model.StatusHighConfidence, Location: model.Location{File: "a.py", Line: 4}, Confidence: 80, Evidence: []model.Evidence{{Kind: "code", Content: "query A"}}},
		{ID: "p2", Fingerprint: "fp2", Engine: model.EngineTool, Category: "sql_injection", Title: "SQL injection (tool)", Severity: model.SeverityHigh, Status: model.StatusHighConfidence, Location: model.Location{File: "a.py", Line: 5}, Confidence: 70, Evidence: []model.Evidence{{Kind: "code", Content: "query B"}}},
		{ID: "p3", Fingerprint: "fp3", Engine: model.EngineIaC, Category: "misconfig", Title: "Root container", Severity: model.SeverityLow, Status: model.StatusPotential, Location: model.Location{File: "b.yml", Line: 1}, Confidence: 40},
	}
	fm := &fakeModel{fn: func(req ai.Request) (string, error) {
		// First group is valid (same file and category). The next two must be
		// rejected: one reuses a removed member, one mixes file and category.
		return `{"groups":[
			{"ids":["f1","f2"],"reason":"same query built once"},
			{"ids":["f2","f3"],"reason":"already merged"},
			{"ids":["f1","f3"],"reason":"different issue"}
		]}`, nil
	}}
	stats := Stats{}
	cl := &caller{model: fm, userID: "tester", stats: &stats}
	out, warnings := mergeDuplicates(context.Background(), cl, findings, nil)
	if len(out) != 2 {
		t.Fatalf("merged findings len=%d want 2: %+v warnings=%v", len(out), out, warnings)
	}
	merged := out[0]
	if merged.ID != "p1" {
		t.Fatalf("primary should prefer deterministic high-confidence finding, got %s", merged.ID)
	}
	if len(merged.Evidence) != 2 {
		t.Fatalf("merged evidence should contain both sources: %+v", merged.Evidence)
	}
	if _, ok := merged.Metadata["ai_dedup_merged"]; !ok {
		t.Fatalf("merged metadata missing ai_dedup_merged: %+v", merged.Metadata)
	}
	if stats.MergedDuplicates != 1 {
		t.Fatalf("MergedDuplicates=%d want 1", stats.MergedDuplicates)
	}
}

func TestSelectChunksRespectsExcludesAndPriority(t *testing.T) {
	big := strings.Repeat("a", 500)
	root := writeRepo(t, map[string]string{
		"app.py":               "def login(user):\n    query = 'SELECT * FROM users WHERE name=' + user\n",
		"Dockerfile":           "FROM alpine\nUSER root\n",
		"node_modules/huge.js": "eval(userInput)\n",
		"README.md":            "# docs\n",
		"tests/test_login.py":  "assert True\n",
		"big.py":               big,
	})
	chunks, files, total, skipped := selectChunks(root, nil, 300)
	if len(chunks) == 0 {
		t.Fatalf("no chunks selected")
	}
	paths := map[string]bool{}
	for _, ch := range chunks {
		paths[ch.path] = true
	}
	if !paths["app.py"] || !paths["Dockerfile"] {
		t.Fatalf("expected app.py and Dockerfile, got %v", paths)
	}
	if paths["node_modules/huge.js"] || paths["README.md"] || paths["tests/test_login.py"] {
		t.Fatalf("excluded or non-reviewable file selected: %v", paths)
	}
	if paths["big.py"] || skipped == 0 {
		t.Fatalf("oversized file should be skipped and counted, paths=%v skipped=%d", paths, skipped)
	}
	if files == 0 || total == 0 {
		t.Fatalf("covered files counts wrong files=%d total=%d", files, total)
	}
}

func metaString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func titles(fs []model.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Title+":"+f.Status)
	}
	return out
}

func TestSuggestionOnlyModeWhenModelNotBenchmarked(t *testing.T) {
	code := "import sqlite3\n\ndef get_user(db, name):\n    q = \"SELECT * FROM users WHERE name = '\" + name + \"'\"\n    return db.execute(q)\n"
	root := writeRepo(t, map[string]string{"app.py": code})
	existing := []model.Finding{{ID: "finding_a", Fingerprint: "fpA", Engine: model.EngineSAST, RuleID: "SAST-SQLI", Category: "sql_injection",
		Title: "SQL injection in legacy helper", Severity: model.SeverityHigh, Status: model.StatusPotential,
		Location: model.Location{File: "app.py", Line: 4}, Description: "Input is added to SQL text", Confidence: 60}}
	fm := &fakeModel{fn: func(req ai.Request) (string, error) {
		if !strings.Contains(req.System, "TASK=AIREV_REVIEW") {
			t.Fatalf("suggestion-only mode must not call validation or dedup, got system: %.60s", req.System)
		}
		return `{"findings":[{"path":"app.py","start_line":4,"end_line":4,"title":"SQL injection in get_user","category":"sql_injection","cwe":"CWE-89","severity":"high","confidence":90,"evidence":"q = \"SELECT * FROM users WHERE name = '\" + name + \"'\"","description":"User input reaches SQL","remediation":"Use a bound parameter instead of building SQL text"}]}`, nil
	}}
	st := RunWithOptions(context.Background(), RunOptions{Root: root, Existing: existing, AI: fm, AllowAutoValidation: false})
	if fm.calls != 1 {
		t.Fatalf("expected only one review call, got %d", fm.calls)
	}
	if got := st.Findings[0]; got.Status != model.StatusPotential || got.Metadata["ai_verdict"] != nil {
		t.Fatalf("unbenchmarked AI must not validate or reject existing findings: %+v", got)
	}
	if len(st.Findings) != 2 {
		t.Fatalf("expected existing finding plus one suggestion, got %d", len(st.Findings))
	}
	aiF := st.Findings[1]
	if !metaBool(aiF.Metadata, "ai_suggestion_only") || aiF.Engine != model.EngineAI {
		t.Fatalf("AI finding must be labelled suggestion-only: %+v", aiF.Metadata)
	}
	if !strings.Contains(strings.Join(st.Warnings, " "), "not benchmark-qualified") {
		t.Fatalf("expected unbenchmarked warning, got %v", st.Warnings)
	}
}
