package investigate

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"vulnera/internal/fileutil"
	"vulnera/internal/model"
	"vulnera/internal/store"
	"vulnera/internal/verify"
)

// AIReviewer optionally adds redacted AI hypotheses to an investigation.
// Implementations must go through the provider abstraction and audit log.
type AIReviewer interface {
	Name() string
	ReviewFinding(ctx context.Context, f model.Finding, excerpt string) (string, error)
}

// Options controls the deterministic investigation planner.
type Options struct {
	ScanID    string
	ProjectID string
	Root      string
	Store     *store.Store
	Budget    int
	Workers   int
	Excludes  []string
	AI        AIReviewer
}

// Run plans and executes deterministic investigation tasks for findings that
// are potential or need investigation. State is persisted after every task so
// a later run can resume where it stopped. Findings are updated only through
// verification rules.
func Run(ctx context.Context, findings []model.Finding, opts Options) ([]model.Finding, *model.Investigation, error) {
	if opts.Budget <= 0 {
		opts.Budget = 200
	}
	if opts.Workers <= 0 {
		opts.Workers = 4
	}
	inv := &model.Investigation{
		ID:        model.NewID("inv"),
		ScanID:    opts.ScanID,
		ProjectID: opts.ProjectID,
		Status:    "open",
		Budget:    opts.Budget,
		CreatedAt: model.Now(),
		UpdatedAt: model.Now(),
	}
	if opts.Store != nil && opts.ScanID != "" {
		if existing, err := opts.Store.GetInvestigationByScan(opts.ScanID); err == nil && existing != nil {
			inv = existing
			if inv.Budget <= 0 || opts.Budget > 0 {
				inv.Budget = opts.Budget
			}
			inv.Status = "open"
			if inv.Hypotheses == nil {
				inv.Hypotheses = []model.Hypothesis{}
			}
			if inv.Tasks == nil {
				inv.Tasks = []model.InvestTask{}
			}
		}
	}

	hyps := map[string]int{}
	for i := range inv.Hypotheses {
		if inv.Hypotheses[i].Finding != "" {
			hyps[inv.Hypotheses[i].Finding] = i
		}
	}
	taskIndex := map[string]int{}
	for i := range inv.Tasks {
		taskIndex[taskKey(inv.Tasks[i])] = i
	}

	var mu sync.Mutex
	save := func() error {
		if opts.Store == nil {
			return nil
		}
		inv.UpdatedAt = model.Now()
		return opts.Store.SaveInvestigation(inv)
	}

	type planned struct {
		task    int
		finding int
		hyp     int
	}
	var toRun []planned
	budgetUsed := inv.Used
	if budgetUsed < 0 {
		budgetUsed = 0
	}
	skippedForBudget := false
	for i := range findings {
		f := &findings[i]
		if f.Status != model.StatusPotential && f.Status != model.StatusNeedsInvestigation {
			continue
		}
		hid := f.ID
		if hid == "" {
			hid = f.Fingerprint
		}
		if hid == "" {
			hid = fmt.Sprintf("local-%d", i)
		}
		hIdx, ok := hyps[hid]
		if !ok {
			inv.Hypotheses = append(inv.Hypotheses, model.Hypothesis{
				ID:        model.NewID("hyp"),
				Finding:   hid,
				Statement: hypothesisStatement(*f),
				Status:    "open",
				Reason:    "deterministic planner",
			})
			hIdx = len(inv.Hypotheses) - 1
			hyps[hid] = hIdx
		}
		plan := planTasks(*f, opts.Root, opts.AI != nil)
		for _, pt := range plan {
			pt.FindingID = hid
			key := taskKey(pt)
			tIdx, exists := taskIndex[key]
			if exists {
				if inv.Tasks[tIdx].Status == "done" || inv.Tasks[tIdx].Status == "skipped" {
					if !containsString(inv.Hypotheses[hIdx].Tasks, inv.Tasks[tIdx].ID) {
						inv.Hypotheses[hIdx].Tasks = append(inv.Hypotheses[hIdx].Tasks, inv.Tasks[tIdx].ID)
					}
					continue
				}
				toRun = append(toRun, planned{task: tIdx, finding: i, hyp: hIdx})
				continue
			}
			if budgetUsed >= inv.Budget {
				skippedForBudget = true
				continue
			}
			pt.ID = taskID(opts.ScanID, key)
			pt.CreatedAt = model.Now()
			pt.Status = "pending"
			inv.Tasks = append(inv.Tasks, pt)
			tIdx = len(inv.Tasks) - 1
			taskIndex[key] = tIdx
			inv.Tasks[tIdx].ID = pt.ID
			inv.Hypotheses[hIdx].Tasks = append(inv.Hypotheses[hIdx].Tasks, pt.ID)
			toRun = append(toRun, planned{task: tIdx, finding: i, hyp: hIdx})
			budgetUsed++
		}
	}
	inv.Budget = opts.Budget
	inv.Status = "running"
	if err := save(); err != nil {
		return findings, inv, err
	}

	if skippedForBudget {
		inv.Status = "budget_exhausted"
		inv.Questions = appendUnique(inv.Questions, "Task budget reached before all planned investigation tasks were created.")
	}
	inv.Used = len(inv.Tasks)
	if len(toRun) == 0 {
		finalize(inv)
		if err := save(); err != nil {
			return findings, inv, err
		}
		return findings, inv, nil
	}

	type job struct {
		idx planned
	}
	jobs := make(chan job)
	var wg sync.WaitGroup
	var firstErr error
	setErr := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	worker := func() {
		defer wg.Done()
		for j := range jobs {
			if ctx.Err() != nil {
				mu.Lock()
				inv.Tasks[j.idx.task].Status = "skipped"
				inv.Tasks[j.idx.task].Result = "cancelled"
				mu.Unlock()
				continue
			}
			mu.Lock()
			inv.Tasks[j.idx.task].Status = "running"
			task := inv.Tasks[j.idx.task]
			f := findings[j.idx.finding]
			mu.Unlock()

			fcopy := f
			result, question := executeTask(ctx, fcopy, task, opts)
			done := model.Now()

			mu.Lock()
			inv.Tasks[j.idx.task].Status = "done"
			inv.Tasks[j.idx.task].Result = result
			inv.Tasks[j.idx.task].DoneAt = &done
			if question != "" {
				inv.Questions = appendUnique(inv.Questions, question)
			}
			h := &inv.Hypotheses[j.idx.hyp]
			if result != "" && !containsString(h.Evidence, result) {
				h.Evidence = append(h.Evidence, result)
			}
			if task.Kind == "verify" {
				if report, ok := verifyResultFor(f, result); ok {
					applyVerification(&findings[j.idx.finding], report)
					if h.Status == "open" {
						h.Status = hypothesisStatusFromVerification(report)
						h.Reason = report.Notes
					}
				}
			}
			if task.Kind == "ai_review" && strings.TrimSpace(result) != "" && !strings.HasPrefix(result, "AI review unavailable") && !strings.HasPrefix(result, "skipped:") {
				addAIReasoning(&findings[j.idx.finding], result, task.Target)
				hid := findings[j.idx.finding].ID
				if hid == "" {
					hid = findings[j.idx.finding].Fingerprint
				}
				added := 0
				for _, raw := range strings.Split(result, "\n") {
					line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "-"))
					if line == "" || added >= 5 {
						continue
					}
					dup := false
					for _, ex := range inv.Hypotheses {
						if ex.Statement == line && ex.Finding == hid {
							dup = true
							break
						}
					}
					if dup {
						continue
					}
					inv.Hypotheses = append(inv.Hypotheses, model.Hypothesis{
						ID: model.NewID("hyp"), Finding: hid, Statement: line,
						Status: "open", Reason: "AI-generated, unverified", Evidence: []string{task.Target},
					})
					added++
				}
			}
			mu.Unlock()
			if err := save(); err != nil {
				setErr(err)
			}
		}
	}
	for w := 0; w < opts.Workers; w++ {
		wg.Add(1)
		go worker()
	}
	for _, p := range toRun {
		select {
		case <-ctx.Done():
		case jobs <- job{idx: p}:
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()

	// Update hypotheses and questions from evaluated tasks.
	mu.Lock()
	for i := range inv.Hypotheses {
		h := &inv.Hypotheses[i]
		if h.Reason == "AI-generated, unverified" {
			if h.Status == "open" {
				h.Status = "inconclusive"
				h.Reason = "AI-generated, unverified; requires deterministic evidence"
			}
			continue
		}
		if h.Status != "open" {
			continue
		}
		if len(h.Evidence) == 0 {
			h.Status = "inconclusive"
			h.Reason = "no additional deterministic evidence collected"
		} else {
			h.Status = "supported"
			if h.Reason == "" {
				h.Reason = "deterministic context collected; status determined by verification rules"
			}
		}
	}
	finalize(inv)
	err := save()
	mu.Unlock()
	if firstErr != nil {
		return findings, inv, firstErr
	}
	return findings, inv, err
}

type verifyRecord struct {
	Status     string
	Confidence int
	Checks     []model.VerifyCheck
	Notes      string
	VerifiedAt time.Time
}

func verifyResultFor(f model.Finding, result string) (verifyRecord, bool) {
	if !strings.HasPrefix(result, "verified") {
		return verifyRecord{}, false
	}
	var rec verifyRecord
	for _, line := range strings.Split(result, "\n") {
		switch {
		case strings.HasPrefix(line, "status: "):
			rec.Status = strings.TrimSpace(strings.TrimPrefix(line, "status: "))
		case strings.HasPrefix(line, "confidence: "):
			fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(line, "confidence: ")), "%d", &rec.Confidence)
		case strings.HasPrefix(line, "notes: "):
			rec.Notes = strings.TrimSpace(strings.TrimPrefix(line, "notes: "))
		}
	}
	if rec.Status == "" {
		return verifyRecord{}, false
	}
	rec.VerifiedAt = model.Now()
	_ = f
	return rec, true
}

func addAIReasoning(f *model.Finding, result, target string) {
	f.Metadata = ensureMeta(f.Metadata)
	f.Metadata["ai_reviewed"] = true
	if f.Metadata["ai_unverified"] == nil {
		f.Metadata["ai_unverified"] = true
	}
	content := "AI-generated hypothesis (unverified): " + result
	for _, ev := range f.Evidence {
		if ev.Kind == "reasoning" && ev.Content == content {
			return
		}
	}
	f.Evidence = append(f.Evidence, model.Evidence{
		Kind: "reasoning", Label: "AI hypothesis (unverified)", Content: content,
	})
	f.UpdatedAt = model.Now()
	_ = target
}

func ensureMeta(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func applyVerification(f *model.Finding, rec verifyRecord) {
	f.Status = rec.Status
	f.Confidence = rec.Confidence
	if f.Verification == nil {
		f.Verification = &model.Verification{Method: "deterministic"}
	}
	f.Verification.IndependentStatus = rec.Status
	f.Verification.Notes = rec.Notes
	f.Verification.VerifiedAt = rec.VerifiedAt
	f.Verification.VerifiedBy = "investigate-verify"
	f.UpdatedAt = model.Now()
	content := fmt.Sprintf("independent verification status: %s (confidence %d): %s", rec.Status, rec.Confidence, rec.Notes)
	found := false
	for _, ev := range f.Evidence {
		if ev.Kind == "reasoning" && ev.Content == content {
			found = true
			break
		}
	}
	if !found {
		f.Evidence = append(f.Evidence, model.Evidence{Kind: "reasoning", Label: "Investigation verification", Content: content})
	}
}

func hypothesisStatusFromVerification(rec verifyRecord) string {
	switch rec.Status {
	case model.StatusConfirmed, model.StatusHighConfidence:
		return "supported"
	case model.StatusRejected:
		return "rejected"
	default:
		return "inconclusive"
	}
}

func executeTask(ctx context.Context, f model.Finding, task model.InvestTask, opts Options) (string, string) {
	switch task.Kind {
	case "collect_context":
		return collectContext(f, opts), ""
	case "check_auth":
		return checkAuth(f, opts), ""
	case "trace_flow":
		return traceFlow(f, opts), ""
	case "verify":
		return runVerify(ctx, f, opts), ""
	case "missing_evidence":
		return missingEvidence(f, opts), fmt.Sprintf("Missing evidence for %s at %s:%d", f.RuleID, f.Location.File, f.Location.Line)
	case "ai_review":
		return aiReview(ctx, f, opts), ""
	default:
		return "skipped: unsupported task kind", ""
	}
}

func aiReview(ctx context.Context, f model.Finding, opts Options) string {
	if opts.AI == nil {
		return "skipped: AI reviewer not configured"
	}
	excerpt := findingExcerpt(f, opts.Root, 60)
	result, err := opts.AI.ReviewFinding(ctx, f, excerpt)
	if err != nil {
		return "AI review unavailable: " + err.Error()
	}
	return strings.TrimSpace(result)
}

func findingExcerpt(f model.Finding, root string, radius int) string {
	if root == "" || f.Location.File == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.Location.File)))
	if err != nil {
		return ""
	}
	lines := fileutil.SplitLines(string(data))
	if len(lines) == 0 {
		return ""
	}
	line := f.Location.Line
	if line < 1 || line > len(lines) {
		line = 1
	}
	start := line - radius
	if start < 1 {
		start = 1
	}
	end := line + radius
	if end > len(lines) {
		end = len(lines)
	}
	if end-start+1 > 120 {
		end = start + 119
		if end > len(lines) {
			end = len(lines)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s lines %d-%d\n", f.Location.File, start, end)
	for n := start; n <= end; n++ {
		fmt.Fprintf(&b, "%4d: %s\n", n, lines[n-1])
	}
	return strings.TrimRight(b.String(), "\n")
}

func collectContext(f model.Finding, opts Options) string {
	if opts.Root == "" || f.Location.File == "" {
		return "no source root or file location available"
	}
	abs := filepath.Join(opts.Root, filepath.FromSlash(f.Location.File))
	data, err := os.ReadFile(abs)
	if err != nil {
		return "file unavailable: " + err.Error()
	}
	lines := fileutil.SplitLines(string(data))
	if f.Location.Line < 1 || f.Location.Line > len(lines) {
		return fmt.Sprintf("line %d out of range (file has %d lines)", f.Location.Line, len(lines))
	}
	start := f.Location.Line - 25
	if start < 1 {
		start = 1
	}
	end := f.Location.Line + 25
	if end > len(lines) {
		end = len(lines)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "context %s lines %d-%d\n", f.Location.File, start, end)
	for n := start; n <= end; n++ {
		if n == f.Location.Line {
			fmt.Fprintf(&b, ">%4d: %s\n", n, lines[n-1])
		} else {
			fmt.Fprintf(&b, " %4d: %s\n", n, lines[n-1])
		}
	}
	callers := findCallers(opts.Root, opts.Excludes, f)
	if len(callers) > 0 {
		fmt.Fprintf(&b, "references: %s\n", strings.Join(callers, ", "))
	} else {
		b.WriteString("references: none found in repository\n")
	}
	return strings.TrimSpace(b.String())
}

func findCallers(root string, excludes []string, f model.Finding) []string {
	files, _, err := fileutil.Walk(root, fileutil.Options{Excludes: excludes})
	if err != nil {
		return nil
	}
	var names []string
	if fn := metadataString(f.Metadata, "function"); fn != "" {
		names = append(names, fn)
	}
	if v := metadataString(f.Metadata, "tainted_var"); v != "" {
		names = append(names, v)
	}
	if len(names) == 0 {
		return nil
	}
	var refs []string
	seen := map[string]bool{}
	for _, sf := range files {
		if !fileutil.IsCodeLang(sf.Lang) {
			continue
		}
		for _, name := range names {
			re := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*\(`)
			if !re.MatchString(sf.Content) {
				continue
			}
			for i, line := range sf.Lines {
				if re.MatchString(line) {
					ref := fmt.Sprintf("%s:%d", sf.RelPath, i+1)
					if sf.RelPath == f.Location.File && i+1 == f.Location.Line {
						continue
					}
					if !seen[ref] {
						seen[ref] = true
						refs = append(refs, ref)
					}
				}
			}
		}
	}
	sort.Strings(refs)
	if len(refs) > 8 {
		refs = refs[:8]
	}
	return refs
}

var authCheckRe = regexp.MustCompile(`(?i)(login_required|jwt_required|auth_required|requires_auth|require_auth|requireAuth|isAuthenticated|ensureAuth|authenticate|authorize|PreAuthorize|Secured|RolesAllowed|middleware\s*\(|current_user|req\.user|request\.user|SecurityContext)`)

func checkAuth(f model.Finding, opts Options) string {
	if opts.Root == "" {
		return "auth check: repository root unavailable"
	}
	abs := filepath.Join(opts.Root, filepath.FromSlash(f.Location.File))
	data, err := os.ReadFile(abs)
	if err != nil {
		return "auth check: file unavailable: " + err.Error()
	}
	lines := fileutil.SplitLines(string(data))
	windowStart := f.Location.Line - 25
	if windowStart < 1 {
		windowStart = 1
	}
	windowEnd := f.Location.Line + 25
	if windowEnd > len(lines) {
		windowEnd = len(lines)
	}
	var hits []string
	for n := windowStart; n <= windowEnd; n++ {
		if authCheckRe.MatchString(lines[n-1]) {
			hits = append(hits, fmt.Sprintf("%s:%d", f.Location.File, n))
		}
	}
	if len(hits) > 0 {
		return "auth check markers found: " + strings.Join(hits, ", ")
	}
	return "no auth enforcement marker found near finding location"
}

func traceFlow(f model.Finding, opts Options) string {
	set := []string{}
	if f.Source != "" {
		set = append(set, "source="+f.Source)
	}
	if f.Sink != "" {
		set = append(set, "sink="+f.Sink)
	}
	if v := metadataString(f.Metadata, "tainted_var"); v != "" {
		set = append(set, "variable="+v)
	}
	if len(f.ExecutionPath) > 0 {
		set = append(set, "path="+strings.Join(f.ExecutionPath, " -> "))
	} else if v := metadataString(f.Metadata, "tainted_var"); opts.Root != "" && v != "" {
		files, _, err := fileutil.Walk(opts.Root, fileutil.Options{Excludes: opts.Excludes})
		if err == nil {
			var locs []string
			for _, sf := range files {
				if !fileutil.IsCodeLang(sf.Lang) {
					continue
				}
				for i, line := range sf.Lines {
					if strings.Contains(line, v) {
						locs = append(locs, fmt.Sprintf("%s:%d", sf.RelPath, i+1))
					}
				}
			}
			if len(locs) > 0 {
				if len(locs) > 10 {
					locs = locs[:10]
				}
				set = append(set, "variable occurrences="+strings.Join(locs, ", "))
			}
		}
	}
	if len(set) == 0 {
		return "no flow metadata available"
	}
	return "flow trace: " + strings.Join(set, "; ")
}

func runVerify(ctx context.Context, f model.Finding, opts Options) string {
	select {
	case <-ctx.Done():
		return "verify skipped: cancelled"
	default:
	}
	verified := verify.VerifyOne(f, verify.Options{Root: opts.Root, Store: opts.Store})
	status := verified.Status
	conf := verified.Confidence
	notes := ""
	if verified.Verification != nil {
		notes = verified.Verification.Notes
	}
	return fmt.Sprintf("verified\nstatus: %s\nconfidence: %d\nnotes: %s", status, conf, notes)
}

func missingEvidence(f model.Finding, opts Options) string {
	if opts.Root == "" {
		return "repository root is not available; cannot read source evidence"
	}
	abs := filepath.Join(opts.Root, filepath.FromSlash(f.Location.File))
	if _, err := os.Stat(abs); err != nil {
		return "referenced file not found: " + f.Location.File
	}
	return "referenced file exists; no additional evidence needed"
}

func planTasks(f model.Finding, root string, aiEnabled bool) []model.InvestTask {
	var tasks []model.InvestTask
	target := f.Location.File
	if f.Location.Line > 0 {
		target = fmt.Sprintf("%s:%d", f.Location.File, f.Location.Line)
	}
	add := func(kind, target string) {
		tasks = append(tasks, model.InvestTask{Kind: kind, Target: target})
	}
	if root != "" && f.Location.File != "" {
		abs := filepath.Join(root, filepath.FromSlash(f.Location.File))
		if _, err := os.Stat(abs); err != nil {
			add("missing_evidence", target)
		}
	}
	add("collect_context", target)
	if f.Engine == model.EngineSAST {
		add("check_auth", target)
		add("trace_flow", target)
	}
	add("verify", target)
	if aiEnabled {
		add("ai_review", target)
	}
	return tasks
}

func hypothesisStatement(f model.Finding) string {
	title := f.Title
	if title == "" {
		title = f.RuleID
	}
	return fmt.Sprintf("%s at %s:%d requires deterministic confirmation before it can be treated as confirmed.", title, f.Location.File, f.Location.Line)
}

func taskKey(t model.InvestTask) string {
	return t.FindingID + "|" + t.Kind + "|" + t.Target
}

func taskID(scanID, key string) string {
	h := sha1.Sum([]byte(scanID + "|" + key))
	return "task_" + hex.EncodeToString(h[:])[:12]
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func appendUnique(list []string, s string) []string {
	if s == "" || containsString(list, s) {
		return list
	}
	return append(list, s)
}

func finalize(inv *model.Investigation) {
	if inv.Status == "budget_exhausted" {
		inv.UpdatedAt = model.Now()
		return
	}
	allDone := true
	for _, t := range inv.Tasks {
		if t.Status == "pending" || t.Status == "running" {
			allDone = false
			break
		}
	}
	if allDone {
		inv.Status = "complete"
	}
	inv.Used = len(inv.Tasks)
	if inv.Summary == "" {
		inv.Summary = fmt.Sprintf("%d hypotheses, %d tasks, %d open questions", len(inv.Hypotheses), len(inv.Tasks), len(inv.Questions))
	}
	inv.UpdatedAt = model.Now()
}

func metadataString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key]; ok && v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}
