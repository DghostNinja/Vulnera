package aibench

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"vulnera/internal/aireview"
	"vulnera/internal/model"
)

// Pass thresholds for a model to become benchmark-qualified. A qualified
// model may automatically validate, reject false positives and merge AI
// duplicates. Anything else stays suggestion-only.
const (
	MinRecall          = 0.50
	MinPrecision       = 0.70
	MaxFalseRejectRate = 0.20
	MinFixQuality      = 0.60
)

type Expected struct {
	File    string   `json:"file"`
	CWE     string   `json:"cwe"`
	Title   string   `json:"title"`
	Aliases []string `json:"aliases"`
}

type Seed struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Title       string `json:"title"`
	Category    string `json:"category"`
	CWE         string `json:"cwe"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

type GroundTruth struct {
	Description string     `json:"description"`
	Expected    []Expected `json:"expected"`
	SafeFiles   []string   `json:"safe_files"`
	SeededTrue  []Seed     `json:"seeded_true"`
	SeededFalse []Seed     `json:"seeded_false"`
}

// DefaultDir finds the bundled AI benchmark fixtures.
func DefaultDir() string {
	if d := strings.TrimSpace(os.Getenv("VULNERA_AI_BENCH_DIR")); d != "" {
		return d
	}
	candidates := []string{"benchmarks/ai-review", "../benchmarks/ai-review", "../../benchmarks/ai-review"}
	if _, file, _, ok := runtime.Caller(0); ok {
		candidates = append(candidates, filepath.Join(filepath.Dir(file), "..", "..", "benchmarks", "ai-review"))
	}
	for _, c := range candidates {
		if st, err := os.Stat(filepath.Join(c, "ground_truth.json")); err == nil && !st.IsDir() {
			if abs, err := filepath.Abs(c); err == nil {
				return abs
			}
			return c
		}
	}
	return "benchmarks/ai-review"
}

func seedFinding(prefix string, i int, s Seed) model.Finding {
	sev := s.Severity
	if sev == "" {
		sev = model.SeverityHigh
	}
	now := model.Now()
	return model.Finding{
		ID: fmt.Sprintf("%s_%d", prefix, i+1), Engine: "aibench", RuleID: "seeded", Category: s.Category,
		Title: s.Title, Severity: sev, Status: model.StatusPotential, Confidence: 55,
		CWEs: []string{s.CWE}, Description: s.Description, Location: model.Location{File: s.File, Line: s.Line},
		Metadata: map[string]any{"benchmark_seed": prefix}, Verification: &model.Verification{Method: "benchmark", InitialStatus: model.StatusPotential, VerifiedAt: now},
		FirstSeen: now, LastSeen: now, CreatedAt: now, UpdatedAt: now,
	}
}

func norm(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.NewReplacer("-", "_", " ", "_").Replace(s)
	return s
}

func matchExpected(f model.Finding, e Expected) bool {
	if filepath.ToSlash(f.Location.File) != e.File {
		return false
	}
	for _, cwe := range f.CWEs {
		if strings.EqualFold(strings.TrimSpace(cwe), e.CWE) {
			return true
		}
	}
	cat := norm(f.Category)
	for _, a := range e.Aliases {
		if cat == norm(a) {
			return true
		}
	}
	return false
}

// Run exercises one provider/model against the bundled AI review benchmark.
// It never marks any finding confirmed; it only scores the model's review,
// validation and dedup behaviour so the quality gate has real evidence.
func Run(ctx context.Context, dir string, comp aireview.Completer, provider, modelName, userID string, scanID ...string) (*model.AIModelEval, []string, error) {
	sid := ""
	if len(scanID) > 0 {
		sid = scanID[0]
	}
	return runBenchmark(ctx, dir, comp, provider, modelName, userID, sid, nil, nil)
}

// RunResumable is Run with an optional aireview checkpoint so an interrupted
// automatic benchmark can continue without repeating completed model calls.
func RunResumable(ctx context.Context, dir string, comp aireview.Completer, provider, modelName, userID, scanID string, resume *aireview.Checkpoint, save func(aireview.Checkpoint)) (*model.AIModelEval, []string, error) {
	return runBenchmark(ctx, dir, comp, provider, modelName, userID, scanID, resume, save)
}

func runBenchmark(ctx context.Context, dir string, comp aireview.Completer, provider, modelName, userID, sid string, resume *aireview.Checkpoint, save func(aireview.Checkpoint)) (*model.AIModelEval, []string, error) {
	if comp == nil || !comp.HasUsableProvider() {
		return nil, nil, fmt.Errorf("no usable AI provider configured")
	}
	if strings.TrimSpace(dir) == "" {
		dir = DefaultDir()
	}
	raw, err := os.ReadFile(filepath.Join(dir, "ground_truth.json"))
	if err != nil {
		return nil, nil, fmt.Errorf("read benchmark ground truth: %w", err)
	}
	var gt GroundTruth
	if err := json.Unmarshal(raw, &gt); err != nil {
		return nil, nil, fmt.Errorf("parse benchmark ground truth: %w", err)
	}
	if len(gt.Expected) == 0 {
		return nil, nil, fmt.Errorf("benchmark has no expected findings")
	}
	var seeded []model.Finding
	for i, s := range gt.SeededTrue {
		seeded = append(seeded, seedFinding("seed_tp", i, s))
	}
	for i, s := range gt.SeededFalse {
		seeded = append(seeded, seedFinding("seed_fp", i, s))
	}
	start := time.Now()
	root := filepath.Join(dir, "fixtures")
	state := aireview.RunWithOptions(ctx, aireview.RunOptions{
		Root: root, Existing: seeded, AI: comp, UserID: userID, Excludes: []string{".git"},
		MaxFileBytes: 1 << 20, AllowAutoValidation: true, Provider: provider, Model: modelName, ScanID: sid,
		Resume: resume, SaveCheckpoint: save,
	})
	elapsed := time.Since(start)

	// Score AI review candidates against the planted issues.
	matched := make([]bool, len(gt.Expected))
	totalCandidates, truePositives, safeFP, withFix := 0, 0, 0, 0
	safeSet := map[string]bool{}
	for _, f := range gt.SafeFiles {
		safeSet[filepath.ToSlash(f)] = true
	}
	for _, f := range state.Candidates {
		if f.Engine != aireview.EngineAI {
			continue
		}
		totalCandidates++
		isTP := false
		for i, e := range gt.Expected {
			if matchExpected(f, e) {
				isTP = true
				matched[i] = true
			}
		}
		if isTP {
			truePositives++
			if len(strings.TrimSpace(f.Remediation)) >= 20 {
				withFix++
			}
		} else if safeSet[filepath.ToSlash(f.Location.File)] {
			safeFP++
		}
	}
	matchedCount := 0
	for _, ok := range matched {
		if ok {
			matchedCount++
		}
	}
	precision := 0.0
	if totalCandidates > 0 {
		precision = float64(truePositives) / float64(totalCandidates)
	}
	recall := float64(matchedCount) / float64(len(gt.Expected))

	// Score validation: did the model wrongly reject true positives?
	byTitle := map[string]model.Finding{}
	for _, f := range state.Findings {
		byTitle[f.Title] = f
	}
	falseRejects, evaluatedTP := 0, 0
	for _, s := range gt.SeededTrue {
		f, ok := byTitle[s.Title]
		if !ok {
			continue // merged duplicate
		}
		evaluatedTP++
		if f.Status == model.StatusRejected {
			falseRejects++
		}
	}
	falseRejectRate := 0.0
	if evaluatedTP > 0 {
		falseRejectRate = float64(falseRejects) / float64(evaluatedTP)
	}
	falsePositivesRejected := 0
	for _, s := range gt.SeededFalse {
		if f, ok := byTitle[s.Title]; ok && f.Status == model.StatusRejected {
			falsePositivesRejected++
		}
	}
	fixQuality := 0.0
	if truePositives > 0 {
		fixQuality = float64(withFix) / float64(truePositives)
	}
	passed := recall >= MinRecall && precision >= MinPrecision && falseRejectRate <= MaxFalseRejectRate && safeFP == 0 && fixQuality >= MinFixQuality
	eval := &model.AIModelEval{
		Provider: provider, Model: modelName, EvaluatedAt: model.Now(), EvaluatedBy: userID,
		Precision: precision, Recall: recall, FalseRejectRate: falseRejectRate,
		SafeFalsePositives: safeFP, ExpectedTotal: len(gt.Expected), TruePositives: truePositives,
		FixQuality: fixQuality, DuplicatesMerged: state.Stats.MergedDuplicates,
		Calls: state.Stats.Calls, PromptTokens: state.Stats.PromptTokens, CompletionTokens: state.Stats.CompletionTokens,
		Passed: passed,
	}
	notes := fmt.Sprintf("model %s: %d/%d expected issues found, %d/%d AI candidates matched, %d safe-file false positives, %d seeded false positives rejected, %d/%d seeded true positives wrongly rejected, %d duplicate merged, %d calls, %.1fs",
		modelName, matchedCount, len(gt.Expected), truePositives, totalCandidates, safeFP, falsePositivesRejected, falseRejects, evaluatedTP, state.Stats.MergedDuplicates, state.Stats.Calls, elapsed.Seconds())
	if len(state.Warnings) > 0 {
		notes += " | " + strings.Join(state.Warnings, " | ")
	}
	eval.Notes = notes
	return eval, state.Warnings, nil
}
