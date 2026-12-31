package benchmark

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"vulnera/internal/model"
	"vulnera/internal/scan"
	"vulnera/internal/store"
)

type GroundTruthFile struct {
	Name        string               `json:"name"`
	Suite       string               `json:"suite,omitempty"`
	Skip        bool                 `json:"skip,omitempty"`
	SkipReason  string               `json:"skip_reason,omitempty"`
	Safe        bool                 `json:"safe,omitempty"`
	ExpectZero  bool                 `json:"expect_zero,omitempty"`
	Engines     []string             `json:"engines,omitempty"`
	Findings    []GroundTruthFinding `json:"findings"`
	Description string               `json:"description,omitempty"`
}

type GroundTruthFinding struct {
	ID          string `json:"id,omitempty"`
	Engine      string `json:"engine,omitempty"`
	Category    string `json:"category,omitempty"`
	Rule        string `json:"rule,omitempty"`
	File        string `json:"file,omitempty"`
	Line        int    `json:"line,omitempty"`
	Window      int    `json:"window,omitempty"`
	Severity    string `json:"severity,omitempty"`
	Description string `json:"description,omitempty"`
}

type Fixture struct {
	Name     string
	Dir      string
	Truth    GroundTruthFile
	Findings []model.Finding
}

type Options struct {
	FixturesDir    string
	Suite          string
	Store          *store.Store
	BaselinePath   string
	UpdateBaseline bool
	MaxF1Drop      float64
	MinRecall      float64
	Version        string
	NoSave         bool
}

const defaultLineWindow = 8

func LoadFixtures(dir, suite string) ([]Fixture, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		gtPath := filepath.Join(dir, e.Name(), "ground_truth.json")
		if _, err := os.Stat(gtPath); err == nil {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out []Fixture
	for _, name := range names {
		dirPath := filepath.Join(dir, name)
		data, err := os.ReadFile(filepath.Join(dirPath, "ground_truth.json"))
		if err != nil {
			return nil, fmt.Errorf("fixture %s: %w", name, err)
		}
		var gt GroundTruthFile
		if err := json.Unmarshal(data, &gt); err != nil {
			return nil, fmt.Errorf("fixture %s ground_truth: %w", name, err)
		}
		if gt.Name == "" {
			gt.Name = name
		}
		if gt.Suite == "" {
			gt.Suite = name
		}
		if !selectSuite(gt, name, suite) {
			continue
		}
		out = append(out, Fixture{Name: name, Dir: dirPath, Truth: gt})
	}
	return out, nil
}

func selectSuite(gt GroundTruthFile, name, suite string) bool {
	if suite == "" || strings.EqualFold(suite, "all") {
		return true
	}
	for _, part := range strings.Split(suite, ",") {
		part = strings.TrimSpace(part)
		if part == "" || strings.EqualFold(part, "all") {
			return true
		}
		if strings.EqualFold(part, name) || strings.EqualFold(part, gt.Name) || strings.EqualFold(part, gt.Suite) {
			return true
		}
	}
	return false
}

func Run(ctx context.Context, opts Options) (*model.BenchmarkRun, error) {
	if opts.FixturesDir == "" {
		opts.FixturesDir = "benchmarks/fixtures"
	}
	if opts.Version == "" {
		opts.Version = "1.0.0"
	}
	start := time.Now()
	fixtures, err := LoadFixtures(opts.FixturesDir, opts.Suite)
	if err != nil {
		return nil, err
	}
	if len(fixtures) == 0 {
		return nil, fmt.Errorf("no benchmark fixtures found in %s", opts.FixturesDir)
	}
	var metrics model.BenchmarkMetric
	confirmedTP := 0
	var cases []model.BenchmarkCase
	totalFixtures := 0
	runFixtures := 0
	for i := range fixtures {
		fx := &fixtures[i]
		totalFixtures++
		if fx.Truth.Skip {
			cases = append(cases, model.BenchmarkCase{
				Fixture: fx.Name, Expected: "skipped", Matched: false, Outcome: "skipped",
				Engine: strings.Join(fx.Truth.Engines, ","), Category: "skipped",
				FindingID: "", File: "", Line: 0,
			})
			continue
		}
		types := fx.Truth.Engines
		if len(types) == 0 {
			types = []string{"sast", "secrets", "sca", "iac"}
		}
		cfg := model.ScanConfig{Excludes: []string{".git", "node_modules", "vendor", "dist", "build"}}
		res, err := scan.Run(ctx, scan.Options{
			Root:    fx.Dir,
			Types:   types,
			Config:  cfg,
			Offline: true,
		})
		if err != nil {
			return nil, fmt.Errorf("fixture %s: %w", fx.Name, err)
		}
		fx.Findings = res.Findings
		runFixtures++

		matchedFinding := make([]bool, len(fx.Findings))
		if fx.Truth.Safe || fx.Truth.ExpectZero {
			if len(fx.Findings) == 0 {
				metrics.TN++
				cases = append(cases, model.BenchmarkCase{
					Fixture: fx.Name, Expected: "no findings", Matched: true, Outcome: "tn",
					Engine: "all", Category: "safe",
				})
			} else {
				for _, f := range fx.Findings {
					metrics.FP++
					cases = append(cases, findingCase(fx.Name, "no findings", f, "fp", false))
				}
			}
			continue
		}
		for _, exp := range fx.Truth.Findings {
			idx := matchFinding(fx.Findings, exp, matchedFinding)
			label := expectedLabel(exp)
			if idx >= 0 {
				matchedFinding[idx] = true
				metrics.TP++
				f := fx.Findings[idx]
				if f.Status == model.StatusConfirmed {
					confirmedTP++
				}
				cases = append(cases, model.BenchmarkCase{
					Fixture: fx.Name, Expected: label, Matched: true, Outcome: "tp",
					FindingID: f.ID, Engine: f.Engine, Category: f.Category,
					Severity: f.Severity, File: f.Location.File, Line: f.Location.Line,
				})
			} else {
				metrics.FN++
				cases = append(cases, model.BenchmarkCase{
					Fixture: fx.Name, Expected: label, Matched: false, Outcome: "fn",
					Engine: exp.Engine, Category: exp.Category, Severity: exp.Severity,
					File: exp.File, Line: exp.Line,
				})
			}
		}
		for i, f := range fx.Findings {
			if matchedFinding[i] {
				continue
			}
			metrics.FP++
			cases = append(cases, findingCase(fx.Name, "no unexpected finding", f, "fp", false))
		}
	}
	metrics.Precision = ratio(metrics.TP, metrics.TP+metrics.FP)
	metrics.Recall = ratio(metrics.TP, metrics.TP+metrics.FN)
	if metrics.Precision+metrics.Recall > 0 {
		metrics.F1 = 2 * metrics.Precision * metrics.Recall / (metrics.Precision + metrics.Recall)
	}
	if totalFixtures > 0 {
		metrics.Coverage = float64(runFixtures) / float64(totalFixtures)
	}
	if metrics.TP > 0 {
		metrics.VerifyAccuracy = float64(confirmedTP) / float64(metrics.TP)
	}
	duration := time.Since(start).Milliseconds()
	metrics.DurationMS = duration
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	metrics.MemMB = float64(mem.Alloc) / (1024 * 1024)

	run := &model.BenchmarkRun{
		ID:         model.NewID("bench"),
		CreatedAt:  model.Now(),
		Version:    opts.Version,
		Suite:      defaultSuite(opts.Suite),
		Metrics:    metrics,
		Cases:      cases,
		DurationMS: duration,
	}
	if opts.BaselinePath != "" && !opts.NoSave {
		baseline, err := LoadBaseline(opts.BaselinePath)
		if err != nil {
			return nil, err
		}
		if baseline != nil {
			run.BaselineID = baseline.ID
			run.Regression, run.Regressions = CompareToBaseline(baseline, run, opts.MaxF1Drop)
		}
	}
	if opts.Store != nil {
		if err := opts.Store.SaveBenchmark(run); err != nil {
			return nil, err
		}
	}
	if opts.BaselinePath != "" && !opts.NoSave && (opts.UpdateBaseline || run.BaselineID == "") {
		if err := SaveBaseline(opts.BaselinePath, run); err != nil {
			return nil, err
		}
	}
	return run, nil
}

func defaultSuite(s string) string {
	if strings.TrimSpace(s) == "" {
		return "all"
	}
	return s
}

func expectedLabel(exp GroundTruthFinding) string {
	parts := []string{}
	if exp.Engine != "" {
		parts = append(parts, exp.Engine)
	}
	if exp.Category != "" {
		parts = append(parts, exp.Category)
	} else if exp.Rule != "" {
		parts = append(parts, exp.Rule)
	}
	if exp.File != "" {
		loc := exp.File
		if exp.Line > 0 {
			loc = fmt.Sprintf("%s:%d", exp.File, exp.Line)
		}
		parts = append(parts, loc)
	}
	if exp.ID != "" {
		parts = append(parts, exp.ID)
	}
	return strings.Join(parts, " ")
}

func findingCase(fixture, expected string, f model.Finding, outcome string, matched bool) model.BenchmarkCase {
	return model.BenchmarkCase{
		Fixture: fixture, Expected: expected, Matched: matched, Outcome: outcome,
		FindingID: f.ID, Engine: f.Engine, Category: f.Category, Severity: f.Severity,
		File: f.Location.File, Line: f.Location.Line,
	}
}

func matchFinding(findings []model.Finding, exp GroundTruthFinding, used []bool) int {
	best := -1
	bestDist := 1 << 30
	for i, f := range findings {
		if used[i] {
			continue
		}
		if exp.Engine != "" && !engineMatches(exp.Engine, f.Engine) {
			continue
		}
		if exp.File != "" && !fileMatches(exp.File, f.Location.File) {
			continue
		}
		if exp.Category != "" || exp.Rule != "" {
			catOK := exp.Category == "" || categoryMatches(exp.Category, f)
			ruleOK := exp.Rule == "" || strings.EqualFold(exp.Rule, f.RuleID)
			if exp.Category != "" && exp.Rule != "" {
				if !catOK || !ruleOK {
					continue
				}
			} else if !catOK && !ruleOK {
				continue
			}
		}
		if exp.Line > 0 {
			window := exp.Window
			if window <= 0 {
				window = defaultLineWindow
			}
			if f.Location.Line > 0 {
				dist := f.Location.Line - exp.Line
				if dist < 0 {
					dist = -dist
				}
				if dist > window {
					continue
				}
				if dist < bestDist {
					bestDist = dist
					best = i
				}
				continue
			}
		}
		if best < 0 {
			best = i
			bestDist = 0
		}
	}
	return best
}

func engineMatches(expected, actual string) bool {
	e := strings.ToLower(strings.TrimSpace(expected))
	a := strings.ToLower(strings.TrimSpace(actual))
	if e == a {
		return true
	}
	if e == "tool" && (a == "tool" || strings.HasPrefix(a, "tool")) {
		return true
	}
	return false
}

func fileMatches(expected, actual string) bool {
	e := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(expected)), "./")
	a := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(actual)), "./")
	if e == a {
		return true
	}
	if strings.HasSuffix(a, "/"+e) {
		return true
	}
	if filepath.Base(e) == filepath.Base(a) && !strings.Contains(e, "/") {
		return true
	}
	return false
}

func normCategory(c string) string {
	c = strings.ToLower(strings.TrimSpace(c))
	c = strings.ReplaceAll(c, "-", "_")
	c = strings.ReplaceAll(c, " ", "_")
	return c
}

func categoryMatches(expected string, f model.Finding) bool {
	e := normCategory(expected)
	if e == "" {
		return true
	}
	if normCategory(f.Category) == e {
		return true
	}
	// Allow rule IDs to match explicit category entries.
	if strings.EqualFold(f.RuleID, expected) {
		return true
	}
	aliases := map[string][]string{
		"xss":                      {"sast_xss", "cross_site_scripting"},
		"sqli":                     {"sql_injection"},
		"sql_injection":            {"sqli"},
		"command_injection":        {"cmdi", "os_command_injection"},
		"idor":                     {"authorization", "broken_access_control", "bola"},
		"hardcoded_secret":         {"secret", "secrets", "hardcoded_credentials"},
		"vulnerable_dependency":    {"dependency", "vulnerable_package"},
		"insecure_deserialization": {"deserialization"},
		"prototype_pollution":      {"mass_assignment"},
	}
	for _, alt := range aliases[e] {
		if normCategory(f.Category) == normCategory(alt) || strings.EqualFold(f.RuleID, alt) {
			return true
		}
	}
	return false
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

func CompareToBaseline(base, current *model.BenchmarkRun, maxF1Drop float64) (bool, []string) {
	var regs []string
	if base == nil {
		return false, nil
	}
	if maxF1Drop <= 0 {
		maxF1Drop = 0.03
	}
	if base.Metrics.F1-current.Metrics.F1 > maxF1Drop {
		regs = append(regs, fmt.Sprintf("F1 dropped from %.4f to %.4f (threshold %.4f)", base.Metrics.F1, current.Metrics.F1, maxF1Drop))
	}
	if base.Metrics.Recall-current.Metrics.Recall > 0.05 {
		regs = append(regs, fmt.Sprintf("recall dropped from %.4f to %.4f (threshold 0.05)", base.Metrics.Recall, current.Metrics.Recall))
	}
	return len(regs) > 0, regs
}

func LoadBaseline(path string) (*model.BenchmarkRun, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var run model.BenchmarkRun
	if err := json.Unmarshal(data, &run); err != nil {
		return nil, fmt.Errorf("parse baseline %s: %w", path, err)
	}
	if run.Metrics.F1 == 0 && run.Metrics.TP == 0 && run.Metrics.FP == 0 && run.Metrics.FN == 0 && run.ID == "" {
		return nil, nil
	}
	return &run, nil
}

func SaveBaseline(path string, run *model.BenchmarkRun) error {
	if path == "" {
		return nil
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(run, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}
