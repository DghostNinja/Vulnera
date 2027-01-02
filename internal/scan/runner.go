package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"vulnera/internal/ai"
	"vulnera/internal/aibench"
	"vulnera/internal/aireview"
	"vulnera/internal/engine/apisec"
	"vulnera/internal/engine/dast"
	"vulnera/internal/engine/iac"
	"vulnera/internal/engine/sast"
	"vulnera/internal/engine/sca"
	"vulnera/internal/engine/secrets"
	"vulnera/internal/engine/tools"
	"vulnera/internal/fileutil"
	"vulnera/internal/investigate"
	"vulnera/internal/model"
	"vulnera/internal/prscan"
	"vulnera/internal/remediate"
	"vulnera/internal/store"
	"vulnera/internal/triage"
	"vulnera/internal/verify"
)

type Progress struct {
	Stage      string
	Engine     string
	Index      int
	Total      int
	Files      int
	Lines      int
	Findings   int
	DurationMS int64
	Overall    float64
	Message    string
}

type Options struct {
	Root         string
	Target       string
	Types        []string
	Config       model.ScanConfig
	Store        *store.Store
	ProjectID    string
	ScanID       string
	IntelDir     string
	AllowNetwork bool
	Offline      bool
	Tools        []string
	Progress     func(Progress)
	AI           *ai.Router
	AIUser       string
	SLADays      map[string]int
}

type Result struct {
	Scan          *model.Scan
	Findings      []model.Finding
	Investigation *model.Investigation
	Warnings      []string
	BaselineFixed []model.Finding
}

type engineResult struct {
	name     string
	findings []model.Finding
	stats    fileutil.Stats
	warnings []string
	duration int64
}

var canonicalOrder = []string{"sast", "secrets", "sca", "iac", "dast", "api"}

func canonicalize(types []string) []string {
	set := map[string]bool{}
	for _, t := range types {
		set[t] = true
	}
	var out []string
	for _, t := range canonicalOrder {
		if set[t] {
			out = append(out, t)
			delete(set, t)
		}
	}
	var rest []string
	for t := range set {
		rest = append(rest, t)
	}
	sort.Strings(rest)
	return append(out, rest...)
}

// Run executes the full Phase A scan pipeline: local engines (and optional
// external tools), deterministic verification, investigation, remediation and
// persistence. Progress callbacks are invoked from the calling goroutine.
func Run(ctx context.Context, opts Options) (*Result, error) {
	start := time.Now()
	if opts.Config.MaxFileBytes <= 0 {
		opts.Config.MaxFileBytes = 2 * 1024 * 1024
	}
	if len(opts.Types) == 0 {
		opts.Types = []string{"sast", "secrets", "sca", "iac"}
	}
	types := canonicalize(model.NormalizeScanTypes(opts.Types))

	scanID := opts.ScanID
	projectID := opts.ProjectID
	var scan *model.Scan
	if opts.Store != nil && scanID != "" {
		if existing, err := opts.Store.GetScan(scanID); err == nil {
			scan = existing
			if projectID == "" {
				projectID = scan.ProjectID
			}
		}
	}
	if scan == nil {
		if scanID == "" {
			scanID = model.NewShortID("scan")
		}
		now := model.Now()
		scan = &model.Scan{
			ID:        scanID,
			ProjectID: projectID,
			Types:     types,
			Target:    opts.Target,
			Path:      opts.Root,
			Status:    "queued",
			Stage:     "queued",
			Trigger:   "cli",
			Config:    opts.Config,
			CreatedAt: now,
		}
		if opts.Store != nil {
			if err := opts.Store.CreateScan(scan); err != nil {
				return nil, fmt.Errorf("create scan: %w", err)
			}
		}
	}
	opts.ScanID = scanID
	scan.Types = types
	scan.Path = opts.Root
	scan.Target = opts.Target
	scan.Config = opts.Config
	scan.Status = "running"
	scan.Stage = "starting"
	scan.Progress = 0
	scan.StartedAt = &start
	scan.ProjectID = projectID
	if opts.Store != nil {
		if err := opts.Store.UpdateScan(scan); err != nil {
			return nil, fmt.Errorf("update scan: %w", err)
		}
	}
	progress := func(p Progress) {
		if p.Overall > 0 {
			scan.Progress = p.Overall
		}
		if p.Stage != "" {
			scan.Stage = p.Stage
		}
		if opts.Store != nil {
			_ = opts.Store.UpdateScan(scan)
		}
		if opts.Progress != nil {
			opts.Progress(p)
		}
	}
	progress(Progress{Stage: "starting", Overall: 0.02})

	// Select supported engines. DAST and API require their target inputs.
	var runTypes []string
	var skipped []string
	var warnings []string
	target := opts.Target
	if target == "" {
		target = opts.Config.Target
	}
	for _, t := range types {
		switch t {
		case "sast", "secrets", "sca", "iac":
			runTypes = append(runTypes, t)
		case "dast":
			if target == "" {
				skipped = append(skipped, t)
				warnings = append(warnings, "dast: target URL not provided")
			} else {
				runTypes = append(runTypes, t)
			}
		case "api":
			if opts.Config.OpenAPI == "" {
				skipped = append(skipped, t)
				warnings = append(warnings, "api: OpenAPI specification not provided")
			} else {
				runTypes = append(runTypes, t)
			}
		default:
			skipped = append(skipped, t)
			warnings = append(warnings, fmt.Sprintf("%s: unknown scan type", t))
		}
	}
	if opts.Target == "" && target != "" {
		opts.Target = target
	}

	var (
		allFindings      []model.Finding
		runNames         []string
		toolIntegrations []string
		filesScanned     int
		linesScanned     int
		baselineFixed    []model.Finding
		verified         []model.Finding
		investigation    *model.Investigation
		allowAuto        bool
		aiResume         *aireview.Checkpoint
		benchResume      *aireview.Checkpoint
	)

	resume := loadScanCheckpoint(opts.Store, scanID, types, opts.Root, opts.Target)

	saveCheckpoint := func(stage string, findings []model.Finding, warn []string, ai *aireview.Checkpoint, bench *aireview.Checkpoint) {
		if opts.Store == nil || ctx.Err() != nil {
			return
		}
		writeScanCheckpoint(opts.Store, scanID, &scanCheckpoint{
			Stage: stage, Types: types, Path: opts.Root, Target: opts.Target,
			Findings: findings, Warnings: append([]string{}, warn...),
			RunNames: append([]string{}, runNames...), Skipped: append([]string{}, skipped...),
			ToolIntegrations: append([]string{}, toolIntegrations...),
			FilesScanned:     filesScanned, LinesScanned: linesScanned,
			BaselineFixed: append([]model.Finding{}, baselineFixed...),
			Investigation: investigation, AllowAuto: allowAuto, AI: ai, Bench: bench,
		})
	}

	if resume != nil {
		warnings = append([]string{}, resume.Warnings...)
		skipped = append([]string{}, resume.Skipped...)
		runNames = append([]string{}, resume.RunNames...)
		toolIntegrations = append([]string{}, resume.ToolIntegrations...)
		filesScanned, linesScanned = resume.FilesScanned, resume.LinesScanned
		baselineFixed = resume.BaselineFixed
		verified = resume.Findings
		investigation = resume.Investigation
		allowAuto = resume.AllowAuto
		aiResume = resume.AI
		benchResume = resume.Bench
		progress(Progress{Stage: "resume", Findings: len(verified), Overall: 0.7, Message: "resumed from saved checkpoint"})
	} else {
		totalSteps := len(runTypes) + 1
		idxMap := map[string]int{}
		results := make([]engineResult, len(runTypes))
		if len(runTypes) > 0 {
			ch := make(chan engineResult, len(runTypes))
			for i, name := range runTypes {
				idxMap[name] = i
				go func(name string) {
					ch <- runEngine(ctx, name, opts)
				}(name)
			}
			for got := 0; got < len(runTypes); got++ {
				res := <-ch
				results[idxMap[res.name]] = res
				warnings = append(warnings, res.warnings...)
				allFindings = append(allFindings, res.findings...)
				progress(Progress{
					Stage: "engines", Engine: res.name, Index: got + 1, Total: totalSteps,
					Files: res.stats.FilesScanned, Lines: res.stats.LinesScanned, Findings: len(res.findings),
					DurationMS: res.duration, Overall: 0.05 + 0.55*float64(got+1)/float64(totalSteps),
				})
			}
		}

		for _, name := range runTypes {
			runNames = append(runNames, name)
		}

		// Optional external tool adapters.
		if opts.Config.UseTools {
			names := opts.Tools
			tf, statuses, warnings2 := tools.RunAll(ctx, opts.Root, names, tools.Options{Timeout: 90 * time.Second, TargetURL: opts.Target})
			allFindings = append(allFindings, tf...)
			warnings = append(warnings, warnings2...)
			for _, st := range statuses {
				if st.Installed {
					toolIntegrations = append(toolIntegrations, st.Name)
				}
			}
			if names == nil && len(toolIntegrations) > 0 {
				runNames = append(runNames, "tools")
			}
			progress(Progress{Stage: "tools", Findings: len(tf), Overall: 0.62})
		}

		// Repository-wide file and line counts for the summary.
		filesScanned, linesScanned = repoStats(opts.Root, opts.Config, results)

		// Verification, deduplication and correlation.
		verified = verify.VerifyFindings(allFindings, verify.Options{
			Root: opts.Root, Store: opts.Store, IntelDir: opts.IntelDir,
		})
		// Deterministic cross-engine duplicate suppression (always on).
		if deduped, suppressed := triage.SuppressDuplicates(verified); suppressed > 0 {
			verified = deduped
			warnings = append(warnings, fmt.Sprintf("triage: suppressed %d duplicate findings across engines", suppressed))
		}
		progress(Progress{Stage: "verify", Findings: len(verified), Overall: 0.7})

		// Baseline comparison.
		baselineID := opts.Config.BaselineScanID
		if baselineID != "" && opts.Store != nil {
			if _, err := opts.Store.GetScan(baselineID); err == nil {
				if baseFindings, err := opts.Store.ScanFindings(baselineID); err == nil {
					verified, baselineFixed, _, _ = verify.CompareBaseline(verified, baseFindings)
				}
			} else {
				warnings = append(warnings, fmt.Sprintf("baseline scan %s not found", baselineID))
			}
		}
		if ctx.Err() == nil {
			saveCheckpoint("verified", verified, warnings, nil, nil)
		}
	}

	// Deterministic investigation (and optional AI hypotheses).
	if resume == nil || resume.Stage == "verified" {
		invOpts := investigate.Options{
			ScanID: scanID, ProjectID: projectID, Root: opts.Root, Store: opts.Store,
			Budget: 200, Workers: 4, Excludes: opts.Config.Excludes,
		}
		if opts.Config.AI && opts.AI != nil {
			invOpts.AI = &ai.InvestigationReviewer{Router: opts.AI, UserID: opts.AIUser, ScanID: opts.ScanID}
		}
		updatedFindings, inv, err := investigate.Run(ctx, verified, invOpts)
		verified = updatedFindings
		investigation = inv
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("investigate: %v", err))
		}
		progress(Progress{Stage: "investigate", Findings: len(verified), Overall: 0.82})
		saveCheckpoint("investigate", verified, warnings, nil, nil)
	} else {
		progress(Progress{Stage: "investigate", Findings: len(verified), Overall: 0.82})
	}

	// AI false-positive triage. Only runs when AI is enabled for the scan and a
	// provider is usable. The model may reject low-confidence findings with
	// high confidence; it can never confirm a finding.
	if opts.Config.AI && opts.AI != nil && opts.AI.HasUsableProvider() {
		if resume == nil || resume.Stage == "verified" || resume.Stage == "investigate" {
			triaged, tstats, terr := triage.AIReview(ctx, opts.AI, opts.AIUser, verified, opts.Root, 12, opts.ScanID)
			verified = triaged
			if terr != nil {
				warnings = append(warnings, fmt.Sprintf("ai triage: %v", terr))
			} else if tstats.Reviewed > 0 {
				warnings = append(warnings, fmt.Sprintf("ai triage: reviewed %d findings, rejected %d false positives, %d uncertain, %d true positives recorded", tstats.Reviewed, tstats.Rejected, tstats.Uncertain, tstats.Confirmed))
			}
			progress(Progress{Stage: "triage", Findings: len(verified), Overall: 0.86})
			saveCheckpoint("triage", verified, warnings, nil, nil)
		} else {
			progress(Progress{Stage: "triage", Findings: len(verified), Overall: 0.86})
		}
	}

	// AI code review and validation layer: reviews source chunks, grounds
	// AI-discovered candidates against real code, validates existing findings,
	// runs a second opinion on high/critical survivors and merges duplicates.
	// AI can never confirm a finding and never invents code evidence.
	if opts.Config.AI && opts.AI != nil && opts.AI.HasUsableProvider() {
		if resume != nil && resume.Stage == "ai" {
			progress(Progress{Stage: "ai-review", Findings: len(verified), Overall: 0.88})
		} else {
			provider, modelName := opts.AI.DefaultModelIdentity()
			allowAuto = false
			if opts.Store != nil && provider != "" && modelName != "" {
				ev, err := opts.Store.LatestAIModelEval(provider, modelName)
				if err != nil || ev == nil {
					// First scan with this provider/model: automatically run the
					// fixed model benchmark so the AI stage can decide for itself
					// whether this model is qualified. No button required.
					progress(Progress{Stage: "ai-benchmark", Findings: len(verified), Overall: 0.87,
						Message: "Checking whether the configured model passes the AI review benchmark"})
					autoEval, bwarnings, berr := aibench.RunResumable(ctx, aibench.DefaultDir(), opts.AI, provider, modelName, opts.AIUser, opts.ScanID, benchResume, func(chk aireview.Checkpoint) {
						saveCheckpoint("triage", verified, warnings, nil, &chk)
					})
					if berr != nil {
						warnings = append(warnings, fmt.Sprintf("ai quality gate: automatic model benchmark failed: %v; AI stays suggestion-only for this scan", berr))
					} else if autoEval != nil {
						if autoEval.ID == "" {
							autoEval.ID = model.NewID("aie")
						}
						// Never cache an interrupted benchmark (for example a
						// server restart); it has no real model verdict.
						if ctx.Err() == nil && autoEval.Calls > 0 {
							if serr := opts.Store.SaveAIModelEval(autoEval); serr != nil {
								warnings = append(warnings, fmt.Sprintf("ai quality gate: could not save automatic benchmark result: %v", serr))
							}
							allowAuto = autoEval.Passed
						} else {
							warnings = append(warnings, "ai quality gate: automatic benchmark was interrupted before it finished and was not saved")
						}
						verdict := "FAILED"
						if autoEval.Passed {
							verdict = "PASSED"
						}
						warnings = append(warnings, fmt.Sprintf("ai quality gate: automatic benchmark of %s %s (recall %.0f%%, precision %.0f%%, false rejections %.0f%%, safe false positives %d, %d calls)",
							modelName, verdict, autoEval.Recall*100, autoEval.Precision*100, autoEval.FalseRejectRate*100, autoEval.SafeFalsePositives, autoEval.Calls))
						for _, w := range bwarnings {
							if !strings.Contains(w, "ai review: model") && !strings.Contains(w, "AI dedup") {
								warnings = append(warnings, w)
							}
						}
					}
				} else {
					allowAuto = ev.Passed
				}
				if ctx.Err() == nil {
					benchResume = nil
					saveCheckpoint("triage", verified, warnings, nil, nil)
				}
			}
			progress(Progress{Stage: "ai-review", Findings: len(verified), Overall: 0.875})
			preAIFindings := append([]model.Finding{}, verified...)
			preAIWarnings := append([]string{}, warnings...)
			ar := aireview.RunWithOptions(ctx, aireview.RunOptions{
				Root: opts.Root, Existing: verified, AI: opts.AI, UserID: opts.AIUser,
				Excludes: opts.Config.Excludes, MaxFileBytes: opts.Config.MaxFileBytes,
				AllowAutoValidation: allowAuto, Provider: provider, Model: modelName, ScanID: opts.ScanID,
				Resume: aiResume,
				SaveCheckpoint: func(chk aireview.Checkpoint) {
					saveCheckpoint("triage", preAIFindings, preAIWarnings, &chk, nil)
				},
			})
			verified = ar.Findings
			warnings = append(preAIWarnings, ar.Warnings...)
			aiResume = nil
			progress(Progress{Stage: "ai-review", Findings: len(verified), Overall: 0.88})
			saveCheckpoint("ai", verified, warnings, nil, nil)
		}
	}

	// Pull-request scoped scanning: keep findings in changed lines only when a
	// diff base is configured.
	if strings.TrimSpace(opts.Config.DiffBase) != "" {
		if sc, derr := prscan.ChangedLines(opts.Root, opts.Config.DiffBase); derr != nil {
			warnings = append(warnings, fmt.Sprintf("pr scan: %v (reporting all findings)", derr))
		} else {
			inScope, outScope := prscan.Filter(verified, sc)
			verified = inScope
			warnings = append(warnings, fmt.Sprintf("pr scan: %d changed files, %d findings in changed code, %d pre-existing findings outside diff scope hidden", len(sc.Files), len(inScope), len(outScope)))
		}
	}

	// Remediation guidance and patches.
	remediate.GenerateAll(verified, opts.Root)
	progress(Progress{Stage: "remediate", Findings: len(verified), Overall: 0.9})

	// Due dates from the severity SLA policy and reproduction proof for HTTP findings.
	applyWorkflowDefaults(verified, opts.SLADays, start)

	// Persist findings and scan completion.
	finished := time.Now()
	durationMS := finished.Sub(start).Milliseconds()
	finalFindings := verified
	if opts.Store != nil {
		if projectID != "" {
			if _, err := opts.Store.UpsertFindings(projectID, scanID, finalFindings); err != nil {
				scan.Status = "failed"
				scan.Error = err.Error()
				scan.FinishedAt = &finished
				scan.DurationMS = durationMS
				_ = opts.Store.UpdateScan(scan)
				return nil, fmt.Errorf("persist findings: %w", err)
			}
		} else {
			warnings = append(warnings, "scan has no project id; findings were not persisted")
		}
	}
	summary := BuildSummary(finalFindings, filesScanned, linesScanned, runNames, skipped, toolIntegrations, warnings, durationMS)
	scan.Summary = &summary
	if ctx.Err() != nil {
		// A user cancel marks the scan stage "cancelling" first. Without that
		// marker the context was cancelled by a server shutdown, which is an
		// interruption, not a user cancellation.
		scan.Status = "interrupted"
		scan.Error = "scan interrupted: server stopped before the scan finished"
		if opts.Store != nil {
			if cur, gerr := opts.Store.GetScan(scanID); gerr == nil && cur != nil && cur.Stage == "cancelling" {
				scan.Status = "cancelled"
				scan.Error = "scan cancelled"
			}
		}
	} else {
		scan.Status = "completed"
	}
	scan.Stage = "done"
	scan.Progress = 1
	scan.FinishedAt = &finished
	scan.DurationMS = durationMS
	if opts.Store != nil {
		if err := opts.Store.UpdateScan(scan); err != nil {
			return nil, fmt.Errorf("update scan: %w", err)
		}
		if scan.Status == "completed" || scan.Status == "cancelled" {
			_ = opts.Store.ClearScanCheckpoint(scanID)
		}
	}
	progress(Progress{Stage: "done", Findings: len(finalFindings), DurationMS: durationMS, Overall: 1})

	return &Result{
		Scan: scan, Findings: finalFindings, Investigation: investigation,
		Warnings: warnings, BaselineFixed: baselineFixed,
	}, nil
}

func runEngine(ctx context.Context, name string, opts Options) engineResult {
	start := time.Now()
	res := engineResult{name: name}
	switch name {
	case "secrets":
		f, stats, w := secrets.Scan(ctx, opts.Root, secrets.Options{
			Excludes: opts.Config.Excludes, MaxFileBytes: opts.Config.MaxFileBytes, IncludeTests: opts.Config.IncludeTests,
		})
		res.findings, res.stats, res.warnings = f, stats, w
	case "sast":
		f, stats, w := sast.Scan(ctx, opts.Root, sast.Options{
			Excludes: opts.Config.Excludes, MaxFileBytes: opts.Config.MaxFileBytes, IncludeTests: opts.Config.IncludeTests,
		})
		res.findings, res.stats, res.warnings = f, stats, w
	case "sca":
		allowNet := opts.AllowNetwork && !opts.Offline
		if hasOfflineIntel(opts.Root, opts.IntelDir) {
			allowNet = false
		}
		var researcher sca.AdvisoryResearcher
		if opts.Config.AI && opts.AI != nil {
			researcher = &ai.AdvisoryResearcher{Router: opts.AI, UserID: opts.AIUser, ScanID: opts.ScanID}
		}
		f, stats, w := sca.Scan(ctx, opts.Root, sca.Options{
			Excludes: opts.Config.Excludes, MaxFileBytes: opts.Config.MaxFileBytes, IncludeTests: opts.Config.IncludeTests,
			Offline: !allowNet, AllowNetwork: allowNet, Store: opts.Store, IntelDir: opts.IntelDir,
			AI: researcher,
		})
		res.findings, res.stats, res.warnings = f, stats, w
	case "iac":
		f, stats, w := iac.Scan(ctx, opts.Root, iac.Options{
			Excludes: opts.Config.Excludes, MaxFileBytes: opts.Config.MaxFileBytes, IncludeTests: opts.Config.IncludeTests,
		})
		res.findings, res.stats, res.warnings = f, stats, w
	case "dast":
		target := opts.Target
		if target == "" {
			target = opts.Config.Target
		}
		cfgDast := opts.Config
		if cfgDast.OpenAPI != "" && len(cfgDast.ProtectedPaths) == 0 && cfgDast.Auth != nil {
			candidates := []string{cfgDast.OpenAPI}
			if !filepath.IsAbs(cfgDast.OpenAPI) && opts.Root != "" {
				candidates = append(candidates, filepath.Join(opts.Root, cfgDast.OpenAPI))
			}
			for _, cand := range candidates {
				if spec, serr := apisec.ParseSpecFile(cand); serr == nil {
					seen := map[string]bool{}
					var paths []string
					for _, ep := range spec.Endpoints {
						if ep.HasSecurity && !seen[ep.Path] {
							seen[ep.Path] = true
							paths = append(paths, ep.Path)
						}
					}
					cfgDast.ProtectedPaths = paths
					break
				}
			}
		}
		f, w := dast.Scan(ctx, dast.Options{Target: target, Config: cfgDast})
		res.findings, res.warnings = f, w
	case "api":
		target := opts.Target
		if target == "" {
			target = opts.Config.Target
		}
		f, w := apisec.Scan(ctx, apisec.Options{
			Target: target, SpecPath: opts.Config.OpenAPI, Root: opts.Root, Config: opts.Config,
		})
		res.findings, res.warnings = f, w
	default:
		res.warnings = []string{fmt.Sprintf("%s: unknown scan type", name)}
	}
	res.duration = time.Since(start).Milliseconds()
	return res
}

func hasOfflineIntel(root, intelDir string) bool {
	candidates := []string{intelDir, root}
	for _, base := range candidates {
		if base == "" {
			continue
		}
		for _, name := range []string{"offline_intel.json", "offline-intel.json", filepath.Join("intel", "osv.json"), filepath.Join("intel", "advisories.json")} {
			path := filepath.Join(base, name)
			if info, err := os.Stat(path); err == nil && !info.IsDir() {
				return true
			}
		}
	}
	return false
}

func repoStats(root string, cfg model.ScanConfig, results []engineResult) (int, int) {
	if root != "" {
		_, stats, err := fileutil.Walk(root, fileutil.Options{
			Excludes: cfg.Excludes, MaxFileBytes: cfg.MaxFileBytes, IncludeTests: cfg.IncludeTests,
		})
		if err == nil && stats.FilesScanned > 0 {
			return stats.FilesScanned, stats.LinesScanned
		}
	}
	files, lines := 0, 0
	for _, r := range results {
		if r.stats.FilesScanned > files {
			files = r.stats.FilesScanned
		}
		if r.stats.LinesScanned > lines {
			lines = r.stats.LinesScanned
		}
	}
	return files, lines
}

// BuildSummary derives a scan summary from findings. It is shared by the scan
// runner and the CI ingest endpoint so uploaded scans count findings the same
// way as local scans.
func BuildSummary(findings []model.Finding, files, lines int, engines, skipped, toolsUsed, warnings []string, durationMS int64) model.Summary {
	s := model.Summary{
		Total:            len(findings),
		BySeverity:       map[string]int{},
		ByStatus:         map[string]int{},
		ByEngine:         map[string]int{},
		FilesScanned:     files,
		LinesScanned:     lines,
		DurationMS:       durationMS,
		EnginesRun:       engines,
		EnginesSkipped:   skipped,
		ToolIntegrations: toolsUsed,
		Errors:           warnings,
	}
	for _, f := range findings {
		s.BySeverity[f.Severity]++
		s.ByStatus[f.Status]++
		s.ByEngine[f.Engine]++
		if f.Status != model.StatusFixed && f.Status != model.StatusRejected {
			s.Open++
		}
		if f.Status == model.StatusConfirmed {
			s.Confirmed++
		}
	}
	s.RiskScore = s.ComputeRiskScore()
	return s
}
