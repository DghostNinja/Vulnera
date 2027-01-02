package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"vulnera/internal/ai"
	"vulnera/internal/applive"
	"vulnera/internal/benchmark"
	"vulnera/internal/config"
	"vulnera/internal/engine/sca"
	"vulnera/internal/importer"
	"vulnera/internal/keys"
	"vulnera/internal/model"
	"vulnera/internal/prscan"
	"vulnera/internal/report"
	"vulnera/internal/scan"
	"vulnera/internal/store"
	"vulnera/internal/threatmodel"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "vulnera %s (%s, %s/%s)\n", config.AppVersion, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	case "scan":
		return cmdScan(args[1:], stdout, stderr)
	case "report":
		return cmdReport(args[1:], stdout, stderr)
	case "benchmark":
		return cmdBenchmark(args[1:], stdout, stderr)
	case "intel":
		return cmdIntel(args[1:], stdout, stderr)
	case "gate":
		return cmdGate(args[1:], stdout, stderr)
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "serve":
		return cmdServe(args[1:], stdout, stderr)
	case "healthcheck":
		return cmdHealthcheck(args[1:], stdout, stderr)
	case "ai":
		return cmdAI(args[1:], stdout, stderr)
	case "keys":
		return cmdKeys(args[1:], stdout, stderr)
	case "patch":
		return cmdPatch(args[1:], stdout, stderr)
	case "rescan":
		return cmdRescan(args[1:], stdout, stderr)
	case "import":
		return cmdImport(args[1:], stdout, stderr)
	case "upload":
		return cmdUpload(args[1:], stdout, stderr)
	case "threatmodel":
		return cmdThreatModel(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "vulnera: unknown command %q\n", args[0])
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  vulnera scan [path] [flags]
  vulnera report --format sarif|json|csv|md|html|xml|pdf --kind exec|tech --scan <id|latest> --out file
  vulnera serve [--addr 127.0.0.1:8080]
  vulnera healthcheck [--addr 127.0.0.1:8080]
  vulnera ai status|test|chat|benchmark
  vulnera keys list|add|remove|test
  vulnera patch --finding <id> --approve
  vulnera rescan --finding <id>
  vulnera benchmark [--suite all] [--json]
  vulnera intel sync|status
  vulnera import --zip file.zip --name <name> | --git <url> [--branch b] [--username u] [--token-env VAR]
  vulnera upload --server <url> [--scan <id|latest>] [--project <name>] [--token-env VULNERA_TOKEN]
  vulnera threatmodel --project <id|name>
  vulnera gate --scan <id|latest> --fail-on high
  vulnera version

Flags:
  --help    show this help and exit.
`)
}

func fail(stderr io.Writer, format string, a ...any) int {
	msg := fmt.Sprintf(format, a...)
	if !strings.HasPrefix(msg, "vulnera:") {
		msg = "vulnera: " + msg
	}
	fmt.Fprintln(stderr, msg)
	return 2
}

type multiFlag struct {
	values []string
}

func (m *multiFlag) String() string { return strings.Join(m.values, ",") }
func (m *multiFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			m.values = append(m.values, part)
		}
	}
	return nil
}

func parseFlexible(fs *flag.FlagSet, args []string) ([]string, error) {
	var flagArgs, positionals []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			if !strings.Contains(a, "=") {
				name := strings.TrimLeft(a, "-")
				if f := fs.Lookup(name); f != nil {
					if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); !ok || !bf.IsBoolFlag() {
						if i+1 < len(args) {
							i++
							flagArgs = append(flagArgs, args[i])
						}
					}
				}
			}
		} else {
			positionals = append(positionals, a)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	positionals = append(positionals, fs.Args()...)
	return positionals, nil
}

func openedFlags(fs *flag.FlagSet) map[string]bool {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	return set
}

func openStore(dataDir string) (*store.Store, error) {
	if dataDir == "" {
		cfg := config.Default()
		dataDir = cfg.Server.DataDir
	}
	return store.Open(dataDir)
}

func resolveScan(st *store.Store, id string) (*model.Scan, error) {
	id = strings.TrimSpace(id)
	if id == "" || strings.EqualFold(id, "latest") {
		scans, err := st.ListScans("", 100)
		if err != nil {
			return nil, err
		}
		for i := range scans {
			if scans[i].Status == "completed" {
				return &scans[i], nil
			}
		}
		if len(scans) > 0 {
			return &scans[0], nil
		}
		return nil, fmt.Errorf("no scans found")
	}
	sc, err := st.GetScan(id)
	if err != nil {
		if store.IsNotFound(err) {
			return nil, fmt.Errorf("scan not found: %s", id)
		}
		return nil, err
	}
	return sc, nil
}

func isTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func useColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	return isTTY(w)
}

func colorize(w io.Writer, code, text string, color bool) string {
	if !color || code == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func severityColor(sev string) string {
	switch strings.ToLower(sev) {
	case model.SeverityCritical:
		return "31"
	case model.SeverityHigh:
		return "33"
	case model.SeverityMedium:
		return "33"
	case model.SeverityLow:
		return "34"
	case model.SeverityInfo:
		return "90"
	}
	return ""
}

func thousands(n int) string {
	s := fmt.Sprintf("%d", n)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	var out []byte
	for i, c := range []byte(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, c)
	}
	if neg {
		return "-" + string(out)
	}
	return string(out)
}

func durationLabel(ms int64) string {
	if ms < 0 {
		ms = 0
	}
	if ms < 60000 {
		return fmt.Sprintf("%.2fs", float64(ms)/1000)
	}
	sec := ms / 1000
	return fmt.Sprintf("%dm %ds", sec/60, sec%60)
}

type scanFlags struct {
	fs          *flag.FlagSet
	types       multiFlag
	headers     multiFlag
	target      string
	openapi     string
	format      string
	out         string
	failOn      string
	ai          bool
	tools       bool
	baseline    string
	depth       int
	maxReq      int
	intensity   string
	bearer      string
	cookie      string
	exclude     string
	concurrency int
	timeout     int
	quiet       bool
	project     string
	dataDir     string
	offline     bool
	diffBase    string
	prRef       string
	runApp      bool
	tokenEnv    string
}

func cmdScan(args []string, stdout, stderr io.Writer) int {
	cfg, err := config.Load("")
	if err != nil {
		return fail(stderr, "%v", err)
	}
	sf := &scanFlags{}
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Var(&sf.types, "type", "scan types (sast,secrets,sca,iac,dast,api), repeatable or comma separated.")
	fs.Var(&sf.headers, "header", "extra request header key=value, repeatable.")
	fs.StringVar(&sf.target, "target", "", "target URL for dynamic scans.")
	fs.StringVar(&sf.openapi, "openapi", "", "openapi specification file path.")
	fs.StringVar(&sf.format, "format", "terminal", "output format: terminal, json, sarif.")
	fs.StringVar(&sf.out, "out", "", "write output to file.")
	fs.StringVar(&sf.failOn, "fail-on", "", "exit 1 when a finding at or above this severity exists.")
	fs.BoolVar(&sf.ai, "ai", false, "enable AI assisted investigation when a provider is configured.")
	fs.BoolVar(&sf.tools, "tools", cfg.Scan.UseTools, "run installed external scanner adapters.")
	fs.StringVar(&sf.baseline, "baseline", "", "baseline scan id for delta comparison.")
	fs.IntVar(&sf.depth, "depth", 0, "crawl depth for dynamic scans.")
	fs.IntVar(&sf.maxReq, "max-req", cfg.Scan.MaxRequests, "maximum requests for dynamic scans.")
	fs.StringVar(&sf.intensity, "intensity", cfg.Scan.Intensity, "scan intensity: light, standard, thorough.")
	fs.StringVar(&sf.bearer, "bearer", "", "bearer token for dynamic scans.")
	fs.StringVar(&sf.cookie, "cookie", "", "cookie header value for dynamic scans.")
	fs.StringVar(&sf.exclude, "exclude", "", "comma separated path excludes.")
	fs.IntVar(&sf.concurrency, "concurrency", cfg.Scan.Concurrency, "engine concurrency.")
	fs.IntVar(&sf.timeout, "timeout", cfg.Scan.TimeoutSec, "timeout in seconds.")
	fs.BoolVar(&sf.quiet, "quiet", false, "suppress progress and warnings.")
	fs.StringVar(&sf.project, "project", "", "project name (default: directory name).")
	fs.StringVar(&sf.dataDir, "data-dir", "", "data directory containing vulnera.db.")
	fs.BoolVar(&sf.offline, "offline", false, "do not query threat intelligence networks.")
	fs.StringVar(&sf.diffBase, "diff-base", "", "only report findings in lines changed since this git ref (pull-request scanning).")
	fs.StringVar(&sf.prRef, "pr", "", "post inline review comments to this GitHub PR (owner/repo#123).")
	fs.StringVar(&sf.tokenEnv, "token-env", "GITHUB_TOKEN", "environment variable holding the GitHub token for --pr.")
	fs.BoolVar(&sf.runApp, "run-app", false, "also build and start a simple Dockerfile app in a safe container, then run a live DAST scan.")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vulnera scan [path] [flags]")
		fmt.Fprintln(stderr, "Flags:")
		fs.PrintDefaults()
	}
	positionals, err := parseFlexible(fs, args)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	pathArg := "."
	if len(positionals) > 0 && positionals[0] != "" {
		pathArg = positionals[0]
	}
	absRoot, err := filepath.Abs(pathArg)
	if err != nil {
		return fail(stderr, "resolve path: %v", err)
	}
	if info, err := os.Stat(absRoot); err != nil || !info.IsDir() {
		if err != nil {
			return fail(stderr, "path not found: %s", pathArg)
		}
		if !info.IsDir() {
			return fail(stderr, "path is not a directory: %s", pathArg)
		}
	}
	if sf.out != "" && sf.format != "terminal" && sf.format != "json" && sf.format != "sarif" {
		return fail(stderr, "unsupported scan format %q", sf.format)
	}
	types := sf.types.values
	if len(types) == 0 {
		types = []string{"sast", "secrets", "sca", "iac"}
	}
	excludes := append([]string{}, cfg.Scan.Excludes...)
	if sf.exclude != "" {
		for _, e := range strings.Split(sf.exclude, ",") {
			e = strings.TrimSpace(e)
			if e != "" {
				excludes = append(excludes, e)
			}
		}
	}
	headers := map[string]string{}
	for _, h := range sf.headers.values {
		parts := strings.SplitN(h, "=", 2)
		if len(parts) == 2 {
			headers[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	var auth *model.DASTAuth
	if sf.bearer != "" {
		auth = &model.DASTAuth{Type: "bearer", Token: sf.bearer}
	} else if sf.cookie != "" {
		auth = &model.DASTAuth{Type: "cookie", Token: sf.cookie}
	}
	scanCfg := model.ScanConfig{
		Types: types, Path: pathArg, Target: sf.target, Depth: sf.depth,
		MaxRequests: sf.maxReq, TimeoutSec: sf.timeout, Concurrency: sf.concurrency,
		Excludes: excludes, Headers: headers, Auth: auth, OpenAPI: sf.openapi,
		AI: sf.ai, UseTools: sf.tools, FailOn: sf.failOn, BaselineScanID: sf.baseline,
		Intensity: sf.intensity, MaxFileBytes: cfg.Scan.MaxFileBytes, DiffBase: sf.diffBase,
	}
	dataDir := sf.dataDir
	if dataDir == "" {
		dataDir = cfg.Server.DataDir
	} else if c2, cerr := loadConfigForDataDir(dataDir); cerr == nil {
		cfg = c2
	}
	st, err := openStore(dataDir)
	if err != nil {
		return fail(stderr, "open store: %v", err)
	}
	defer st.Close()

	projectName := sf.project
	if projectName == "" {
		projectName = filepath.Base(absRoot)
		if projectName == "." || projectName == string(filepath.Separator) || projectName == "" {
			projectName = "default"
		}
	}
	project, err := st.FindOrCreateProject(projectName, absRoot)
	if err != nil {
		return fail(stderr, "create project: %v", err)
	}
	var aiRouter *ai.Router
	if sf.ai {
		km, kerr := keys.New(st, dataDir)
		if kerr != nil {
			fmt.Fprintf(stderr, "warning: ai: key manager unavailable: %v\n", kerr)
		} else {
			aiRouter = ai.NewRouter(cfg, km, st)
			if !aiRouter.HasUsableProvider() {
				fmt.Fprintln(stderr, "warning: ai: no usable provider configured; deterministic investigation still runs")
				aiRouter = nil
			}
		}
	}

	termOut := isTTY(stdout)
	termErr := isTTY(stderr)
	progressEnabled := !sf.quiet
	lastProgressLen := 0
	progress := func(p scan.Progress) {
		if !progressEnabled {
			return
		}
		if p.Stage == "engines" && p.Engine != "" {
			if termErr {
				line := fmt.Sprintf("scanning  %d/%d engines  %s  %s files", p.Index, p.Total, p.Engine, thousands(p.Files))
				pad := ""
				if len(line) < lastProgressLen {
					pad = strings.Repeat(" ", lastProgressLen-len(line))
				}
				lastProgressLen = len(line)
				fmt.Fprintf(stderr, "\r%s%s", line, pad)
			} else {
				fmt.Fprintf(stderr, "%-9s %s findings  %s\n", p.Engine, thousands(p.Findings), durationLabel(p.DurationMS))
			}
		} else if p.Stage == "done" && termErr && lastProgressLen > 0 {
			fmt.Fprintln(stderr)
			lastProgressLen = 0
		}
	}
	res, err := scan.Run(context.Background(), scan.Options{
		Root: absRoot, Target: sf.target, Types: types, Config: scanCfg,
		Store: st, ProjectID: project.ID, AllowNetwork: !sf.offline,
		Offline: sf.offline, Progress: progress, AI: aiRouter, AIUser: "cli",
		SLADays: cfg.Scan.SLADays,
	})
	if err != nil {
		return fail(stderr, "scan: %v", err)
	}
	if !sf.quiet {
		for _, w := range res.Warnings {
			fmt.Fprintf(stderr, "warning: %s\n", w)
		}
	}
	var outBytes []byte
	switch strings.ToLower(sf.format) {
	case "terminal", "":
		outBytes = renderScanTerminal(res, project, pathArg, termOut)
	case "json":
		payload := struct {
			Scan          *model.Scan          `json:"scan"`
			Findings      []model.Finding      `json:"findings"`
			Investigation *model.Investigation `json:"investigation,omitempty"`
			Warnings      []string             `json:"warnings,omitempty"`
		}{res.Scan, res.Findings, res.Investigation, res.Warnings}
		b, _ := json.MarshalIndent(payload, "", "  ")
		outBytes = append(b, '\n')
	case "sarif":
		b, err := report.Build(report.KindTechnical, report.FormatSARIF, report.Input{
			Scan: *res.Scan, Project: project, Findings: res.Findings,
		})
		if err != nil {
			return fail(stderr, "render sarif: %v", err)
		}
		outBytes = b
	default:
		return fail(stderr, "unsupported scan format %q", sf.format)
	}
	if sf.out != "" {
		if dir := filepath.Dir(sf.out); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return fail(stderr, "create output directory: %v", err)
			}
		}
		if err := os.WriteFile(sf.out, outBytes, 0o644); err != nil {
			return fail(stderr, "write output: %v", err)
		}
	} else {
		_, _ = stdout.Write(outBytes)
	}

	// Pull-request review comments (GitHub).
	if sf.prRef != "" {
		ref, perr := prscan.ParsePRRef(sf.prRef)
		if perr != nil {
			fmt.Fprintf(stderr, "warning: pr comments skipped: %v\n", perr)
		} else {
			token := os.Getenv(sf.tokenEnv)
			if token == "" {
				fmt.Fprintf(stderr, "warning: pr comments skipped: %s is not set\n", sf.tokenEnv)
			} else {
				var scope *prscan.Scope
				if sf.diffBase != "" {
					scope, _ = prscan.ChangedLines(absRoot, sf.diffBase)
				}
				hits := prscan.Gate(res.Findings, sf.failOn, time.Now())
				body := prscan.SummaryBody(project.Name, scope, res.Findings, nil, sf.failOn, hits)
				comments := prscan.Comments(res.Findings, 20)
				status, url, prErr := prscan.PostReview(context.Background(), token, ref, "", body, comments)
				if prErr != nil {
					fmt.Fprintf(stderr, "warning: could not post PR review (%d): %v\n", status, prErr)
					for _, c := range comments {
						fmt.Fprintf(stderr, "  comment %s:%d %s\n", c.Path, c.Line, strings.SplitN(c.Body, "\n", 2)[0])
					}
				} else {
					fmt.Fprintf(stderr, "PR review posted: %s (%d inline comments)\n", url, len(comments))
				}
			}
		}
	}

	// Optional opt-in: start a simple Dockerfile app in a disposable, limited
	// container and run a separate live DAST scan against it.
	var liveFindings []model.Finding
	if sf.runApp {
		if strings.TrimSpace(sf.target) != "" {
			fmt.Fprintln(stderr, "warning: --run-app ignored because --target was provided")
		} else {
			if !sf.quiet {
				fmt.Fprintln(stderr, "live app: building and starting the app in a safe container...")
			}
			live, lerr := applive.Run(context.Background(), applive.Options{
				Store: st, ProjectID: project.ID, Root: absRoot,
				BaseConfig: scanCfg, SLADays: cfg.Scan.SLADays,
			})
			if lerr != nil {
				fmt.Fprintf(stderr, "warning: live app scan: %v\n", lerr)
			}
			if live != nil {
				total := 0
				if live.Summary != nil {
					total = live.Summary.Total
				}
				fmt.Fprintf(stderr, "live app scan %s on %s: %d findings\n", live.ID, live.Target, total)
				if sf.failOn != "" {
					if lf, ferr := st.ScanFindings(live.ID); ferr == nil {
						liveFindings = lf
					}
				}
			}
		}
	}

	if sf.failOn != "" {
		if !model.ValidSeverity(sf.failOn) {
			return fail(stderr, "invalid severity %q", sf.failOn)
		}
		gateFindings := append([]model.Finding{}, res.Findings...)
		gateFindings = append(gateFindings, liveFindings...)
		count := countGateFindings(gateFindings, sf.failOn)
		line := gateLine(count, sf.failOn)
		if strings.EqualFold(sf.format, "terminal") || sf.format == "" {
			fmt.Fprintln(stdout, line)
		} else {
			fmt.Fprintln(stderr, line)
		}
		if count > 0 {
			return 1
		}
	}
	return 0
}

func renderScanTerminal(res *scan.Result, project *model.Project, pathArg string, color bool) []byte {
	var b bytes.Buffer
	name := project.Name
	if name == "" {
		name = "default"
	}
	displayPath := pathArg
	if abs, err := filepath.Abs(pathArg); err == nil {
		if cwd, err := os.Getwd(); err == nil {
			if rel, err := filepath.Rel(cwd, abs); err == nil && !strings.HasPrefix(rel, "..") {
				if rel == "." {
					displayPath = "."
				} else {
					displayPath = "./" + filepath.ToSlash(rel)
				}
			}
		}
	}
	fmt.Fprintf(&b, "%-28s path %s\n", name, displayPath)
	if res.Scan != nil && res.Scan.Summary != nil {
		s := res.Scan.Summary
		engines := s.EnginesRun
		if len(engines) == 0 {
			engines = res.Scan.Types
		}
		fmt.Fprintf(&b, "engines  %s\n", strings.Join(engines, " "))
		fmt.Fprintf(&b, "%s files  %s lines  %s\n\n", thousands(s.FilesScanned), thousands(s.LinesScanned), durationLabel(s.DurationMS))
		fmt.Fprintf(&b, "critical  %s    high  %s    medium  %s    low  %s\n",
			thousands(s.BySeverity[model.SeverityCritical]), thousands(s.BySeverity[model.SeverityHigh]),
			thousands(s.BySeverity[model.SeverityMedium]), thousands(s.BySeverity[model.SeverityLow]))
		statusLine := fmt.Sprintf("confirmed %s    high confidence %s    potential %s",
			thousands(s.ByStatus[model.StatusConfirmed]), thousands(s.ByStatus[model.StatusHighConfidence]),
			thousands(s.ByStatus[model.StatusPotential]))
		if n := s.ByStatus[model.StatusNeedsInvestigation]; n > 0 {
			statusLine += fmt.Sprintf("    needs investigation %s", thousands(n))
		}
		fmt.Fprintf(&b, "%s\n\n", statusLine)
	}
	if len(res.Findings) == 0 {
		b.WriteString("No findings.\n")
		return b.Bytes()
	}
	findings := append([]model.Finding{}, res.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := model.SeverityRank(findings[i].Severity), model.SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Location.File != findings[j].Location.File {
			return findings[i].Location.File < findings[j].Location.File
		}
		if findings[i].Location.Line != findings[j].Location.Line {
			return findings[i].Location.Line < findings[j].Location.Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	limit := 10
	show := findings
	if len(show) > limit {
		show = show[:limit]
	}
	for _, f := range show {
		sev := strings.ToUpper(f.Severity)
		sevCell := fmt.Sprintf("%-8s", sev)
		if color {
			sevCell = colorize(&b, severityColor(f.Severity), fmt.Sprintf("%-8s", sev), true)
		}
		rule := strings.ReplaceAll(f.Category, "_", "-")
		if rule == "" {
			rule = f.RuleID
		}
		loc := f.Location.File
		if f.Location.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.Location.File, f.Location.Line)
		}
		fmt.Fprintf(&b, "%s  %-18s  %-24s  %s\n", sevCell, rule, loc, firstCWE(f))
	}
	if len(findings) > limit {
		fmt.Fprintf(&b, "%d more findings. Use --format json for all.\n", len(findings)-limit)
	}
	return b.Bytes()
}

func firstCWE(f model.Finding) string {
	if len(f.CWEs) > 0 {
		return f.CWEs[0]
	}
	return ""
}

func countGateFindings(findings []model.Finding, failOn string) int {
	minRank := model.SeverityRank(failOn)
	count := 0
	now := time.Now()
	for _, f := range findings {
		if f.Status == model.StatusRejected || f.Status == model.StatusFixed || f.ActiveWaiver(now) {
			continue
		}
		if model.SeverityRank(f.Severity) >= minRank {
			count++
		}
	}
	return count
}

func gateLine(count int, failOn string) string {
	sev := strings.ToLower(failOn)
	if count == 0 {
		return fmt.Sprintf("gate: pass (fail-on: %s)", sev)
	}
	noun := "findings"
	if count == 1 {
		noun = "finding"
	}
	return fmt.Sprintf("gate: fail, %d %s at or above %s", count, noun, sev)
}

func cmdGate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scanID := fs.String("scan", "latest", "scan id or latest.")
	failOn := fs.String("fail-on", "high", "severity threshold: critical, high, medium, low, info.")
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vulnera gate --scan <id|latest> --fail-on high")
		fs.PrintDefaults()
	}
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	if !model.ValidSeverity(*failOn) {
		return fail(stderr, "invalid severity %q", *failOn)
	}
	st, err := openStore(*dataDir)
	if err != nil {
		return fail(stderr, "open store: %v", err)
	}
	defer st.Close()
	sc, err := resolveScan(st, *scanID)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	findings, err := st.ScanFindings(sc.ID)
	if err != nil {
		return fail(stderr, "load scan findings: %v", err)
	}
	count := countGateFindings(findings, *failOn)
	fmt.Fprintln(stdout, gateLine(count, *failOn))
	if count > 0 {
		return 1
	}
	return 0
}

func cmdReport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "json", "report format: json, sarif, csv, md, html, xml, pdf.")
	kind := fs.String("kind", "exec", "report kind: exec or tech.")
	scanID := fs.String("scan", "latest", "scan id or latest.")
	out := fs.String("out", "", "output file path.")
	org := fs.String("org", "", "organization name for report branding.")
	color := fs.String("color", "", "accent color for report branding.")
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vulnera report --format sarif|json|csv|md|html|xml|pdf --kind exec|tech --scan <id|latest> --out file")
		fs.PrintDefaults()
	}
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	k, err := report.NormalizeKind(*kind)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	f, err := report.NormalizeFormat(*format)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	st, err := openStore(*dataDir)
	if err != nil {
		return fail(stderr, "open store: %v", err)
	}
	defer st.Close()
	sc, err := resolveScan(st, *scanID)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	findings, err := st.ScanFindings(sc.ID)
	if err != nil {
		return fail(stderr, "load scan findings: %v", err)
	}
	var proj *model.Project
	if p, err := st.GetProject(sc.ProjectID); err == nil {
		proj = p
	}
	var baseline *model.Scan
	if sc.Config.BaselineScanID != "" {
		if b, err := st.GetScan(sc.Config.BaselineScanID); err == nil {
			baseline = b
		}
	}
	in := report.Input{
		Scan: *sc, Project: proj, Findings: findings, Baseline: baseline,
		Branding: report.Branding{OrgName: *org, Color: *color},
	}
	data, err := report.Build(k, f, in)
	if err != nil {
		return fail(stderr, "build report: %v", err)
	}
	if *out == "" {
		_, _ = stdout.Write(data)
		return 0
	}
	if dir := filepath.Dir(*out); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fail(stderr, "create output directory: %v", err)
		}
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		return fail(stderr, "write report: %v", err)
	}
	rec := &model.ReportRecord{
		ScanID: sc.ID, ProjectID: sc.ProjectID, Kind: k, Format: f,
		File: *out, Size: int64(len(data)), CreatedBy: "cli",
	}
	if err := st.SaveReport(rec); err != nil {
		return fail(stderr, "record report: %v", err)
	}
	return 0
}

func cmdBenchmark(args []string, stdout, stderr io.Writer) int {
	cfg, err := config.Load("")
	if err != nil {
		return fail(stderr, "%v", err)
	}
	fs := flag.NewFlagSet("benchmark", flag.ContinueOnError)
	fs.SetOutput(stderr)
	suite := fs.String("suite", "all", "fixture suite name or comma separated fixture names.")
	jsonOut := fs.Bool("json", false, "output machine readable JSON.")
	fixturesDir := fs.String("fixtures", "benchmarks/fixtures", "benchmark fixtures directory.")
	baselinePath := fs.String("baseline", "benchmarks/baseline.json", "baseline file path.")
	update := fs.Bool("update-baseline", false, "overwrite the saved baseline.")
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vulnera benchmark [--suite all] [--json]")
		fs.PrintDefaults()
	}
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	dd := *dataDir
	if dd == "" {
		dd = cfg.Server.DataDir
	}
	st, err := openStore(dd)
	if err != nil {
		return fail(stderr, "open store: %v", err)
	}
	defer st.Close()
	run, err := benchmark.Run(context.Background(), benchmark.Options{
		FixturesDir: *fixturesDir, Suite: *suite, Store: st,
		BaselinePath: *baselinePath, UpdateBaseline: *update,
		MaxF1Drop: cfg.Benchmark.MaxF1Drop, MinRecall: cfg.Benchmark.MinRecall,
		Version: config.AppVersion,
	})
	if err != nil {
		return fail(stderr, "benchmark: %v", err)
	}
	if *jsonOut {
		b, _ := json.MarshalIndent(run, "", "  ")
		_, _ = stdout.Write(append(b, '\n'))
	} else {
		m := run.Metrics
		fmt.Fprintf(stdout, "benchmark  suite %s  version %s\n", run.Suite, run.Version)
		fmt.Fprintf(stdout, "TP %d  FP %d  TN %d  FN %d\n", m.TP, m.FP, m.TN, m.FN)
		fmt.Fprintf(stdout, "precision %.1f%%  recall %.1f%%  F1 %.1f%%\n", m.Precision*100, m.Recall*100, m.F1*100)
		fmt.Fprintf(stdout, "verify accuracy %.1f%%  coverage %.1f%%  duration %s\n", m.VerifyAccuracy*100, m.Coverage*100, durationLabel(m.DurationMS))
		if run.BaselineID == "" {
			fmt.Fprintf(stdout, "baseline  none (saved)\n")
		} else {
			fmt.Fprintf(stdout, "baseline  %s\n", run.BaselineID)
		}
		if run.Regression {
			fmt.Fprintf(stdout, "regression  yes\n")
			for _, r := range run.Regressions {
				fmt.Fprintf(stdout, "  %s\n", r)
			}
		} else if run.BaselineID != "" {
			fmt.Fprintf(stdout, "regression  no\n")
		}
		for _, c := range run.Cases {
			if c.Outcome == "fp" || c.Outcome == "fn" {
				fmt.Fprintf(stdout, "  %s  %s  %s  %s:%d  %s\n", strings.ToUpper(c.Outcome), c.Fixture, c.Category, c.File, c.Line, c.Expected)
			}
		}
	}
	if run.Regression {
		return 1
	}
	return 0
}

func cmdIntel(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return fail(stderr, "usage: vulnera intel sync|status")
	}
	switch args[0] {
	case "status":
		return cmdIntelStatus(args[1:], stdout, stderr)
	case "sync":
		return cmdIntelSync(args[1:], stdout, stderr)
	default:
		return fail(stderr, "unknown intel command %q", args[0])
	}
}

func cmdIntelStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intel status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	st, err := openStore(*dataDir)
	if err != nil {
		return fail(stderr, "open store: %v", err)
	}
	defer st.Close()
	advCount := st.CountAdvisories()
	kevCount := st.CountKEV()
	fmt.Fprintf(stdout, "advisories  %s\n", thousands(advCount))
	fmt.Fprintf(stdout, "kev         %s\n", thousands(kevCount))
	fmt.Fprintln(stdout, "sources")
	states, err := st.ListIntelSync()
	if err != nil {
		return fail(stderr, "list intel sync: %v", err)
	}
	if len(states) == 0 {
		fmt.Fprintln(stdout, "  none")
		fmt.Fprintln(stdout, "cache age   never")
		return 0
	}
	var newest time.Time
	for _, src := range states {
		last := src.LastSync
		if last == "" {
			last = "never"
		} else if t, err := parseTime(last); err == nil && t.After(newest) {
			newest = t
		}
		line := fmt.Sprintf("  %-10s %-32s %d", src.Source, last, src.Items)
		if src.LastError != "" {
			line += "  error: " + src.LastError
		}
		fmt.Fprintln(stdout, line)
	}
	if newest.IsZero() {
		fmt.Fprintln(stdout, "cache age   never")
	} else {
		fmt.Fprintf(stdout, "cache age   %s\n", ageLabel(time.Since(newest)))
	}
	return 0
}

func parseTime(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}

func ageLabel(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm %ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	days := int(d.Hours()) / 24
	return fmt.Sprintf("%dd %dh", days, int(d.Hours())%24)
}

func cmdIntelSync(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intel sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	skipNVD := fs.Bool("skip-nvd", false, "skip the NVD bulk refresh.")
	days := fs.Int("days", 7, "recent NVD window in days.")
	limit := fs.Int("limit", 50, "maximum recent NVD items.")
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	st, err := openStore(*dataDir)
	if err != nil {
		return fail(stderr, "open store: %v", err)
	}
	defer st.Close()
	counts, errsMap := sca.SyncIntel(context.Background(), st, sca.SyncOptions{
		APIKey: os.Getenv("NVD_API_KEY"), NVDDays: *days, NVDLimit: *limit, SkipNVD: *skipNVD,
	})
	var sources []string
	for k := range counts {
		sources = append(sources, k)
	}
	sort.Strings(sources)
	for _, src := range sources {
		fmt.Fprintf(stdout, "%s  %d items\n", src, counts[src])
	}
	var errSources []string
	for k := range errsMap {
		errSources = append(errSources, k)
	}
	sort.Strings(errSources)
	for _, src := range errSources {
		fmt.Fprintf(stderr, "vulnera: intel sync %s: %s\n", src, errsMap[src])
	}
	if len(errsMap) > 0 {
		return 2
	}
	return 0
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "vulnera.yaml", "config file path.")
	force := fs.Bool("force", false, "overwrite an existing config file.")
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	if _, err := os.Stat(*out); err == nil && !*force {
		return fail(stderr, "config already exists: %s (use --force to overwrite)", *out)
	}
	cfg := config.Default()
	if err := cfg.Save(*out); err != nil {
		return fail(stderr, "write config: %v", err)
	}
	fmt.Fprintf(stdout, "wrote %s\n", *out)
	return 0
}

var _ = errors.New

func cmdHealthcheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "", "server address to probe")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	a := strings.TrimSpace(*addr)
	if a == "" {
		if v := os.Getenv("VULNERA_ADDR"); v != "" {
			a = v
		}
	}
	if a == "" {
		if cfg, err := config.Load(""); err == nil && cfg.Server.Addr != "" {
			a = cfg.Server.Addr
		}
	}
	if a == "" {
		a = "127.0.0.1:8080"
	}
	if strings.HasPrefix(a, ":") {
		a = "127.0.0.1" + a
	}
	if !strings.Contains(a, ":") {
		a += ":8080"
	}
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Get("http://" + a + "/healthz")
	if err != nil {
		fmt.Fprintf(stderr, "vulnera: healthcheck failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(stderr, "vulnera: healthcheck returned status %d\n", resp.StatusCode)
		return 1
	}
	fmt.Fprintln(stdout, "ok")
	return 0
}

func cmdImport(args []string, stdout, stderr io.Writer) int {
	cfg, err := config.Load("")
	if err != nil {
		return fail(stderr, "%v", err)
	}
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	zipPath := fs.String("zip", "", "zip or tar.gz archive to import.")
	gitURL := fs.String("git", "", "git repository URL to clone.")
	name := fs.String("name", "", "project name (default: archive name or repository name).")
	desc := fs.String("description", "", "project description.")
	branch := fs.String("branch", "", "git branch to clone.")
	username := fs.String("username", "", "git username for token authentication (default x-access-token).")
	tokenEnv := fs.String("token-env", "", "name of an environment variable holding the git access token (never pass tokens as flags).")
	dataDir := fs.String("data-dir", cfg.Server.DataDir, "data directory containing vulnera.db.")
	if err := fs.Parse(args); err != nil {
		return fail(stderr, "%v", err)
	}
	if (*zipPath == "" && *gitURL == "") || (*zipPath != "" && *gitURL != "") {
		return fail(stderr, "use exactly one of --zip or --git")
	}
	st, err := openStore(*dataDir)
	if err != nil {
		return fail(stderr, "open store: %v", err)
	}
	defer st.Close()
	p := &model.Project{Name: strings.TrimSpace(*name), Description: *desc}
	if *zipPath != "" {
		abs, aerr := filepath.Abs(*zipPath)
		if aerr != nil {
			return fail(stderr, "resolve archive: %v", aerr)
		}
		if p.Name == "" {
			base := filepath.Base(abs)
			p.Name = strings.TrimSuffix(strings.TrimSuffix(base, filepath.Ext(base)), ".tar")
		}
		p.SourceType = "upload"
		p.SourceRef = filepath.Base(abs)
		if err := st.CreateProject(p); err != nil {
			return fail(stderr, "create project: %v", err)
		}
		dest := filepath.Join(*dataDir, "workspaces", p.ID)
		res, xerr := importer.ExtractArchive(abs, dest, importer.Options{})
		if xerr != nil {
			_ = st.DeleteProject(p.ID)
			return fail(stderr, "%v", xerr)
		}
		p.Path = res.Dest
		if err := st.UpdateProject(p); err != nil {
			return fail(stderr, "update project: %v", err)
		}
		fmt.Fprintf(stdout, "project  %s  %s\n", p.ID, p.Name)
		fmt.Fprintf(stdout, "source   archive %s\n", p.SourceRef)
		fmt.Fprintf(stdout, "path     %s\n", p.Path)
		fmt.Fprintf(stdout, "extracted %d files, %d bytes\n", res.Files, res.Bytes)
		fmt.Fprintf(stdout, "next     vulnera scan %s --project %s\n", p.Path, p.Name)
		return 0
	}
	if err := importer.ValidateGitURL(*gitURL); err != nil {
		return fail(stderr, "%v", err)
	}
	if *tokenEnv != "" && os.Getenv(*tokenEnv) == "" {
		return fail(stderr, "environment variable %s is empty", *tokenEnv)
	}
	if p.Name == "" {
		base := strings.TrimSuffix(filepath.Base(strings.TrimSuffix(*gitURL, "/")), ".git")
		if base == "" || base == "." {
			base = "git-project"
		}
		p.Name = base
	}
	p.SourceType = "git"
	p.SourceRef = *branch
	p.RepoURL = strings.TrimSpace(*gitURL)
	if err := st.CreateProject(p); err != nil {
		return fail(stderr, "create project: %v", err)
	}
	token := ""
	if *tokenEnv != "" {
		token = os.Getenv(*tokenEnv)
	}
	user := *username
	if user == "" {
		user = "x-access-token"
	}
	dest := filepath.Join(*dataDir, "workspaces", p.ID)
	res, cerr := importer.CloneGit(context.Background(), dest, p.RepoURL, *branch, user, token, 180*time.Second)
	if cerr != nil {
		_ = st.DeleteProject(p.ID)
		return fail(stderr, "%v", cerr)
	}
	p.Path = res.Dest
	if err := st.UpdateProject(p); err != nil {
		return fail(stderr, "update project: %v", err)
	}
	if token != "" {
		if km, kerr := keys.New(st, *dataDir); kerr == nil {
			_, _ = km.Add("cli", "", "git:"+p.ID, "git-user:"+user, token)
		}
	}
	fmt.Fprintf(stdout, "project  %s  %s\n", p.ID, p.Name)
	fmt.Fprintf(stdout, "source   git %s\n", p.RepoURL)
	if *branch != "" {
		fmt.Fprintf(stdout, "branch   %s\n", *branch)
	}
	fmt.Fprintf(stdout, "path     %s\n", p.Path)
	fmt.Fprintf(stdout, "cloned   %d files, %d bytes\n", res.Files, res.Bytes)
	fmt.Fprintf(stdout, "next     vulnera scan %s --project %s\n", p.Path, p.Name)
	return 0
}

func cmdThreatModel(args []string, stdout, stderr io.Writer) int {
	cfg, err := config.Load("")
	if err != nil {
		return fail(stderr, "%v", err)
	}
	fs := flag.NewFlagSet("threatmodel", flag.ContinueOnError)
	fs.SetOutput(stderr)
	project := fs.String("project", "", "project id or name.")
	dataDir := fs.String("data-dir", cfg.Server.DataDir, "data directory containing vulnera.db.")
	if err := fs.Parse(args); err != nil {
		return fail(stderr, "%v", err)
	}
	if strings.TrimSpace(*project) == "" {
		return fail(stderr, "usage: vulnera threatmodel --project <id|name>")
	}
	st, err := openStore(*dataDir)
	if err != nil {
		return fail(stderr, "open store: %v", err)
	}
	defer st.Close()
	p, err := st.GetProject(strings.TrimSpace(*project))
	if err != nil {
		return fail(stderr, "project %q not found", *project)
	}
	findings, _, _ := st.ListFindings(store.FindingFilter{ProjectID: p.ID, Limit: 1000, Sort: "severity"})
	tm, err := threatmodel.Generate(p, findings, threatmodel.Options{})
	if err != nil {
		return fail(stderr, "%v", err)
	}
	b, _ := json.Marshal(tm)
	_ = st.SaveThreatModel(p.ID, string(b), tm.GeneratedAt)
	fmt.Fprintf(stdout, "threat model  %s (%s)\n", p.Name, p.ID)
	fmt.Fprintf(stdout, "summary       %s\n", tm.Summary)
	for _, t := range tm.Threats {
		if t.Risk < 10 {
			continue
		}
		fmt.Fprintf(stdout, "%-8s %-22s L%d I%d  risk %2d  %s\n", strings.ToUpper(t.RiskLabel), t.STRIDE, t.Likelihood, t.Impact, t.Risk, t.Title)
	}
	fmt.Fprintf(stdout, "%d threats, %d high risk or above\n", len(tm.Threats), countHighRisk(tm))
	return 0
}

func countHighRisk(tm *threatmodel.Model) int {
	n := 0
	for _, t := range tm.Threats {
		if t.Risk >= 10 {
			n++
		}
	}
	return n
}
