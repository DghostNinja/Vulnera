package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"vulnera/internal/ai"
	"vulnera/internal/aibench"
	"vulnera/internal/config"
	"vulnera/internal/keys"
	"vulnera/internal/model"
	"vulnera/internal/remediate"
	"vulnera/internal/scan"
	"vulnera/internal/server"
	"vulnera/internal/store"
)

func loadConfigForDataDir(dataDir string) (*config.Config, error) {
	if dataDir != "" {
		candidate := filepath.Join(dataDir, "config.yaml")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			cfg, err := config.Load(candidate)
			if err != nil {
				return nil, err
			}
			cfg.Server.DataDir = dataDir
			return cfg, nil
		}
	}
	cfg, err := config.Load("")
	if err != nil {
		return nil, err
	}
	if dataDir != "" {
		cfg.Server.DataDir = dataDir
	}
	return cfg, nil
}

func loadRuntime(dataDir string) (*config.Config, *store.Store, *keys.Manager, *ai.Router, error) {
	cfg, err := loadConfigForDataDir(dataDir)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	dd := dataDir
	if dd == "" {
		dd = cfg.Server.DataDir
	}
	cfg.Server.DataDir = dd
	st, err := store.Open(dd)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	km, err := keys.New(st, dd)
	if err != nil {
		st.Close()
		return nil, nil, nil, nil, err
	}
	router := ai.NewRouter(cfg, km, st)
	return cfg, st, km, router, nil
}

func cmdServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "", "listen address (default from config).")
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vulnera serve [--addr 127.0.0.1:8080] [--data-dir dir]")
		fs.PrintDefaults()
	}
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	cfg, err := loadConfigForDataDir(*dataDir)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	if *addr != "" {
		cfg.Server.Addr = *addr
	}
	dd := *dataDir
	if dd == "" {
		dd = cfg.Server.DataDir
	}
	cfg.Server.DataDir = dd
	srv, err := server.New(server.Options{Config: cfg, DataDir: dd, Stderr: stderr})
	if err != nil {
		return fail(stderr, "start server: %v", err)
	}
	defer srv.Close()
	httpSrv := &http.Server{Addr: cfg.Server.Addr, Handler: srv.Handler()}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() {
		fmt.Fprintf(stderr, "vulnera: listening on http://%s\n", cfg.Server.Addr)
		errCh <- httpSrv.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		return 0
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return 0
		}
		return fail(stderr, "serve: %v", err)
	}
}

func cmdAI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return fail(stderr, "usage: vulnera ai status|test|chat|benchmark")
	}
	switch args[0] {
	case "status":
		return cmdAIStatus(args[1:], stdout, stderr)
	case "test":
		return cmdAITest(args[1:], stdout, stderr)
	case "chat":
		return cmdAIChat(args[1:], stdout, stderr)
	case "benchmark":
		return cmdAIBenchmark(args[1:], stdout, stderr)
	default:
		return fail(stderr, "unknown ai command %q", args[0])
	}
}

func cmdAIStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ai status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	cfg, st, _, router, err := loadRuntime(*dataDir)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	defer st.Close()
	fmt.Fprintf(stdout, "default  %s\n", cfg.AI.DefaultProvider)
	fmt.Fprintf(stdout, "external enabled %t  data sharing approved %t\n", cfg.AI.ExternalProvidersEnabled, cfg.AI.DataSharingApproved)
	infos := router.ProviderInfos()
	if len(infos) == 0 {
		fmt.Fprintln(stdout, "providers  none configured")
	}
	for _, info := range infos {
		state := "usable"
		if !info.Usable {
			state = "blocked: " + info.BlockedReason
		}
		fmt.Fprintf(stdout, "%-18s %-22s %s  model=%s\n", info.Name, info.Type, state, info.Model)
	}
	if !router.HasUsableProvider() {
		fmt.Fprintln(stdout, "AI unavailable: configure a provider in Settings")
	}
	return 0
}

func cmdAIBenchmark(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ai benchmark", flag.ContinueOnError)
	fs.SetOutput(stderr)
	provider := fs.String("provider", "", "provider name (default from config).")
	modelName := fs.String("model", "", "model to benchmark (default is the provider's configured model).")
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	benchDir := fs.String("dir", "", "benchmark fixture directory (default bundled benchmarks/ai-review).")
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	cfg, st, _, router, err := loadRuntime(*dataDir)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	defer st.Close()
	prov := strings.TrimSpace(*provider)
	if prov == "" {
		prov = cfg.AI.DefaultProvider
	}
	if prov == "" {
		return fail(stderr, "no AI provider configured")
	}
	modelChoice := strings.TrimSpace(*modelName)
	if modelChoice == "" {
		if pcfg, ok := cfg.AI.Providers[prov]; ok {
			modelChoice = pcfg.Model
		}
	}
	if modelChoice == "" {
		return fail(stderr, "no model specified for provider %s", prov)
	}
	fmt.Fprintf(stdout, "Benchmarking %s / %s (several small calls)...\n", prov, modelChoice)
	dir := *benchDir
	if dir == "" {
		dir = aibench.DefaultDir()
	}
	ev, warnings, err := aibench.Run(context.Background(), dir, router, prov, modelChoice, "cli")
	if err != nil {
		return fail(stderr, "benchmark failed: %v", err)
	}
	if err := st.SaveAIModelEval(ev); err != nil {
		return fail(stderr, "save benchmark result: %v", err)
	}
	fmt.Fprintf(stdout, "Provider: %s\nModel: %s\n", ev.Provider, ev.Model)
	fmt.Fprintf(stdout, "Recall: %.0f%%  Precision: %.0f%%  False rejections: %.0f%%  Safe false positives: %d\n",
		ev.Recall*100, ev.Precision*100, ev.FalseRejectRate*100, ev.SafeFalsePositives)
	fmt.Fprintf(stdout, "Fix quality: %.0f%%  Duplicates merged: %d  Calls: %d  Tokens: %d prompt + %d completion\n",
		ev.FixQuality*100, ev.DuplicatesMerged, ev.Calls, ev.PromptTokens, ev.CompletionTokens)
	if ev.Passed {
		fmt.Fprintln(stdout, "RESULT: QUALIFIED - automatic validation, rejection and duplicate merging are enabled for this model.")
	} else {
		fmt.Fprintln(stdout, "RESULT: NOT QUALIFIED - this model stays suggestion-only and cannot auto-reject or merge findings.")
	}
	fmt.Fprintf(stdout, "Notes: %s\n", ev.Notes)
	for _, w := range warnings {
		fmt.Fprintf(stdout, "Warning: %s\n", w)
	}
	if ev.Passed {
		return 0
	}
	return 1
}

func cmdAITest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ai test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	provider := fs.String("provider", "", "provider name (default from config).")
	modelName := fs.String("model", "", "model name (accepted for compatibility).")
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	_ = modelName
	cfg, st, _, router, err := loadRuntime(*dataDir)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	defer st.Close()
	p := *provider
	if p == "" {
		p = cfg.AI.DefaultProvider
	}
	models, err := router.TestProvider(context.Background(), p, "cli")
	if err != nil {
		return fail(stderr, "%v", err)
	}
	fmt.Fprintf(stdout, "provider %s reachable\n", p)
	if len(models) > 0 {
		fmt.Fprintf(stdout, "models %s\n", strings.Join(models, ", "))
	}
	return 0
}

func cmdAIChat(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ai chat", flag.ContinueOnError)
	fs.SetOutput(stderr)
	provider := fs.String("provider", "", "provider name (default from config).")
	modelName := fs.String("model", "", "model name.")
	message := fs.String("message", "", "single message to send (default reads stdin).")
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vulnera ai chat [--provider name] [--model name] [--message text]")
		fs.PrintDefaults()
	}
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	_, st, _, router, err := loadRuntime(*dataDir)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	defer st.Close()
	if !router.HasUsableProvider() {
		return fail(stderr, "AI unavailable: configure a provider in Settings")
	}
	system := "You are Vulnera's application security assistant. Use only user-supplied context. Never invent findings. Sensitive values are redacted before sending. Use plain technical English."
	var history []ai.Message
	send := func(text string) error {
		text = strings.TrimSpace(text)
		if text == "" {
			return nil
		}
		history = append(history, ai.Message{Role: "user", Content: text})
		resp, err := router.Complete(context.Background(), ai.Request{
			Task: "chat", Provider: *provider, Model: *modelName,
			System: system, Messages: history, UserID: "cli",
		})
		if err != nil {
			return err
		}
		history = append(history, ai.Message{Role: "assistant", Content: resp.Content})
		fmt.Fprintln(stdout, resp.Content)
		return nil
	}
	if *message != "" {
		if err := send(*message); err != nil {
			return fail(stderr, "%v", err)
		}
		return 0
	}
	reader := bufio.NewScanner(os.Stdin)
	for reader.Scan() {
		line := strings.TrimSpace(reader.Text())
		if line == "" || line == "/exit" || line == "/quit" {
			continue
		}
		if err := send(line); err != nil {
			return fail(stderr, "%v", err)
		}
	}
	if err := reader.Err(); err != nil {
		return fail(stderr, "read stdin: %v", err)
	}
	return 0
}

func cmdKeys(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return fail(stderr, "usage: vulnera keys list|add|remove|test")
	}
	switch args[0] {
	case "list":
		return cmdKeysList(args[1:], stdout, stderr)
	case "add":
		return cmdKeysAdd(args[1:], stdout, stderr)
	case "remove":
		return cmdKeysRemove(args[1:], stdout, stderr)
	case "test":
		return cmdKeysTest(args[1:], stdout, stderr)
	default:
		return fail(stderr, "unknown keys command %q", args[0])
	}
}

func cmdKeysList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keys list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	owner := fs.String("owner", "", "filter by owner (workspace or user id).")
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	_, st, km, _, err := loadRuntime(*dataDir)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	defer st.Close()
	list, err := km.List(*owner)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "no keys")
		return 0
	}
	for _, k := range list {
		fmt.Fprintf(stdout, "%-14s %-16s %-14s %-8s %-10s %s\n", k.ID, k.Provider, k.Label, k.Last4, k.Owner, k.CreatedAt.Format(time.RFC3339))
	}
	return 0
}

func cmdKeysAdd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keys add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	provider := fs.String("provider", "", "provider name.")
	label := fs.String("label", "", "key label.")
	owner := fs.String("owner", "workspace", "key owner (workspace or user id).")
	key := fs.String("key", "", "provider API key value (write-only).")
	value := fs.String("value", "", "provider API key value (alias for --key).")
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vulnera keys add --provider name --key value [--label text] [--owner workspace]")
		fs.PrintDefaults()
	}
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	secret := *key
	if secret == "" {
		secret = *value
	}
	if *provider == "" || secret == "" {
		return fail(stderr, "provider and key are required")
	}
	_, st, km, _, err := loadRuntime(*dataDir)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	defer st.Close()
	k, err := km.Add("cli", *owner, *provider, *label, secret)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	fmt.Fprintf(stdout, "%s  %s  last4 %s\n", k.ID, k.Provider, k.Last4)
	return 0
}

func cmdKeysRemove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keys remove", flag.ContinueOnError)
	fs.SetOutput(stderr)
	idFlag := fs.String("id", "", "key id.")
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	pos, err := parseFlexible(fs, args)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	id := *idFlag
	if id == "" && len(pos) > 0 {
		id = pos[0]
	}
	if id == "" {
		return fail(stderr, "key id is required")
	}
	_, st, km, _, err := loadRuntime(*dataDir)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	defer st.Close()
	if err := km.Remove("cli", id); err != nil {
		return fail(stderr, "%v", err)
	}
	fmt.Fprintf(stdout, "removed %s\n", id)
	return 0
}

func cmdKeysTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keys test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	idFlag := fs.String("id", "", "key id.")
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	pos, err := parseFlexible(fs, args)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	id := *idFlag
	if id == "" && len(pos) > 0 {
		id = pos[0]
	}
	if id == "" {
		return fail(stderr, "key id is required")
	}
	cfg, st, km, _, err := loadRuntime(*dataDir)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	defer st.Close()
	k, err := km.Get(id)
	if err != nil {
		return fail(stderr, "key not found: %s", id)
	}
	plain, err := km.DecryptKey("cli", k)
	if err != nil {
		return fail(stderr, "decrypt key: %v", err)
	}
	pcfg, ok := keyProviderConfig(cfg, k.Provider)
	if !ok {
		return fail(stderr, "provider is not configured: %s", k.Provider)
	}
	external := pcfg.External || strings.HasPrefix(strings.ToLower(pcfg.Type), "external")
	if external && !(cfg.AI.ExternalProvidersEnabled && cfg.AI.DataSharingApproved) {
		return fail(stderr, "external provider disabled: enable external providers and approve data sharing first")
	}
	provider, err := ai.BuildProvider(k.Provider, pcfg, plain, nil)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	timeout := pcfg.TimeoutSec
	if timeout <= 0 {
		timeout = cfg.AI.TimeoutSec
	}
	if timeout <= 0 {
		timeout = 30
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()
	if err := provider.Ping(ctx); err != nil {
		return fail(stderr, "key test failed: %v", err)
	}
	models, _ := provider.Models(ctx)
	fmt.Fprintf(stdout, "key test ok  provider %s  last4 %s\n", k.Provider, k.Last4)
	if len(models) > 0 {
		sort.Strings(models)
		fmt.Fprintf(stdout, "models %s\n", strings.Join(models, ", "))
	}
	return 0
}

func keyProviderConfig(cfg *config.Config, name string) (config.AIProviderConfig, bool) {
	if p, ok := cfg.AI.Providers[name]; ok {
		return p, true
	}
	lower := strings.ToLower(name)
	for _, p := range cfg.AI.Providers {
		t := strings.ToLower(p.Type)
		if strings.Contains(lower, "anthropic") && (t == "external_anthropic" || t == "anthropic") {
			return p, true
		}
		if strings.Contains(lower, "ollama") && t == "ollama" {
			return p, true
		}
		if (strings.Contains(lower, "openai") || strings.Contains(lower, "local")) && (t == "openai_compatible" || t == "external_openai" || t == "openai") {
			return p, true
		}
	}
	return config.AIProviderConfig{}, false
}

func cmdPatch(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("patch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	findingID := fs.String("finding", "", "finding id.")
	approve := fs.Bool("approve", false, "approve and apply the patch.")
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vulnera patch --finding <id> --approve")
		fs.PrintDefaults()
	}
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	if *findingID == "" {
		return fail(stderr, "--finding is required")
	}
	_, st, _, _, err := loadRuntime(*dataDir)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	defer st.Close()
	f, err := st.GetFinding(*findingID)
	if err != nil {
		return fail(stderr, "finding not found: %s", *findingID)
	}
	if f.Patch == nil || !f.Patch.Available {
		return fail(stderr, "no patch is available for finding %s", f.ID)
	}
	if !*approve {
		fmt.Fprintln(stdout, f.Patch.Diff)
		return fail(stderr, "patch not applied: pass --approve to apply")
	}
	project, err := st.GetProject(f.ProjectID)
	if err != nil || project.Path == "" {
		return fail(stderr, "project root path is not configured")
	}
	if err := remediate.ApplyPatch(f, project.Path); err != nil {
		return fail(stderr, "apply patch: %v", err)
	}
	now := model.Now()
	f.Patch.ApprovedBy = "cli"
	f.Patch.Applied = true
	f.Patch.AppliedAt = &now
	if err := st.SaveFinding(f); err != nil {
		return fail(stderr, "save finding: %v", err)
	}
	_ = st.AddFindingEvent(f.ID, "patch_approved", "cli", f.Patch.Summary)
	_ = st.AddFindingEvent(f.ID, "patch_applied", "cli", f.Location.File)
	_ = st.InsertAudit(&model.AuditEntry{Actor: "cli", Action: "finding.patch.apply", Resource: f.ID, Detail: f.Location.File})
	fmt.Fprintf(stdout, "applied patch to %s:%d\n", f.Location.File, f.Location.Line)
	return 0
}

func cmdRescan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rescan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	findingID := fs.String("finding", "", "finding id.")
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	offline := fs.Bool("offline", false, "do not query threat intelligence networks.")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vulnera rescan --finding <id>")
		fs.PrintDefaults()
	}
	if _, err := parseFlexible(fs, args); err != nil {
		return fail(stderr, "%v", err)
	}
	if *findingID == "" {
		return fail(stderr, "--finding is required")
	}
	_, st, _, router, err := loadRuntime(*dataDir)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	defer st.Close()
	f, err := st.GetFinding(*findingID)
	if err != nil {
		return fail(stderr, "finding not found: %s", *findingID)
	}
	project, err := st.GetProject(f.ProjectID)
	if err != nil {
		return fail(stderr, "project not found")
	}
	engine := strings.ToLower(f.Engine)
	switch engine {
	case "sast", "secrets", "sca", "iac", "dast", "api":
	default:
		return fail(stderr, "rescan is not supported for engine %q", f.Engine)
	}
	cfg := model.ScanConfig{Types: []string{engine}, Path: project.Path, MaxFileBytes: 2 * 1024 * 1024, Excludes: config.Default().Scan.Excludes}
	target := ""
	if f.ScanID != "" {
		if orig, oerr := st.GetScan(f.ScanID); oerr == nil {
			target = orig.Target
			cfg = orig.Config
			cfg.Types = []string{engine}
			if cfg.Path == "" {
				cfg.Path = project.Path
			}
			if target == "" {
				target = cfg.Target
			}
		}
	}
	root := project.Path
	res, err := scan.Run(context.Background(), scan.Options{
		Root: root, Target: target, Types: []string{engine}, Config: cfg,
		Store: st, ProjectID: project.ID, AllowNetwork: !*offline, Offline: *offline,
		AI: router, AIUser: "cli",
	})
	if err != nil {
		return fail(stderr, "rescan: %v", err)
	}
	fp := f.Fingerprint
	if fp == "" {
		fp = model.ComputeFingerprint(f.Engine, f.RuleID, f.Location.File, f.Source, f.Sink)
	}
	stillPresent := false
	for _, nf := range res.Findings {
		nfp := nf.Fingerprint
		if nfp == "" {
			nfp = model.ComputeFingerprint(nf.Engine, nf.RuleID, nf.Location.File, nf.Source, nf.Sink)
		}
		if nfp == fp {
			stillPresent = true
			break
		}
	}
	if stillPresent {
		fmt.Fprintf(stdout, "finding %s still detected in scan %s\n", f.ID, res.Scan.ID)
		return 0
	}
	if f.Status != model.StatusFixed {
		if _, err := st.UpdateFindingStatus(f.ID, model.StatusFixed, "cli", "not detected by rescan "+res.Scan.ID); err != nil {
			return fail(stderr, "mark fixed: %v", err)
		}
	}
	_ = st.InsertAudit(&model.AuditEntry{Actor: "cli", Action: "finding.rescan", Resource: f.ID, Detail: "resolved by scan " + res.Scan.ID})
	fmt.Fprintf(stdout, "finding %s resolved in scan %s\n", f.ID, res.Scan.ID)
	return 0
}

var _ = filepath.Join
