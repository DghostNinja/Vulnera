// Package applive runs the optional "start the app and test it live" step.
// It uses apprun to launch a simple Dockerfile app in a disposable container
// and then runs the normal deterministic DAST engine against it as a separate
// scan labelled as a live app scan. No AI is involved.
package applive

import (
	"context"
	"fmt"

	"vulnera/internal/apprun"
	"vulnera/internal/model"
	"vulnera/internal/scan"
	"vulnera/internal/store"
)

// Options configure a companion live scan.
type Options struct {
	Store      *store.Store
	ProjectID  string
	Root       string
	BaseConfig model.ScanConfig
	SLADays    map[string]int
}

// Run starts the app in a safe container, scans it with the DAST engine and
// stops the container again. It returns the stored live scan record. If the
// app cannot be started, a failed scan record explaining why is returned
// along with the error, so the dashboard shows an honest failure instead of
// fake findings.
func Run(ctx context.Context, opts Options) (*model.Scan, error) {
	if opts.Store == nil || opts.ProjectID == "" || opts.Root == "" {
		return nil, fmt.Errorf("live app scan needs a project and code path")
	}
	plan, err := apprun.Detect(opts.Root)
	if err != nil {
		return nil, err
	}

	cfg := dastConfig(opts.BaseConfig, opts.Root, "")
	live := &model.Scan{
		ID:        model.NewShortID("scan"),
		ProjectID: opts.ProjectID,
		Types:     []string{"dast"},
		Path:      opts.Root,
		Status:    "queued",
		Stage:     "starting app",
		Trigger:   "app_run",
		Origin:    "auto live app scan",
		Config:    cfg,
		CreatedAt: model.Now(),
	}
	if err := opts.Store.CreateScan(live); err != nil {
		return nil, fmt.Errorf("create live scan: %w", err)
	}
	markFailed := func(msg string) *model.Scan {
		now := model.Now()
		live.Status = "failed"
		live.Stage = "done"
		live.Error = msg
		live.FinishedAt = &now
		live.Progress = 1
		_ = opts.Store.UpdateScan(live)
		return live
	}

	sess, err := apprun.Start(ctx, opts.Root, plan)
	if err != nil {
		msg := "Could not start the app automatically: " + err.Error()
		return markFailed(msg), fmt.Errorf("%s", msg)
	}
	defer sess.Close()

	cfg.Target = sess.URL
	live.Target = sess.URL
	live.Config = cfg
	live.Status = "running"
	live.Stage = "scanning app"
	if err := opts.Store.UpdateScan(live); err != nil {
		return markFailed("Could not update live scan: " + err.Error()), err
	}

	res, scanErr := scan.Run(ctx, scan.Options{
		Root:         opts.Root,
		Target:       sess.URL,
		Types:        []string{"dast"},
		Config:       cfg,
		Store:        opts.Store,
		ProjectID:    opts.ProjectID,
		ScanID:       live.ID,
		AllowNetwork: true,
		SLADays:      opts.SLADays,
	})
	if scanErr != nil {
		if cur, gerr := opts.Store.GetScan(live.ID); gerr == nil {
			if cur.Status == "queued" || cur.Status == "running" {
				markFailed("Live app scan failed: " + scanErr.Error())
			}
			return cur, scanErr
		}
		return markFailed("Live app scan failed: " + scanErr.Error()), scanErr
	}
	if res != nil && res.Scan != nil {
		return res.Scan, nil
	}
	if cur, gerr := opts.Store.GetScan(live.ID); gerr == nil {
		return cur, nil
	}
	return live, nil
}

// dastConfig builds a conservative DAST configuration for the auto-started
// app, reusing the user's safe scan settings but never any AI, tools or
// different target settings from the static scan.
func dastConfig(base model.ScanConfig, root, target string) model.ScanConfig {
	cfg := model.ScanConfig{
		Types:          []string{"dast"},
		Path:           root,
		Target:         target,
		Depth:          base.Depth,
		MaxRequests:    base.MaxRequests,
		TimeoutSec:     base.TimeoutSec,
		Concurrency:    base.Concurrency,
		RatePerSec:     base.RatePerSec,
		Excludes:       base.Excludes,
		AllowedDomains: base.AllowedDomains,
		Headers:        base.Headers,
		Cookies:        base.Cookies,
		Auth:           base.Auth,
		Auth2:          base.Auth2,
		ProtectedPaths: base.ProtectedPaths,
		Intensity:      base.Intensity,
		MaxFileBytes:   base.MaxFileBytes,
	}
	if cfg.Depth <= 0 {
		cfg.Depth = 2
	}
	if cfg.MaxRequests <= 0 {
		cfg.MaxRequests = 120
	}
	if cfg.Intensity == "" {
		cfg.Intensity = "light"
	}
	if cfg.TimeoutSec <= 0 {
		cfg.TimeoutSec = 60
	}
	return cfg
}
