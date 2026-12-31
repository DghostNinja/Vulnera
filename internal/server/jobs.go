package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"

	"vulnera/internal/ai"
	"vulnera/internal/applive"
	"vulnera/internal/config"
	"vulnera/internal/model"
	"vulnera/internal/scan"
	"vulnera/internal/store"
	"vulnera/internal/threatmodel"
)

func mustProjectFindings(st *store.Store, projectID string) []model.Finding {
	list, _, err := st.ListFindings(store.FindingFilter{ProjectID: projectID, Limit: 1000, Sort: "severity"})
	if err != nil {
		return nil
	}
	return list
}

type jobManager struct {
	store      *store.Store
	cfgFn      func() *config.Config
	routerFn   func() *ai.Router
	queue      chan string
	onComplete func(scanID string, err error)

	mu       sync.Mutex
	contexts map[string]context.Context
	cancels  map[string]context.CancelFunc
	wg       sync.WaitGroup
	stopOnce sync.Once
	stopCh   chan struct{}
}

func newJobManager(st *store.Store, cfgFn func() *config.Config, routerFn func() *ai.Router, workers int) *jobManager {
	if workers <= 0 {
		workers = 2
	}
	if workers > 8 {
		workers = 8
	}
	jm := &jobManager{
		store: st, cfgFn: cfgFn, routerFn: routerFn,
		queue:    make(chan string, 256),
		contexts: map[string]context.Context{},
		cancels:  map[string]context.CancelFunc{},
		stopCh:   make(chan struct{}),
	}
	for i := 0; i < workers; i++ {
		jm.wg.Add(1)
		go jm.worker()
	}
	return jm
}

func (jm *jobManager) enqueue(scanID string) {
	ctx, cancel := context.WithCancel(context.Background())
	jm.mu.Lock()
	jm.contexts[scanID] = ctx
	jm.cancels[scanID] = cancel
	jm.mu.Unlock()
	select {
	case jm.queue <- scanID:
	case <-jm.stopCh:
		jm.forget(scanID)
	}
}

func (jm *jobManager) cancel(scanID string) bool {
	jm.mu.Lock()
	cancel, ok := jm.cancels[scanID]
	jm.mu.Unlock()
	if ok && cancel != nil {
		cancel()
		return true
	}
	return false
}

func (jm *jobManager) forget(scanID string) {
	jm.mu.Lock()
	if cancel, ok := jm.cancels[scanID]; ok {
		cancel()
		delete(jm.cancels, scanID)
	}
	delete(jm.contexts, scanID)
	jm.mu.Unlock()
}

func (jm *jobManager) stop() {
	jm.stopOnce.Do(func() {
		close(jm.stopCh)
		jm.mu.Lock()
		for _, cancel := range jm.cancels {
			cancel()
		}
		jm.mu.Unlock()
	})
}

func (jm *jobManager) worker() {
	defer jm.wg.Done()
	for {
		select {
		case <-jm.stopCh:
			return
		case id := <-jm.queue:
			jm.runScan(id)
		}
	}
}

func (jm *jobManager) runScan(scanID string) {
	jm.mu.Lock()
	ctx, ok := jm.contexts[scanID]
	jm.mu.Unlock()
	if !ok {
		return
	}
	defer jm.forget(scanID)
	defer func() {
		if r := recover(); r != nil {
			log.Printf("scan %s worker recovered from panic: %v", scanID, r)
			if cur, gerr := jm.store.GetScan(scanID); gerr == nil && (cur.Status == "queued" || cur.Status == "running") {
				now := model.Now()
				stage := cur.Stage
				if stage == "" {
					stage = "unknown"
				}
				cur.Status = "interrupted"
				cur.Error = fmt.Sprintf("internal scan error at %s: %v; press Continue to resume from the last saved checkpoint", stage, r)
				cur.FinishedAt = &now
				_ = jm.store.UpdateScan(cur)
			}
			if jm.onComplete != nil {
				jm.onComplete(scanID, fmt.Errorf("scan worker recovered from panic"))
			}
		}
	}()

	sc, err := jm.store.GetScan(scanID)
	if err != nil {
		return
	}
	if ctx.Err() != nil || sc.Status == "cancelled" {
		now := model.Now()
		sc.Status = "cancelled"
		sc.Error = "scan cancelled"
		sc.Stage = "done"
		sc.Progress = 1
		sc.FinishedAt = &now
		_ = jm.store.UpdateScan(sc)
		return
	}
	root := sc.Path
	if root == "" && sc.ProjectID != "" {
		if p, perr := jm.store.GetProject(sc.ProjectID); perr == nil && p != nil {
			root = p.Path
		}
	}
	opts := scan.Options{
		Root: root, Target: sc.Target, Types: sc.Types, Config: sc.Config,
		Store: jm.store, ProjectID: sc.ProjectID, ScanID: sc.ID,
		AllowNetwork: true,
	}
	if cfg := jm.cfgFn(); cfg != nil {
		opts.SLADays = cfg.Scan.SLADays
	}
	if sc.Config.AI {
		if cfg := jm.cfgFn(); cfg != nil {
			if router := jm.routerFn(); router != nil && router.HasUsableProvider() {
				opts.AI = router
				opts.AIUser = "scan"
			}
		}
	}
	_, runErr := scan.Run(ctx, opts)
	// Optional opt-in: start a simple Dockerfile app in a disposable
	// container and run a separate live DAST scan against it. The static
	// scan above is already complete and untouched; any failure is recorded
	// on the live scan record and never invents findings.
	if runErr == nil && sc.Config.RunApp && sc.Target == "" && sc.ProjectID != "" && ctx.Err() == nil {
		live, liveErr := applive.Run(ctx, applive.Options{
			Store: jm.store, ProjectID: sc.ProjectID, Root: root,
			BaseConfig: sc.Config, SLADays: opts.SLADays,
		})
		if liveErr == nil && live != nil && jm.onComplete != nil {
			jm.onComplete(live.ID, nil)
		}
	}
	if runErr == nil && sc.ProjectID != "" {
		// Refresh the project threat model from the latest code and findings.
		if p, perr := jm.store.GetProject(sc.ProjectID); perr == nil && p != nil {
			if tm, terr := threatmodel.Generate(p, mustProjectFindings(jm.store, p.ID), threatmodel.Options{}); terr == nil {
				if payload, merr := json.Marshal(tm); merr == nil {
					_ = jm.store.SaveThreatModel(p.ID, string(payload), tm.GeneratedAt)
				}
			}
		}
	}
	if runErr != nil {
		if cur, gerr := jm.store.GetScan(scanID); gerr == nil && (cur.Status == "queued" || cur.Status == "running") {
			now := model.Now()
			cur.Status = "failed"
			cur.Error = runErr.Error()
			cur.Stage = "done"
			cur.FinishedAt = &now
			_ = jm.store.UpdateScan(cur)
		}
	}
	if jm.onComplete != nil {
		jm.onComplete(scanID, runErr)
	}
}
