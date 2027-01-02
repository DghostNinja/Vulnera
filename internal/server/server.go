package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"vulnera/internal/ai"
	"vulnera/internal/chat"
	"vulnera/internal/config"
	"vulnera/internal/engine/tools"
	"vulnera/internal/keys"
	"vulnera/internal/model"
	"vulnera/internal/store"
	"vulnera/internal/web"
)

type Options struct {
	Config  *config.Config
	Store   *store.Store
	DataDir string
	Stderr  io.Writer
	Workers int
}

type Server struct {
	mu        sync.RWMutex
	cfg       *config.Config
	store     *store.Store
	ownsStore bool
	dataDir   string
	keys      *keys.Manager
	router    *ai.Router
	chat      *chat.Service
	jobs      *jobManager
	limiter   *RateLimiter
	loginLim  *RateLimiter
	stderr    io.Writer
	mux       *http.ServeMux
	staticFS  fs.FS
	schedStop chan struct{}
}

func New(opts Options) (*Server, error) {
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}
	if opts.DataDir != "" {
		cfg.Server.DataDir = opts.DataDir
	}
	dataDir := cfg.Server.DataDir
	if dataDir == "" {
		dataDir = config.Default().Server.DataDir
	}
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	cfg.Server.DataDir = dataDir
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	st := opts.Store
	owns := false
	if st == nil {
		var err error
		st, err = store.Open(dataDir)
		if err != nil {
			return nil, err
		}
		owns = true
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	s := &Server{
		cfg: cfg, store: st, ownsStore: owns, dataDir: dataDir, stderr: stderr,
		limiter:  NewRateLimiter(cfg.Server.RateLimitPerMin),
		loginLim: NewRateLimiter(20),
	}
	if km, err := keys.New(st, dataDir); err != nil {
		if owns {
			_ = st.Close()
		}
		return nil, fmt.Errorf("key manager: %w", err)
	} else {
		s.keys = km
	}
	s.router = ai.NewRouter(cfg, s.keys, st)
	// Pre-warm external tool detection so the first dashboard/integrations
	// request does not pay the version-probe cost.
	go tools.Detect()
	s.chat = chat.New(st, s.router)
	if sub, err := fs.Sub(web.Content, "static"); err == nil {
		s.staticFS = sub
	}
	_ = st.MarkStaleScans()
	if err := s.bootstrapAdmin(); err != nil {
		if owns {
			_ = st.Close()
		}
		return nil, fmt.Errorf("bootstrap admin: %w", err)
	}
	s.jobs = newJobManager(st, s.config, func() *ai.Router { return s.router }, opts.Workers)
	s.jobs.onComplete = func(scanID string, err error) {
		if err == nil {
			s.dispatchAlerts(scanID)
		}
	}
	s.startScheduler()
	s.mux = http.NewServeMux()
	s.registerRoutes()
	return s, nil
}

func (s *Server) bootstrapAdmin() error {
	if s.store.CountUsers() > 0 {
		return nil
	}
	password := os.Getenv("VULNERA_ADMIN_PASSWORD")
	generated := false
	if password == "" {
		password = randomToken(16)
		generated = true
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	u := &model.User{Username: "admin", DisplayName: "Administrator", PasswordHash: hash, Role: "admin"}
	if err := s.store.CreateUser(u); err != nil {
		return err
	}
	_ = s.store.InsertAudit(&model.AuditEntry{Actor: "system", Action: "admin.bootstrap", Resource: u.ID, Detail: "initial admin user created"})
	if generated {
		fmt.Fprintf(s.stderr, "vulnera: created initial admin user admin with password: %s\n", password)
	} else {
		fmt.Fprintln(s.stderr, "vulnera: created initial admin user admin from VULNERA_ADMIN_PASSWORD")
	}
	return nil
}

func (s *Server) config() *config.Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

func (s *Server) updateConfig(cfg *config.Config) {
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.router.SetConfig(cfg)
}

func (s *Server) Store() *store.Store { return s.store }
func (s *Server) Router() *ai.Router  { return s.router }
func (s *Server) Keys() *keys.Manager { return s.keys }

func (s *Server) Close() {
	if s.schedStop != nil {
		close(s.schedStop)
		s.schedStop = nil
	}
	if s.jobs != nil {
		s.jobs.stop()
		s.jobs.wg.Wait()
	}
	if s.ownsStore {
		_ = s.store.Close()
	}
}

func (s *Server) Handler() http.Handler { return s }

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func rateKey(r *http.Request) string {
	if tok := bearerToken(r); tok != "" {
		sum := sha256.Sum256([]byte(tok))
		return "tok:" + hex.EncodeToString(sum[:])[:16]
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		sum := sha256.Sum256([]byte(c.Value))
		return "sess:" + hex.EncodeToString(sum[:])[:16]
	}
	return "ip:" + clientIP(r)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &statusRecorder{ResponseWriter: w}
	defer func() {
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		if recov := recover(); recov != nil {
			fmt.Fprintf(s.stderr, "vulnera: panic serving %s: %v\n", r.URL.Path, recov)
			if rec.status == 0 {
				writeError(rec, http.StatusInternalServerError, "internal server error")
			}
		}
		if strings.HasPrefix(r.URL.Path, "/api") {
			fmt.Fprintf(s.stderr, "%s %s %d %s\n", r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond))
		}
	}()
	rec.Header().Set("X-Content-Type-Options", "nosniff")
	rec.Header().Set("X-Frame-Options", "DENY")
	rec.Header().Set("Referrer-Policy", "no-referrer")
	rec.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	rec.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'")
	if strings.HasPrefix(r.URL.Path, "/api") {
		rec.Header().Set("Cache-Control", "no-store")
	}
	if r.Body != nil {
		// Upload and ingest routes enforce their own larger body limits.
		largeUpload := r.Method == http.MethodPost && (r.URL.Path == "/api/import" || r.URL.Path == "/api/scans/ingest" || strings.HasSuffix(r.URL.Path, "/upload"))
		if !largeUpload {
			r.Body = http.MaxBytesReader(rec, r.Body, 8<<20)
		}
	}
	if strings.HasPrefix(r.URL.Path, "/api") {
		if u := s.authenticate(r); u != nil {
			r = r.WithContext(context.WithValue(r.Context(), userContextKey{}, u))
		}
		if isMutation(r.Method) && strings.TrimSpace(r.Header.Get(csrfHeader)) != "1" {
			writeError(rec, http.StatusForbidden, "missing X-Vulnera-Request header")
			return
		}
		if !s.limiter.Allow(rateKey(r)) {
			rec.Header().Set("Retry-After", "1")
			writeError(rec, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
	}
	s.mux.ServeHTTP(rec, r)
}

func isMutation(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

func (s *Server) registerRoutes() {
	m := s.mux
	m.HandleFunc("GET /healthz", s.handleHealthz)
	m.HandleFunc("GET /api/version", s.handleVersion)

	m.HandleFunc("POST /api/auth/login", s.handleLogin)
	m.HandleFunc("POST /api/auth/logout", s.handleLogout)
	m.HandleFunc("GET /api/auth/me", s.handleMe)
	m.HandleFunc("POST /api/auth/change-password", s.handleChangePassword)

	m.HandleFunc("GET /api/projects", s.handleListProjects)
	m.HandleFunc("POST /api/projects", s.handleCreateProject)
	m.HandleFunc("GET /api/projects/{id}", s.handleGetProject)
	m.HandleFunc("PATCH /api/projects/{id}", s.handleUpdateProject)
	m.HandleFunc("PUT /api/projects/{id}", s.handleUpdateProject)
	m.HandleFunc("DELETE /api/projects/{id}", s.handleDeleteProject)
	m.HandleFunc("POST /api/import", s.handleImportUpload)
	m.HandleFunc("POST /api/projects/{id}/upload", s.handleUploadProject)
	m.HandleFunc("POST /api/projects/{id}/git", s.handleProjectGit)
	m.HandleFunc("POST /api/projects/{id}/sync", s.handleSyncProject)
	m.HandleFunc("GET /api/projects/{id}/app-run", s.handleProjectAppRun)
	m.HandleFunc("GET /api/projects/{id}/threat-model", s.handleGetThreatModel)
	m.HandleFunc("POST /api/projects/{id}/threat-model", s.handleGenerateThreatModel)
	m.HandleFunc("GET /api/projects/{id}/members", s.handleListMembers)
	m.HandleFunc("POST /api/projects/{id}/members", s.handleAddMember)
	m.HandleFunc("DELETE /api/projects/{id}/members", s.handleRemoveMember)

	m.HandleFunc("GET /api/scans", s.handleListScans)
	m.HandleFunc("POST /api/scans", s.handleCreateScan)
	m.HandleFunc("POST /api/scans/ingest", s.handleIngestScan)
	m.HandleFunc("GET /api/scans/{id}", s.handleGetScan)
	m.HandleFunc("DELETE /api/scans/{id}", s.handleDeleteScan)
	m.HandleFunc("POST /api/scans/{id}/cancel", s.handleCancelScan)
	m.HandleFunc("POST /api/scans/{id}/rescan", s.handleRescan)
	m.HandleFunc("POST /api/scans/{id}/continue", s.handleContinueScan)
	m.HandleFunc("GET /api/scans/{id}/findings", s.handleScanFindings)

	m.HandleFunc("GET /api/findings", s.handleListFindings)
	m.HandleFunc("POST /api/findings/bulk", s.handleFindingsBulk)
	m.HandleFunc("GET /api/findings/{id}", s.handleGetFinding)
	m.HandleFunc("POST /api/findings/{id}/status", s.handleFindingStatus)
	m.HandleFunc("PATCH /api/findings/{id}/status", s.handleFindingStatus)
	m.HandleFunc("PUT /api/findings/{id}/status", s.handleFindingStatus)
	m.HandleFunc("POST /api/findings/{id}/assign", s.handleFindingAssign)
	m.HandleFunc("PATCH /api/findings/{id}/assign", s.handleFindingAssign)
	m.HandleFunc("PUT /api/findings/{id}/assign", s.handleFindingAssign)
	m.HandleFunc("GET /api/findings/{id}/comments", s.handleFindingComments)
	m.HandleFunc("POST /api/findings/{id}/comments", s.handleFindingComment)
	m.HandleFunc("GET /api/findings/{id}/events", s.handleFindingEvents)
	m.HandleFunc("POST /api/findings/{id}/patch", s.handleFindingPatch)
	m.HandleFunc("POST /api/findings/{id}/ai-review", s.handleFindingAIReview)
	m.HandleFunc("PATCH /api/findings/{id}/workflow", s.handleFindingWorkflow)
	m.HandleFunc("POST /api/findings/{id}/workflow", s.handleFindingWorkflow)
	m.HandleFunc("POST /api/findings/{id}/waiver", s.handleFindingWorkflow)
	m.HandleFunc("DELETE /api/findings/{id}/waiver", s.handleFindingWorkflow)
	m.HandleFunc("POST /api/findings/{id}/issue", s.handleFindingIssue)
	m.HandleFunc("POST /api/findings/{id}/replay", s.handleFindingReplayProof)

	m.HandleFunc("GET /api/schedules", s.handleListSchedules)
	m.HandleFunc("POST /api/schedules", s.handleSaveSchedule)
	m.HandleFunc("PATCH /api/schedules/{id}", s.handleSaveSchedule)
	m.HandleFunc("DELETE /api/schedules/{id}", s.handleDeleteSchedule)

	m.HandleFunc("GET /api/webhooks", s.handleListWebhooks)
	m.HandleFunc("POST /api/webhooks", s.handleSaveWebhook)
	m.HandleFunc("PATCH /api/webhooks/{id}", s.handleSaveWebhook)
	m.HandleFunc("DELETE /api/webhooks/{id}", s.handleDeleteWebhook)
	m.HandleFunc("POST /api/webhooks/{id}/test", s.handleTestWebhook)
	m.HandleFunc("GET /api/webhooks/deliveries", s.handleListWebhookDeliveries)

	m.HandleFunc("GET /api/dashboard", s.handleDashboard)
	m.HandleFunc("GET /api/reports", s.handleListReports)
	m.HandleFunc("POST /api/reports", s.handleCreateReport)
	m.HandleFunc("GET /api/reports/{id}/download", s.handleDownloadReport)
	m.HandleFunc("DELETE /api/reports/{id}", s.handleDeleteReport)
	m.HandleFunc("GET /api/investigations/{scan_id}", s.handleGetInvestigation)

	m.HandleFunc("GET /api/intel/status", s.handleIntelStatus)
	m.HandleFunc("POST /api/intel/sync", s.handleIntelSync)

	m.HandleFunc("GET /api/benchmarks", s.handleListBenchmarks)
	m.HandleFunc("POST /api/benchmarks", s.handleRunBenchmark)
	m.HandleFunc("POST /api/benchmarks/run", s.handleRunBenchmark)

	m.HandleFunc("GET /api/ai/providers", s.handleAIProviders)
	m.HandleFunc("POST /api/ai/test", s.handleAITest)
	m.HandleFunc("GET /api/ai/benchmarks", s.handleListAIBenchmarks)
	m.HandleFunc("POST /api/ai/benchmarks", s.handleRunAIBenchmark)
	m.HandleFunc("GET /api/ai/chat/sessions", s.handleListChatSessions)
	m.HandleFunc("POST /api/ai/chat/sessions", s.handleCreateChatSession)
	m.HandleFunc("GET /api/ai/chat/sessions/{id}", s.handleGetChatSession)
	m.HandleFunc("DELETE /api/ai/chat/sessions/{id}", s.handleDeleteChatSession)
	m.HandleFunc("POST /api/ai/chat/sessions/{id}/messages", s.handleChatMessage)

	m.HandleFunc("GET /api/keys", s.handleListKeys)
	m.HandleFunc("POST /api/keys", s.handleAddKey)
	m.HandleFunc("DELETE /api/keys/{id}", s.handleDeleteKey)
	m.HandleFunc("POST /api/keys/{id}/test", s.handleTestKey)
	m.HandleFunc("POST /api/keys/{id}/rotate", s.handleRotateKey)

	m.HandleFunc("GET /api/tokens", s.handleListTokens)
	m.HandleFunc("POST /api/tokens", s.handleCreateToken)
	m.HandleFunc("DELETE /api/tokens/{id}", s.handleDeleteToken)

	m.HandleFunc("GET /api/settings", s.handleGetSettings)
	m.HandleFunc("PUT /api/settings", s.handlePutSettings)
	m.HandleFunc("GET /api/integrations", s.handleIntegrations)
	m.HandleFunc("GET /api/audit", s.handleAudit)
	m.HandleFunc("GET /api/ai/audits", s.handleAIAudits)

	m.HandleFunc("GET /api/users", s.handleListUsers)
	m.HandleFunc("POST /api/users", s.handleCreateUser)
	m.HandleFunc("PATCH /api/users/{id}", s.handleUpdateUser)
	m.HandleFunc("DELETE /api/users/{id}", s.handleDeleteUser)

	m.HandleFunc("/", s.handleStatic)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version": config.AppVersion, "go": runtime.Version(),
		"os": runtime.GOOS, "arch": runtime.GOARCH,
	})
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/api") {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.staticFS == nil {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	clean := strings.TrimPrefix(strings.TrimPrefix(filepath.ToSlash(r.URL.Path), "/"), "./")
	if clean != "" && clean != "." {
		if info, err := fs.Stat(s.staticFS, clean); err == nil && !info.IsDir() {
			http.FileServer(http.FS(s.staticFS)).ServeHTTP(w, r)
			return
		}
	}
	data, err := fs.ReadFile(s.staticFS, "index.html")
	if err != nil {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

var _ = json.Marshal
