package model

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Severity levels, ordered from most to least severe.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// Finding verification statuses. A finding is only ever "confirmed" when the
// verification engine has deterministic evidence (see internal/verify).
const (
	StatusConfirmed          = "confirmed"
	StatusHighConfidence     = "high_confidence"
	StatusPotential          = "potential"
	StatusNeedsInvestigation = "needs_investigation"
	StatusRejected           = "rejected"
	StatusFixed              = "fixed"
)

// Engine identifiers.
const (
	EngineSAST    = "sast"
	EngineSecrets = "secrets"
	EngineSCA     = "sca"
	EngineIaC     = "iac"
	EngineDAST    = "dast"
	EngineAPI     = "api"
	EngineTool    = "tool"
	EngineAI      = "ai-review"
)

var SeverityOrder = map[string]int{
	SeverityCritical: 5,
	SeverityHigh:     4,
	SeverityMedium:   3,
	SeverityLow:      2,
	SeverityInfo:     1,
}

func SeverityRank(s string) int { return SeverityOrder[strings.ToLower(s)] }

func ValidSeverity(s string) bool {
	_, ok := SeverityOrder[strings.ToLower(s)]
	return ok
}

func AllSeverities() []string {
	return []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}
}

func AllStatuses() []string {
	return []string{StatusConfirmed, StatusHighConfidence, StatusPotential, StatusNeedsInvestigation, StatusRejected, StatusFixed}
}

func StatusLabel(s string) string {
	switch s {
	case StatusConfirmed:
		return "Confirmed"
	case StatusHighConfidence:
		return "High confidence"
	case StatusPotential:
		return "Potential"
	case StatusNeedsInvestigation:
		return "Needs investigation"
	case StatusRejected:
		return "Rejected"
	case StatusFixed:
		return "Fixed"
	}
	return s
}

func StatusRank(s string) int {
	switch s {
	case StatusConfirmed:
		return 5
	case StatusHighConfidence:
		return 4
	case StatusPotential:
		return 3
	case StatusNeedsInvestigation:
		return 2
	case StatusFixed:
		return 1
	case StatusRejected:
		return 0
	}
	return 0
}

func ValidStatus(s string) bool {
	for _, v := range AllStatuses() {
		if v == s {
			return true
		}
	}
	return false
}

type Location struct {
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	EndLine int    `json:"end_line,omitempty"`
	Column  int    `json:"column,omitempty"`
}

type Evidence struct {
	Kind     string `json:"kind"` // code, request, response, advisory, config, reasoning, tool_output
	Label    string `json:"label,omitempty"`
	Content  string `json:"content,omitempty"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Redacted bool   `json:"redacted,omitempty"`
}

type PackageRef struct {
	Ecosystem       string   `json:"ecosystem,omitempty"`
	Name            string   `json:"name,omitempty"`
	Version         string   `json:"version,omitempty"`
	FixedVersion    string   `json:"fixed_version,omitempty"`
	Manifest        string   `json:"manifest,omitempty"`
	AdvisoryIDs     []string `json:"advisory_ids,omitempty"`
	VulnerableRange string   `json:"vulnerable_range,omitempty"`
	Direct          bool     `json:"direct,omitempty"`
	Reachable       string   `json:"reachable,omitempty"` // reachable | not_used | unknown
	ExploitKnown    bool     `json:"exploit_known,omitempty"`
	Malicious       string   `json:"malicious,omitempty"` // confirmed_malicious | suspected | typosquat | dependency_confusion
	LatestVersion   string   `json:"latest_version,omitempty"`
}

type Comment struct {
	ID        string    `json:"id"`
	Author    string    `json:"author"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

type Patch struct {
	Available  bool       `json:"available"`
	Diff       string     `json:"diff,omitempty"`
	Summary    string     `json:"summary,omitempty"`
	ApprovedBy string     `json:"approved_by,omitempty"`
	Applied    bool       `json:"applied,omitempty"`
	AppliedAt  *time.Time `json:"applied_at,omitempty"`
}

type VerifyCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

type Verification struct {
	Method            string        `json:"method"` // deterministic, cross-engine, ai-assisted, manual
	Checks            []VerifyCheck `json:"checks,omitempty"`
	IndependentStatus string        `json:"independent_status,omitempty"`
	InitialStatus     string        `json:"initial_status,omitempty"`
	Notes             string        `json:"notes,omitempty"`
	VerifiedAt        time.Time     `json:"verified_at"`
	VerifiedBy        string        `json:"verified_by,omitempty"`
}

type Finding struct {
	ID              string         `json:"id"`
	Fingerprint     string         `json:"fingerprint"`
	ScanID          string         `json:"scan_id,omitempty"`
	ProjectID       string         `json:"project_id,omitempty"`
	Engine          string         `json:"engine"`
	RuleID          string         `json:"rule_id"`
	Category        string         `json:"category"`
	Title           string         `json:"title"`
	Severity        string         `json:"severity"`
	Status          string         `json:"status"`
	Confidence      int            `json:"confidence"`
	CWEs            []string       `json:"cwes,omitempty"`
	OWASP           string         `json:"owasp,omitempty"`
	Location        Location       `json:"location"`
	Code            string         `json:"code,omitempty"`
	Source          string         `json:"source,omitempty"`
	Sink            string         `json:"sink,omitempty"`
	ExecutionPath   []string       `json:"execution_path,omitempty"`
	Description     string         `json:"description,omitempty"`
	Impact          string         `json:"impact,omitempty"`
	Remediation     string         `json:"remediation,omitempty"`
	FixExample      string         `json:"fix_example,omitempty"`
	References      []string       `json:"references,omitempty"`
	Evidence        []Evidence     `json:"evidence,omitempty"`
	Package         *PackageRef    `json:"package,omitempty"`
	Metadata        map[string]any `json:"metadata,omitempty"`
	Verification    *Verification  `json:"verification,omitempty"`
	Assignee        string         `json:"assignee,omitempty"`
	Comments        []Comment      `json:"comments,omitempty"`
	Patch           *Patch         `json:"patch,omitempty"`
	InvestigationID string         `json:"investigation_id,omitempty"`
	FirstSeen       time.Time      `json:"first_seen"`
	LastSeen        time.Time      `json:"last_seen"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
	BaselineDelta   string         `json:"baseline_delta,omitempty"` // new | existing | fixed
	DueDate         *time.Time     `json:"due_date,omitempty"`
	Waiver          *Waiver        `json:"waiver,omitempty"`
	IssueURL        string         `json:"issue_url,omitempty"`
	IssueNumber     int            `json:"issue_number,omitempty"`
	IssueProvider   string         `json:"issue_provider,omitempty"`
	Proof           *Proof         `json:"proof,omitempty"`
}

// Waiver records accepted risk on a finding until an expiry date. Waived
// findings stay visible but are excluded from alerts and SLA breach counts
// while the waiver is active.
type Waiver struct {
	Reason     string    `json:"reason"`
	Until      time.Time `json:"until"`
	AcceptedBy string    `json:"accepted_by,omitempty"`
	AcceptedAt time.Time `json:"accepted_at"`
}

// ActiveWaiver reports whether the finding has an unexpired accepted-risk
// waiver at the given time.
func (f *Finding) ActiveWaiver(now time.Time) bool {
	if f == nil || f.Waiver == nil || f.Waiver.Until.IsZero() {
		return false
	}
	return now.Before(f.Waiver.Until)
}

// Overdue reports whether an open finding is past its remediation due date.
func (f *Finding) Overdue(now time.Time) bool {
	if f == nil || f.DueDate == nil || f.DueDate.IsZero() {
		return false
	}
	if f.Status == StatusFixed || f.Status == StatusRejected || f.ActiveWaiver(now) {
		return false
	}
	return now.After(*f.DueDate)
}

// Proof holds the reproduced evidence for a finding: the safe request that was
// replayed, the observed response summary and timing. It is only populated for
// findings that can be reproduced (DAST and API checks).
type Proof struct {
	Reproduced      bool      `json:"reproduced"`
	Method          string    `json:"method,omitempty"`
	URL             string    `json:"url,omitempty"`
	StatusCode      int       `json:"status_code,omitempty"`
	DurationMS      int64     `json:"duration_ms,omitempty"`
	ResponseExcerpt string    `json:"response_excerpt,omitempty"`
	Request         string    `json:"request,omitempty"`
	CheckedAt       time.Time `json:"checked_at,omitempty"`
	Replayable      bool      `json:"replayable,omitempty"`
}

// ComputeFingerprint builds a stable identity for a finding so the same issue
// maps to the same fingerprint across scans. Line numbers are excluded on
// purpose; file + rule + sink signature is stable enough and avoids churn when
// code shifts. A short normalized sink/source marker keeps two distinct issues
// in the same file from collapsing.
func ComputeFingerprint(engine, ruleID, file, source, sink string) string {
	norm := func(s string) string {
		s = strings.TrimSpace(strings.ToLower(s))
		s = strings.Join(strings.Fields(s), " ")
		return s
	}
	h := sha1.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%s", engine, ruleID, norm(file), norm(source), norm(sink))
	return hex.EncodeToString(h.Sum(nil))[:20]
}

type Summary struct {
	Total            int            `json:"total"`
	BySeverity       map[string]int `json:"by_severity"`
	ByStatus         map[string]int `json:"by_status"`
	ByEngine         map[string]int `json:"by_engine"`
	Confirmed        int            `json:"confirmed"`
	Open             int            `json:"open"`
	RiskScore        float64        `json:"risk_score"`
	FilesScanned     int            `json:"files_scanned"`
	LinesScanned     int            `json:"lines_scanned"`
	DurationMS       int64          `json:"duration_ms"`
	EnginesRun       []string       `json:"engines_run"`
	EnginesSkipped   []string       `json:"engines_skipped,omitempty"`
	ToolIntegrations []string       `json:"tool_integrations,omitempty"`
	Errors           []string       `json:"errors,omitempty"`
	Waived           int            `json:"waived,omitempty"`
}

// RiskScore is a 0-100 posture number: higher means more risk. It weighs
// only open, non-rejected findings by severity and status.
func (s *Summary) ComputeRiskScore() float64 {
	weight := map[string]float64{
		SeverityCritical: 10, SeverityHigh: 6, SeverityMedium: 3, SeverityLow: 1, SeverityInfo: 0.2,
	}
	var total float64
	for _, k := range []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo} {
		total += float64(s.BySeverity[k]) * weight[k] * 0.45
	}
	score := 100 * (1 - 1/(1+total/10))
	if score > 100 {
		score = 100
	}
	return float64(int(score*10)) / 10
}

type ScanConfig struct {
	Types          []string          `json:"types,omitempty"`
	Path           string            `json:"path,omitempty"`
	Target         string            `json:"target,omitempty"`
	Depth          int               `json:"depth,omitempty"`
	MaxRequests    int               `json:"max_requests,omitempty"`
	TimeoutSec     int               `json:"timeout_sec,omitempty"`
	Concurrency    int               `json:"concurrency,omitempty"`
	RatePerSec     int               `json:"rate_per_sec,omitempty"`
	Excludes       []string          `json:"excludes,omitempty"`
	AllowedDomains []string          `json:"allowed_domains,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Cookies        map[string]string `json:"cookies,omitempty"`
	Auth           *DASTAuth         `json:"auth,omitempty"`
	Auth2          *DASTAuth         `json:"auth2,omitempty"`
	ProtectedPaths []string          `json:"protected_paths,omitempty"`
	OpenAPI        string            `json:"openapi,omitempty"`
	AI             bool              `json:"ai,omitempty"`
	UseTools       bool              `json:"use_tools,omitempty"`
	FailOn         string            `json:"fail_on,omitempty"`
	BaselineScanID string            `json:"baseline_scan_id,omitempty"`
	Intensity      string            `json:"intensity,omitempty"` // light | standard | thorough
	MaxFileBytes   int64             `json:"max_file_bytes,omitempty"`
	IncludeTests   bool              `json:"include_tests,omitempty"`
	DiffBase       string            `json:"diff_base,omitempty"`
	RunApp         bool              `json:"run_app,omitempty"`
}

type DASTAuth struct {
	Type        string            `json:"type"` // none, bearer, basic, form, header, cookie
	LoginURL    string            `json:"login_url,omitempty"`
	Username    string            `json:"username,omitempty"`
	Password    string            `json:"password,omitempty"`
	Token       string            `json:"token,omitempty"`
	HeaderName  string            `json:"header_name,omitempty"`
	SuccessMark string            `json:"success_marker,omitempty"`
	Fields      map[string]string `json:"fields,omitempty"`
}

type Scan struct {
	ID         string     `json:"id"`
	ProjectID  string     `json:"project_id"`
	Types      []string   `json:"types"`
	Target     string     `json:"target,omitempty"`
	Path       string     `json:"path,omitempty"`
	Status     string     `json:"status"` // queued, running, completed, failed, cancelled, interrupted
	Stage      string     `json:"stage,omitempty"`
	Progress   float64    `json:"progress"`
	Trigger    string     `json:"trigger,omitempty"` // cli, api, ci, schedule
	Origin     string     `json:"origin,omitempty"`
	Config     ScanConfig `json:"config"`
	Summary    *Summary   `json:"summary,omitempty"`
	AIUsage    *AIUsage   `json:"ai_usage,omitempty"`
	Error      string     `json:"error,omitempty"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	DurationMS int64      `json:"duration_ms"`
	CreatedAt  time.Time  `json:"created_at"`
}

type Project struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Path        string    `json:"path,omitempty"`
	RepoURL     string    `json:"repo_url,omitempty"`
	SourceType  string    `json:"source_type,omitempty"` // local, git, upload
	SourceRef   string    `json:"source_ref,omitempty"`  // branch, archive filename, or import note
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	// Aggregates filled by list queries.
	Findings     int        `json:"findings,omitempty"`
	OpenFindings int        `json:"open_findings,omitempty"`
	Critical     int        `json:"critical,omitempty"`
	High         int        `json:"high,omitempty"`
	LastScanAt   *time.Time `json:"last_scan_at,omitempty"`
	RiskScore    float64    `json:"risk_score,omitempty"`
}

type User struct {
	ID           string     `json:"id"`
	Username     string     `json:"username"`
	DisplayName  string     `json:"display_name,omitempty"`
	PasswordHash string     `json:"-"`
	Role         string     `json:"role"` // admin, analyst, viewer
	CreatedAt    time.Time  `json:"created_at"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
}

type AuditEntry struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Resource  string    `json:"resource,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	IP        string    `json:"ip,omitempty"`
}

type FindingEvent struct {
	ID        string    `json:"id"`
	FindingID string    `json:"finding_id"`
	Action    string    `json:"action"`
	Actor     string    `json:"actor"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type Investigation struct {
	ID         string       `json:"id"`
	ScanID     string       `json:"scan_id"`
	ProjectID  string       `json:"project_id"`
	Status     string       `json:"status"` // open, running, complete, budget_exhausted
	Budget     int          `json:"budget"`
	Used       int          `json:"used"`
	Hypotheses []Hypothesis `json:"hypotheses"`
	Tasks      []InvestTask `json:"tasks"`
	Questions  []string     `json:"questions,omitempty"`
	Summary    string       `json:"summary,omitempty"`
	Provider   string       `json:"provider,omitempty"`
	CreatedAt  time.Time    `json:"created_at"`
	UpdatedAt  time.Time    `json:"updated_at"`
}

type Hypothesis struct {
	ID        string   `json:"id"`
	Finding   string   `json:"finding_id,omitempty"`
	Statement string   `json:"statement"`
	Status    string   `json:"status"` // open, supported, rejected, inconclusive
	Evidence  []string `json:"evidence,omitempty"`
	Tasks     []string `json:"tasks,omitempty"`
	Reason    string   `json:"reason,omitempty"`
}

type InvestTask struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"` // collect_context, trace_flow, check_auth, verify, ai_review, cross_file, missing_evidence
	Target    string     `json:"target"`
	Status    string     `json:"status"` // pending, running, done, skipped, failed
	Result    string     `json:"result,omitempty"`
	FindingID string     `json:"finding_id,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	DoneAt    *time.Time `json:"done_at,omitempty"`
}

type BenchmarkRun struct {
	ID          string          `json:"id"`
	CreatedAt   time.Time       `json:"created_at"`
	Version     string          `json:"version"`
	Suite       string          `json:"suite"`
	Metrics     BenchmarkMetric `json:"metrics"`
	BaselineID  string          `json:"baseline_id,omitempty"`
	Regression  bool            `json:"regression"`
	Regressions []string        `json:"regressions,omitempty"`
	Cases       []BenchmarkCase `json:"cases,omitempty"`
	DurationMS  int64           `json:"duration_ms"`
}

type BenchmarkMetric struct {
	TP             int     `json:"tp"`
	FP             int     `json:"fp"`
	TN             int     `json:"tn"`
	FN             int     `json:"fn"`
	Precision      float64 `json:"precision"`
	Recall         float64 `json:"recall"`
	F1             float64 `json:"f1"`
	Coverage       float64 `json:"coverage"`
	VerifyAccuracy float64 `json:"verify_accuracy"`
	DurationMS     int64   `json:"duration_ms"`
	MemMB          float64 `json:"mem_mb"`
}

type BenchmarkCase struct {
	Fixture   string `json:"fixture"`
	Expected  string `json:"expected"`
	Matched   bool   `json:"matched"`
	Outcome   string `json:"outcome"` // tp, fp, fn, tn
	FindingID string `json:"finding_id,omitempty"`
	Engine    string `json:"engine"`
	Category  string `json:"category"`
	Severity  string `json:"severity"`
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
}

type AIAuditEntry struct {
	ID               string    `json:"id"`
	Timestamp        time.Time `json:"timestamp"`
	ScanID           string    `json:"scan_id,omitempty"`
	Provider         string    `json:"provider"`
	Model            string    `json:"model"`
	Task             string    `json:"task"`
	PromptTokens     int       `json:"prompt_tokens"`
	CompletionTokens int       `json:"completion_tokens"`
	CostUSD          float64   `json:"cost_usd"`
	Redactions       int       `json:"redactions"`
	DurationMS       int64     `json:"duration_ms"`
	Error            string    `json:"error,omitempty"`
	External         bool      `json:"external"`
}

type ReportRecord struct {
	ID        string    `json:"id"`
	ScanID    string    `json:"scan_id,omitempty"`
	ProjectID string    `json:"project_id,omitempty"`
	Kind      string    `json:"kind"` // executive, technical
	Format    string    `json:"format"`
	File      string    `json:"file"`
	Size      int64     `json:"size"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// Computed for API responses; not stored in the reports table.
	ProjectName string   `json:"project_name,omitempty"`
	ProjectRepo string   `json:"project_repo,omitempty"`
	ProjectPath string   `json:"project_path,omitempty"`
	ScanTypes   []string `json:"scan_types,omitempty"`
}

// DashboardData is the aggregated payload for the overview page. All numbers
// come from stored scans; nothing here is synthesized.
type DashboardData struct {
	Totals        DashboardTotals `json:"totals"`
	Severity      map[string]int  `json:"severity"`
	Categories    []NameCount     `json:"categories"`
	ByEngine      map[string]int  `json:"by_engine"`
	Engines       []EngineStat    `json:"engines"`
	Trend         []TrendPoint    `json:"trend"`
	TopProjects   []Project       `json:"top_projects"`
	TopComponents []NameCount     `json:"top_components"`
	DepRisk       []NameCount     `json:"dependency_risk"`
	ScanActivity  []TrendPoint    `json:"scan_activity"`
	Statuses      map[string]int  `json:"statuses"`
	RecentScans   []Scan          `json:"recent_scans"`
	Benchmark     *BenchmarkRun   `json:"benchmark,omitempty"`
	AIMode        AIMode          `json:"ai_mode"`
	ToolStatus    []ToolStatus    `json:"tool_status"`
	CVE           *CVEExposure    `json:"cve,omitempty"`
}

type DashboardTotals struct {
	Projects     int        `json:"projects"`
	Scans        int        `json:"scans"`
	Findings     int        `json:"findings"`
	Confirmed    int        `json:"confirmed"`
	Critical     int        `json:"critical"`
	High         int        `json:"high"`
	Open         int        `json:"open"`
	Resolved     int        `json:"resolved"`
	Rejected     int        `json:"rejected"`
	RiskScore    float64    `json:"risk_score"`
	PostureLabel string     `json:"posture_label"`
	LastScanAt   *time.Time `json:"last_scan_at,omitempty"`
}

type NameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	Extra string `json:"extra,omitempty"`
}

type EngineStat struct {
	Engine        string  `json:"engine"`
	Findings      int     `json:"findings"`
	Confirmed     int     `json:"confirmed"`
	Scans         int     `json:"scans"`
	DetectionRate float64 `json:"detection_rate,omitempty"`
}

type TrendPoint struct {
	Date     string  `json:"date"`
	Found    int     `json:"found,omitempty"`
	Resolved int     `json:"resolved,omitempty"`
	Total    int     `json:"total,omitempty"`
	Scans    int     `json:"scans,omitempty"`
	Risk     float64 `json:"risk,omitempty"`
}

// AIUsage is the token and cost total for a scan or the whole workspace.
type AIUsage struct {
	PromptTokens     int      `json:"prompt_tokens"`
	CompletionTokens int      `json:"completion_tokens"`
	TotalTokens      int      `json:"total_tokens"`
	Calls            int      `json:"calls"`
	CostUSD          float64  `json:"cost_usd"`
	Models           []string `json:"models,omitempty"`
}

// AIModelEval is one stored AI model benchmark result. Passed controls
// whether the model may automatically validate, reject and merge findings.
type AIModelEval struct {
	ID                 string    `json:"id"`
	Provider           string    `json:"provider"`
	Model              string    `json:"model"`
	EvaluatedAt        time.Time `json:"evaluated_at"`
	EvaluatedBy        string    `json:"evaluated_by,omitempty"`
	Precision          float64   `json:"precision"`
	Recall             float64   `json:"recall"`
	FalseRejectRate    float64   `json:"false_reject_rate"`
	SafeFalsePositives int       `json:"safe_false_positives"`
	ExpectedTotal      int       `json:"expected_total"`
	TruePositives      int       `json:"true_positives"`
	FixQuality         float64   `json:"fix_quality"`
	DuplicatesMerged   int       `json:"duplicates_merged"`
	Calls              int       `json:"calls"`
	PromptTokens       int       `json:"prompt_tokens"`
	CompletionTokens   int       `json:"completion_tokens"`
	Passed             bool      `json:"passed"`
	Notes              string    `json:"notes,omitempty"`
}

type AIMode struct {
	Enabled             bool         `json:"enabled"`
	ExternalEnabled     bool         `json:"external_enabled"`
	DataSharingApproved bool         `json:"data_sharing_approved"`
	DefaultProvider     string       `json:"default_provider,omitempty"`
	DefaultModel        string       `json:"default_model,omitempty"`
	Providers           []string     `json:"providers,omitempty"`
	Available           bool         `json:"available"`
	Ready               bool         `json:"ready"`
	Notice              string       `json:"notice,omitempty"`
	ModelQualified      bool         `json:"model_qualified"`
	ModelEval           *AIModelEval `json:"model_eval,omitempty"`
}

type ToolStatus struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Installed bool   `json:"installed"`
	Version   string `json:"version,omitempty"`
	Path      string `json:"path,omitempty"`
	Enabled   bool   `json:"enabled"`
	Note      string `json:"note,omitempty"`
}

// Scan type constants accepted by the CLI/API.
var ValidScanTypes = []string{"sast", "secrets", "sca", "iac", "dast", "api", "all"}

func NormalizeScanTypes(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range in {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		if t == "all" {
			for _, all := range []string{"sast", "secrets", "sca", "iac"} {
				if !seen[all] {
					seen[all] = true
					out = append(out, all)
				}
			}
			continue
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

func Now() time.Time { return time.Now().UTC() }

func NewID(prefix string) string {
	return prefix + "_" + hex.EncodeToString([]byte(randomHex(10)))
}

// Schedule triggers a scan on an interval for a project.
type Schedule struct {
	ID              string     `json:"id"`
	ProjectID       string     `json:"project_id"`
	Name            string     `json:"name,omitempty"`
	IntervalMinutes int        `json:"interval_minutes"`
	Types           []string   `json:"types"`
	AI              bool       `json:"ai,omitempty"`
	UseTools        bool       `json:"use_tools,omitempty"`
	Enabled         bool       `json:"enabled"`
	LastRunAt       *time.Time `json:"last_run_at,omitempty"`
	NextRunAt       *time.Time `json:"next_run_at,omitempty"`
	LastScanID      string     `json:"last_scan_id,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// Webhook is an outbound alert destination. Types: generic, slack, discord,
// telegram, email. Secret is write-only and never returned by the API.
type Webhook struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Type       string     `json:"type"`
	URL        string     `json:"url,omitempty"`
	Secret     string     `json:"-"`
	SecretSet  bool       `json:"secret_set,omitempty"`
	ChatID     string     `json:"chat_id,omitempty"`
	Events     []string   `json:"events"`
	Enabled    bool       `json:"enabled"`
	LastStatus string     `json:"last_status,omitempty"`
	LastSentAt *time.Time `json:"last_sent_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}
