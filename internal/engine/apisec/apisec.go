package apisec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"vulnera/internal/engine/dast"
	"vulnera/internal/model"
)

type Options struct {
	Target     string
	SpecPath   string
	Root       string
	Spec       *Spec
	Config     model.ScanConfig
	HTTPClient *http.Client
}

var errBudget = errors.New("request budget exhausted")

type limiter struct {
	mu       sync.Mutex
	interval time.Duration
	last     time.Time
}

func (l *limiter) wait(ctx context.Context) error {
	if l.interval <= 0 {
		return ctx.Err()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	next := l.last.Add(l.interval)
	if now.Before(next) {
		timer := time.NewTimer(next.Sub(now))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	l.last = time.Now()
	return nil
}

type apiAuth struct {
	prof    *model.DASTAuth
	cookies []*http.Cookie
	headers map[string]string
}

type scanner struct {
	cfg      model.ScanConfig
	spec     *Spec
	base     *url.URL
	client   *http.Client
	limiter  *limiter
	auth     *apiAuth
	auth2    *apiAuth
	maxReq   int
	reqCount int
	budget   bool

	mu       sync.Mutex
	findings map[string]model.Finding
	warnings []string
	seenDiff map[string]bool
	seenBOLA map[string]bool
}

// Scan imports an OpenAPI 2/3 spec and runs authentication differential,
// missing-auth, optional BOLA, and parameter injection checks. It reuses the
// DAST parameter probes.
func Scan(ctx context.Context, opts Options) ([]model.Finding, []string) {
	spec := opts.Spec
	var warnings []string
	if spec == nil {
		specPath := opts.SpecPath
		if specPath == "" {
			specPath = opts.Config.OpenAPI
		}
		if specPath == "" {
			return nil, []string{"api: OpenAPI specification path is required"}
		}
		candidates := []string{specPath}
		if !filepath.IsAbs(specPath) && opts.Root != "" {
			candidates = append(candidates, filepath.Join(opts.Root, specPath))
		}
		var err error
		var loaded *Spec
		for _, c := range candidates {
			loaded, err = ParseSpecFile(c)
			if err == nil {
				break
			}
			if !os.IsNotExist(err) {
				break
			}
		}
		if err != nil {
			return nil, []string{"api: load OpenAPI spec: " + err.Error()}
		}
		spec = loaded
	}
	target := strings.TrimSpace(opts.Target)
	if target == "" {
		target = strings.TrimSpace(opts.Config.Target)
	}
	base, err := resolveBase(target, spec.BaseURL)
	if err != nil || base == nil {
		return nil, []string{"api: target base URL or OpenAPI server URL is required"}
	}
	cfg := opts.Config
	if cfg.MaxRequests <= 0 {
		cfg.MaxRequests = 300
	}
	if cfg.MaxRequests > 5000 {
		cfg.MaxRequests = 5000
	}
	if cfg.TimeoutSec <= 0 {
		cfg.TimeoutSec = 10
	}
	rate := cfg.RatePerSec
	if rate <= 0 {
		rate = 20
	}
	if rate > 1000 {
		rate = 1000
	}
	var transport http.RoundTripper
	if opts.HTTPClient != nil && opts.HTTPClient.Transport != nil {
		transport = opts.HTTPClient.Transport
	}
	client := &http.Client{
		Timeout:   time.Duration(cfg.TimeoutSec) * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	s := &scanner{
		cfg: cfg, spec: spec, base: base, client: client,
		limiter: &limiter{interval: time.Second / time.Duration(rate)},
		maxReq:  cfg.MaxRequests, findings: map[string]model.Finding{},
		seenDiff: map[string]bool{}, seenBOLA: map[string]bool{},
	}
	if cfg.Auth != nil && !strings.EqualFold(cfg.Auth.Type, "none") {
		s.auth = &apiAuth{prof: cfg.Auth, headers: map[string]string{}}
		s.initAuth(ctx, s.auth)
	}
	if cfg.Auth2 != nil && !strings.EqualFold(cfg.Auth2.Type, "none") {
		s.auth2 = &apiAuth{prof: cfg.Auth2, headers: map[string]string{}}
		s.initAuth(ctx, s.auth2)
	}
	if s.auth != nil && s.auth2 != nil && s.auth.prof.Type == s.auth2.prof.Type && s.auth.prof.Token == s.auth2.prof.Token && s.auth.prof.Username == s.auth2.prof.Username {
		s.auth2 = nil
	}
	s.runDifferentialAuth(ctx)
	s.runBOLA(ctx)
	s.runFuzz(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.budget {
		warnings = append(warnings, fmt.Sprintf("api: request budget reached (%d requests)", s.maxReq))
	}
	out := make([]model.Finding, 0, len(s.findings))
	for _, f := range s.findings {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if model.SeverityRank(out[i].Severity) != model.SeverityRank(out[j].Severity) {
			return model.SeverityRank(out[i].Severity) > model.SeverityRank(out[j].Severity)
		}
		if out[i].Location.File != out[j].Location.File {
			return out[i].Location.File < out[j].Location.File
		}
		return out[i].RuleID < out[j].RuleID
	})
	warnings = append(warnings, s.warnings...)
	return out, warnings
}

func resolveBase(target, specBase string) (*url.URL, error) {
	if target == "" && specBase == "" {
		return nil, fmt.Errorf("no target")
	}
	if target == "" {
		if !strings.Contains(specBase, "://") {
			return nil, fmt.Errorf("relative server URL without target")
		}
		return url.Parse(specBase)
	}
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	base, err := url.Parse(target)
	if err != nil || base.Host == "" {
		return nil, fmt.Errorf("invalid target")
	}
	if specBase != "" {
		if strings.Contains(specBase, "://") && target == "" {
			return url.Parse(specBase)
		}
		if strings.HasPrefix(specBase, "/") {
			base.Path = strings.TrimRight(specBase, "/")
		}
	}
	base.Path = strings.TrimRight(base.Path, "/")
	base.RawQuery = ""
	base.Fragment = ""
	return base, nil
}

func (s *scanner) warn(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.warnings {
		if w == msg {
			return
		}
	}
	s.warnings = append(s.warnings, msg)
}

func (s *scanner) addFinding(f model.Finding) {
	if f.Fingerprint == "" {
		f.Fingerprint = model.ComputeFingerprint(f.Engine, f.RuleID, f.Location.File, f.Source, f.Sink)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.findings[f.Fingerprint]; !ok {
		s.findings[f.Fingerprint] = f
	}
}

func (s *scanner) fetch(ctx context.Context, method, rawURL string, body []byte, contentType string, auth *apiAuth, authenticated bool) (*dast.Exchange, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Hostname() != s.base.Hostname() {
		return nil, fmt.Errorf("url outside target host")
	}
	s.mu.Lock()
	if s.reqCount >= s.maxReq {
		s.budget = true
		s.mu.Unlock()
		return nil, errBudget
	}
	s.reqCount++
	s.mu.Unlock()
	if err := s.limiter.wait(ctx); err != nil {
		return nil, err
	}
	var reader io.Reader
	if body != nil {
		reader = strings.NewReader(string(body))
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vulnera/1.0 (API security)")
	req.Header.Set("Accept", "application/json, */*")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range s.cfg.Headers {
		if !authenticated && sensitiveHeader(k) {
			continue
		}
		req.Header.Set(k, v)
	}
	if authenticated {
		cookies := map[string]string{}
		for k, v := range s.cfg.Cookies {
			cookies[k] = v
		}
		if auth != nil {
			s.applyAuth(req, auth, cookies)
		}
		if len(cookies) > 0 {
			names := make([]string, 0, len(cookies))
			for k := range cookies {
				names = append(names, k)
			}
			sort.Strings(names)
			parts := make([]string, 0, len(names))
			for _, n := range names {
				parts = append(parts, n+"="+cookies[n])
			}
			req.Header.Set("Cookie", strings.Join(parts, "; "))
		}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return &dast.Exchange{Method: method, URL: u.String(), ReqHeaders: headerMap(req.Header), ReqBody: string(body)}, err
	}
	defer resp.Body.Close()
	data, rerr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if rerr != nil {
		return nil, rerr
	}
	return &dast.Exchange{
		Method: method, URL: u.String(), ReqHeaders: headerMap(req.Header),
		ReqBody: string(body), Status: resp.StatusCode, RespHeaders: resp.Header.Clone(),
		RespCookies: resp.Cookies(), Body: string(data),
	}, nil
}

func headerMap(h http.Header) map[string]string {
	out := map[string]string{}
	for k, vals := range h {
		out[k] = strings.Join(vals, ", ")
	}
	return out
}

func sensitiveHeader(name string) bool {
	l := strings.ToLower(name)
	if l == "authorization" || l == "proxy-authorization" || l == "cookie" || l == "set-cookie" || l == "x-api-key" || l == "api-key" {
		return true
	}
	return strings.Contains(l, "token") || strings.Contains(l, "secret") || strings.Contains(l, "password")
}

func (s *scanner) applyAuth(req *http.Request, a *apiAuth, cookies map[string]string) {
	if a == nil || a.prof == nil {
		return
	}
	p := a.prof
	switch strings.ToLower(p.Type) {
	case "bearer":
		tok := strings.TrimSpace(p.Token)
		if tok != "" {
			if !strings.HasPrefix(strings.ToLower(tok), "bearer ") {
				tok = "Bearer " + tok
			}
			req.Header.Set("Authorization", tok)
		}
	case "basic":
		req.SetBasicAuth(p.Username, p.Password)
	case "header":
		name := p.HeaderName
		if name == "" {
			name = "Authorization"
		}
		val := p.Token
		if val == "" {
			val = p.Password
		}
		if val != "" {
			req.Header.Set(name, val)
		}
	case "cookie":
		for _, part := range strings.Split(p.Token, ";") {
			part = strings.TrimSpace(part)
			if idx := strings.Index(part, "="); idx > 0 {
				cookies[strings.TrimSpace(part[:idx])] = strings.TrimSpace(part[idx+1:])
			}
		}
	case "form":
		for k, v := range a.headers {
			req.Header.Set(k, v)
		}
		for _, c := range a.cookies {
			cookies[c.Name] = c.Value
		}
	}
}

func (s *scanner) initAuth(ctx context.Context, a *apiAuth) {
	if a == nil || a.prof == nil || !strings.EqualFold(a.prof.Type, "form") {
		return
	}
	loginURL := a.prof.LoginURL
	if loginURL == "" {
		loginURL = s.base.String()
	}
	u, err := url.Parse(loginURL)
	if err != nil {
		s.warn("api: invalid form login URL")
		return
	}
	if !u.IsAbs() {
		u = s.base.ResolveReference(u)
	}
	form := url.Values{}
	if len(a.prof.Fields) > 0 {
		for k, v := range a.prof.Fields {
			form.Set(k, v)
		}
	}
	if a.prof.Username != "" {
		if _, ok := form["username"]; !ok {
			form.Set("username", a.prof.Username)
		}
	}
	if a.prof.Password != "" {
		if _, ok := form["password"]; !ok {
			form.Set("password", a.prof.Password)
		}
	}
	ex, err := s.fetch(ctx, http.MethodPost, u.String(), []byte(form.Encode()), "application/x-www-form-urlencoded", nil, false)
	if err != nil || ex == nil {
		s.warn("api: form login request failed")
		return
	}
	if a.prof.SuccessMark != "" && !strings.Contains(ex.Body, a.prof.SuccessMark) {
		s.warn("api: form login success marker not found")
	}
	if ex.Status >= 400 {
		s.warn(fmt.Sprintf("api: form login returned status %d", ex.Status))
		return
	}
	a.cookies = append(a.cookies, ex.RespCookies...)
	var tokenResp struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal([]byte(ex.Body), &tokenResp) == nil {
		tok := tokenResp.Token
		if tok == "" {
			tok = tokenResp.AccessToken
		}
		if tok != "" {
			a.headers["Authorization"] = "Bearer " + tok
		}
	}
	if v := ex.RespHeaders.Get("Authorization"); v != "" {
		a.headers["Authorization"] = v
	}
}

func sampleValue(p Parameter) string {
	if p.Example != "" {
		return p.Example
	}
	if p.Default != "" {
		return p.Default
	}
	if len(p.Enum) > 0 {
		return p.Enum[0]
	}
	switch strings.ToLower(p.Type) {
	case "integer", "number", "int", "long":
		return "1"
	case "boolean", "bool":
		return "true"
	}
	if isIDParam(p.Name) {
		return "1"
	}
	return "test"
}

func isIDParam(name string) bool {
	l := strings.ToLower(strings.TrimSpace(name))
	if l == "id" || l == "uuid" || strings.HasSuffix(l, "_id") {
		return true
	}
	if strings.HasSuffix(name, "Id") {
		return true
	}
	switch l {
	case "userid", "accountid", "orderid", "resourceid", "objectid", "itemid", "recordid", "fileid", "docid", "customerid":
		return true
	}
	return false
}

type builtRequest struct {
	Method      string
	URL         string
	Body        []byte
	ContentType string
}

func (s *scanner) buildRequest(ep Endpoint, overrides map[string]string, overrideIn string) builtRequest {
	pathParams := map[string]string{}
	query := url.Values{}
	bodyFields := map[string]any{}
	formFields := url.Values{}
	for _, p := range ep.Parameters {
		val := sampleValue(p)
		if overrideIn == p.In {
			if ov, ok := overrides[p.Name]; ok {
				val = ov
			}
		}
		switch p.In {
		case "path":
			pathParams[p.Name] = val
		case "query":
			query.Set(p.Name, val)
		case "body":
			bodyFields[p.Name] = val
		case "formData":
			formFields.Set(p.Name, val)
		case "header":
			// sample header parameters are not required for discovery
		}
	}
	if overrideIn == "path" {
		for k, v := range overrides {
			pathParams[k] = v
		}
	}
	if overrideIn == "query" {
		for k, v := range overrides {
			query.Set(k, v)
		}
	}
	if overrideIn == "body" {
		for k, v := range overrides {
			bodyFields[k] = v
		}
	}
	epPath := ep.Path
	for name, val := range pathParams {
		epPath = strings.ReplaceAll(epPath, "{"+name+"}", url.PathEscape(val))
	}
	// Replace unlisted path template placeholders with a safe sample.
	epPath = replacePathPlaceholders(epPath, func(name string) string {
		if v, ok := pathParams[name]; ok {
			return url.PathEscape(v)
		}
		return "1"
	})
	full := *s.base
	full.Path = strings.TrimRight(s.base.Path, "/") + "/" + strings.TrimLeft(epPath, "/")
	full.RawQuery = query.Encode()
	br := builtRequest{Method: ep.Method, URL: full.String()}
	if len(bodyFields) > 0 || ep.RequestBodyJSON {
		b, _ := json.Marshal(bodyFields)
		br.Body = b
		br.ContentType = "application/json"
	} else if len(formFields) > 0 {
		br.Body = []byte(formFields.Encode())
		br.ContentType = "application/x-www-form-urlencoded"
	}
	return br
}

func replacePathPlaceholders(p string, fn func(string) string) string {
	var b strings.Builder
	for i := 0; i < len(p); {
		if p[i] == '{' {
			end := strings.IndexByte(p[i:], '}')
			if end > 0 {
				name := p[i+1 : i+end]
				b.WriteString(fn(name))
				i += end + 1
				continue
			}
		}
		b.WriteByte(p[i])
		i++
	}
	return b.String()
}

func hasDataResponse(ex *dast.Exchange) bool {
	if ex == nil || ex.Status != 200 {
		return false
	}
	body := strings.TrimSpace(ex.Body)
	if len(body) == 0 {
		return false
	}
	if len(body) >= 8 {
		return true
	}
	return strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[")
}

func looksLikeLogin(ex *dast.Exchange) bool {
	if ex == nil {
		return false
	}
	lower := strings.ToLower(ex.Body)
	return strings.Contains(lower, "type=\"password\"") || strings.Contains(lower, "type='password'")
}

func (s *scanner) runDifferentialAuth(ctx context.Context) {
	for _, ep := range s.spec.Endpoints {
		if ctx.Err() != nil {
			return
		}
		req := s.buildRequest(ep, nil, "")
		unauthEx, uerr := s.fetch(ctx, req.Method, req.URL, req.Body, req.ContentType, nil, false)
		if uerr != nil || unauthEx == nil {
			if errors.Is(uerr, errBudget) {
				return
			}
			continue
		}
		key := ep.Method + "|" + ep.Path
		if !ep.HasSecurity {
			if hasDataResponse(unauthEx) && !looksLikeLogin(unauthEx) {
				s.mu.Lock()
				already := s.seenDiff[key]
				if !already {
					s.seenDiff[key] = true
				}
				s.mu.Unlock()
				if !already {
					sev := model.SeverityMedium
					if ep.Method != http.MethodGet && ep.Method != http.MethodHead {
						sev = model.SeverityHigh
					}
					f := model.Finding{
						Engine: model.EngineAPI, RuleID: "API-MISSING-AUTH", Category: "broken_auth",
						Title: "Spec endpoint without security requirement returns data", Severity: sev,
						Status: model.StatusConfirmed, Confidence: 92,
						Location: model.Location{File: ep.Path}, Source: ep.Method, Sink: ep.Path,
						Description: "The OpenAPI operation declares no security requirement and returned HTTP 200 with data without authentication.",
						Impact:      "Unauthenticated callers can access data or actions that should require authentication.",
						Remediation: "Add a security requirement to the operation and enforce authentication and authorization in the handler.",
						References:  []string{"CWE-306", "OWASP API2:2023 Broken Authentication"},
						Evidence: []model.Evidence{
							{Kind: "request", Label: "Unauthenticated request", Content: dast.FormatRequest(unauthEx)},
							{Kind: "response", Label: "Unauthenticated response", Content: dast.FormatResponse(unauthEx), Redacted: true},
						},
						Metadata: map[string]any{
							"endpoint": ep.Path, "method": ep.Method, "url": unauthEx.URL,
							"operation_id": ep.OperationID, "deterministic": true,
							"verify_token": fmt.Sprintf("status: %d", unauthEx.Status),
						},
					}
					s.addFinding(f)
				}
			}
			continue
		}
		if s.auth == nil {
			if hasDataResponse(unauthEx) && !looksLikeLogin(unauthEx) {
				s.addAuthDifferentialFinding(ep, unauthEx, nil)
			}
			continue
		}
		authEx, aerr := s.fetch(ctx, req.Method, req.URL, req.Body, req.ContentType, s.auth, true)
		if aerr != nil || authEx == nil {
			if errors.Is(aerr, errBudget) {
				return
			}
			continue
		}
		if hasDataResponse(authEx) && hasDataResponse(unauthEx) && !looksLikeLogin(unauthEx) {
			s.addAuthDifferentialFinding(ep, unauthEx, authEx)
		}
	}
}

func (s *scanner) addAuthDifferentialFinding(ep Endpoint, unauthEx, authEx *dast.Exchange) {
	key := ep.Method + "|" + ep.Path
	s.mu.Lock()
	already := s.seenDiff[key]
	if !already {
		s.seenDiff[key] = true
	}
	s.mu.Unlock()
	if already {
		return
	}
	evidence := []model.Evidence{
		{Kind: "request", Label: "Unauthenticated request", Content: dast.FormatRequest(unauthEx)},
		{Kind: "response", Label: "Unauthenticated response", Content: dast.FormatResponse(unauthEx), Redacted: true},
	}
	if authEx != nil {
		evidence = append([]model.Evidence{
			{Kind: "request", Label: "Authenticated request", Content: dast.FormatRequest(authEx)},
			{Kind: "response", Label: "Authenticated response", Content: dast.FormatResponse(authEx), Redacted: true},
		}, evidence...)
	}
	f := model.Finding{
		Engine: model.EngineAPI, RuleID: "API-AUTH-DIFF", Category: "broken_auth",
		Title: "Secured endpoint returns data without authentication", Severity: model.SeverityHigh,
		Status: model.StatusConfirmed, Confidence: 92,
		Location: model.Location{File: ep.Path}, Source: ep.Method, Sink: ep.Path,
		Description: "The OpenAPI operation requires security, but the endpoint returned HTTP 200 with data without credentials.",
		Impact:      "Unauthenticated callers can access data from an endpoint declared as authenticated.",
		Remediation: "Enforce the declared authentication scheme on the route and verify unauthorized requests return 401 or 403.",
		References:  []string{"CWE-306", "OWASP API1:2023 Broken Object Level Authorization"},
		Evidence:    evidence,
		Metadata: map[string]any{
			"endpoint": ep.Path, "method": ep.Method, "url": unauthEx.URL,
			"operation_id": ep.OperationID, "deterministic": true,
			"verify_token": fmt.Sprintf("status: %d", unauthEx.Status),
		},
	}
	s.addFinding(f)
}

func (s *scanner) runBOLA(ctx context.Context) {
	if s.auth == nil || s.auth2 == nil {
		return
	}
	for _, ep := range s.spec.Endpoints {
		if ctx.Err() != nil {
			return
		}
		var idParams []Parameter
		for _, p := range ep.Parameters {
			if (p.In == "path" || p.In == "query" || p.In == "body") && isIDParam(p.Name) {
				idParams = append(idParams, p)
			}
		}
		if len(idParams) == 0 {
			continue
		}
		key := ep.Method + "|" + ep.Path
		s.mu.Lock()
		if s.seenBOLA[key] {
			s.mu.Unlock()
			continue
		}
		s.seenBOLA[key] = true
		s.mu.Unlock()
		overrides := map[string]string{}
		for _, p := range idParams {
			overrides[p.Name] = sampleValue(p)
		}
		req := s.buildRequest(ep, overrides, idParams[0].In)
		exA, err := s.fetch(ctx, req.Method, req.URL, req.Body, req.ContentType, s.auth, true)
		if err != nil || !hasDataResponse(exA) {
			if errors.Is(err, errBudget) {
				return
			}
			continue
		}
		candidates := []string{}
		for _, p := range idParams {
			candidates = append(candidates, sampleValue(p))
		}
		if ids := extractIDs(exA.Body); len(ids) > 0 {
			candidates = append(candidates, ids...)
		}
		uniq := map[string]bool{}
		tested := 0
		for _, cand := range candidates {
			if cand == "" || uniq[cand] {
				continue
			}
			uniq[cand] = true
			tested++
			if tested > 3 {
				break
			}
			ov := map[string]string{}
			for _, p := range idParams {
				ov[p.Name] = cand
			}
			reqB := s.buildRequest(ep, ov, idParams[0].In)
			exB, err := s.fetch(ctx, reqB.Method, reqB.URL, reqB.Body, reqB.ContentType, s.auth2, true)
			if err != nil || !hasDataResponse(exB) || looksLikeLogin(exB) {
				if errors.Is(err, errBudget) {
					return
				}
				continue
			}
			f := model.Finding{
				Engine: model.EngineAPI, RuleID: "API-BOLA", Category: "bola",
				Title: "Possible object level authorization bypass", Severity: model.SeverityHigh,
				Status: model.StatusHighConfidence, Confidence: 80,
				Location: model.Location{File: ep.Path}, Source: ep.Method, Sink: idParams[0].Name,
				Description: fmt.Sprintf("Two authenticated identities both received HTTP 200 data for object id %q.", cand),
				Impact:      "A user may read or modify objects belonging to another user by changing an object identifier.",
				Remediation: "Scope every object lookup to the authenticated user or tenant and return 404 or 403 for other owners.",
				References:  []string{"CWE-639", "OWASP API1:2023 Broken Object Level Authorization"},
				Evidence: []model.Evidence{
					{Kind: "request", Label: "Identity A request", Content: dast.FormatRequest(exA)},
					{Kind: "response", Label: "Identity A response", Content: dast.FormatResponse(exA), Redacted: true},
					{Kind: "request", Label: "Identity B request", Content: dast.FormatRequest(exB)},
					{Kind: "response", Label: "Identity B response", Content: dast.FormatResponse(exB), Redacted: true},
				},
				Metadata: map[string]any{
					"endpoint": ep.Path, "method": ep.Method, "param": idParams[0].Name,
					"object_id": cand, "deterministic": false,
				},
			}
			s.addFinding(f)
			break
		}
	}
}

func extractIDs(body string) []string {
	var val any
	if json.Unmarshal([]byte(body), &val) != nil {
		return nil
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if isIDParam(k) {
					if s := fmt.Sprint(t[k]); s != "" && s != "<nil>" {
						out = append(out, s)
					}
				}
				walk(t[k])
			}
		case []any:
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(val)
	if len(out) > 4 {
		out = out[:4]
	}
	return out
}

func (s *scanner) runFuzz(ctx context.Context) {
	for _, ep := range s.spec.Endpoints {
		if ctx.Err() != nil || s.budget {
			return
		}
		for _, p := range ep.Parameters {
			if p.In != "query" && p.In != "path" && p.In != "body" {
				continue
			}
			param := p
			endpoint := ep
			do := func(ctx context.Context, value string) (*dast.Exchange, error) {
				req := s.buildRequest(endpoint, map[string]string{param.Name: value}, param.In)
				return s.fetch(ctx, req.Method, req.URL, req.Body, req.ContentType, s.auth, s.auth != nil)
			}
			found := dast.ProbeParameter(ctx, param.Name, sampleValue(param), do)
			for _, f := range found {
				f.Engine = model.EngineAPI
				f.RuleID = "API-" + strings.TrimPrefix(f.RuleID, "DAST-")
				f.Location = model.Location{File: ep.Path}
				if f.Metadata == nil {
					f.Metadata = map[string]any{}
				}
				f.Metadata["endpoint"] = ep.Path
				f.Metadata["operation_id"] = ep.OperationID
				f.Source = ep.Method
				f.Fingerprint = model.ComputeFingerprint(f.Engine, f.RuleID, f.Location.File, f.Source, f.Sink)
				s.addFinding(f)
			}
		}
	}
}

var _ = net.SplitHostPort
var _ = path.Clean
