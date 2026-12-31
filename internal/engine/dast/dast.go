package dast

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"vulnera/internal/engine/secrets"
	"vulnera/internal/model"
)

type Options struct {
	Target     string
	Config     model.ScanConfig
	HTTPClient *http.Client
}

var (
	errBudget     = errors.New("request budget exhausted")
	errOutOfScope = errors.New("url outside scan scope")
)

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

type authSession struct {
	cookies []*http.Cookie
	headers map[string]string
}

type probeTarget struct {
	Method   string
	URL      *url.URL
	Location string // query, form
	Param    string
	Original string
	Fields   url.Values
}

type scanner struct {
	opts Options
	cfg  model.ScanConfig

	base         *url.URL
	scopeExact   map[string]bool
	scopeAnyPort map[string]bool
	auth         *model.DASTAuth
	sess         *authSession

	client  *http.Client
	limiter *limiter

	mu         sync.Mutex
	maxReq     int
	reqCount   int
	budgetWarn bool
	findings   map[string]model.Finding
	warnings   []string
	targets    []probeTarget
	targetKeys map[string]bool
	secretSeen map[string]bool
	cookieSeen map[string]bool
	headerDone bool
}

func intOrDefault(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}

// Scan runs the Phase B safe DAST engine. It enforces host scope, throttling,
// a request budget, crawls same-scope pages, and runs non-destructive probes.
func Scan(ctx context.Context, opts Options) ([]model.Finding, []string) {
	target := strings.TrimSpace(opts.Target)
	if target == "" {
		return nil, []string{"dast: target URL is required"}
	}
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	base, err := url.Parse(target)
	if err != nil || base.Host == "" || (base.Scheme != "http" && base.Scheme != "https") {
		return nil, []string{"dast: invalid target URL"}
	}
	cfg := opts.Config
	if cfg.Depth <= 0 {
		cfg.Depth = 2
	}
	if cfg.Depth > 6 {
		cfg.Depth = 6
	}
	cfg.MaxRequests = intOrDefault(cfg.MaxRequests, 300)
	if cfg.MaxRequests > 5000 {
		cfg.MaxRequests = 5000
	}
	cfg.TimeoutSec = intOrDefault(cfg.TimeoutSec, 10)
	cfg.Concurrency = intOrDefault(cfg.Concurrency, 4)
	if cfg.Concurrency > 16 {
		cfg.Concurrency = 16
	}
	if cfg.RatePerSec <= 0 {
		switch strings.ToLower(cfg.Intensity) {
		case "light":
			cfg.RatePerSec = 2
		case "thorough":
			cfg.RatePerSec = 20
		default:
			cfg.RatePerSec = 10
		}
	}
	if cfg.RatePerSec > 1000 {
		cfg.RatePerSec = 1000
	}
	scopeExact := map[string]bool{}
	scopeAnyPort := map[string]bool{}
	addExact := func(u *url.URL) {
		if u == nil {
			return
		}
		scopeExact[strings.ToLower(u.Hostname())+":"+effectivePort(u)] = true
	}
	addExact(base)
	for _, d := range cfg.AllowedDomains {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if strings.Contains(d, "://") {
			if u, err := url.Parse(d); err == nil && u.Hostname() != "" {
				if u.Port() != "" {
					addExact(u)
				} else {
					scopeAnyPort[strings.ToLower(u.Hostname())] = true
				}
			}
			continue
		}
		if host, port, err := net.SplitHostPort(d); err == nil {
			scopeExact[strings.ToLower(host)+":"+port] = true
		} else {
			scopeAnyPort[strings.ToLower(d)] = true
		}
	}
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	var transport http.RoundTripper
	if opts.HTTPClient != nil && opts.HTTPClient.Transport != nil {
		transport = opts.HTTPClient.Transport
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	s := &scanner{
		opts: opts, cfg: cfg, base: base, scopeExact: scopeExact, scopeAnyPort: scopeAnyPort, auth: cfg.Auth,
		sess: &authSession{headers: map[string]string{}}, client: client,
		limiter: &limiter{interval: time.Second / time.Duration(cfg.RatePerSec)},
		maxReq:  cfg.MaxRequests, findings: map[string]model.Finding{},
		targetKeys: map[string]bool{}, secretSeen: map[string]bool{}, cookieSeen: map[string]bool{},
	}
	if s.auth != nil && strings.EqualFold(s.auth.Type, "form") {
		s.initFormAuth(ctx)
	}
	rootEx := s.crawl(ctx)
	if rootEx != nil {
		s.checkSecurityHeaders(rootEx)
		s.scanResponseSecrets(rootEx)
		s.checkCookies(rootEx)
		s.checkOptions(ctx)
	}
	s.runProbes(ctx)
	s.checkProtectedPaths(ctx)
	s.checkExposedFiles(ctx)
	s.checkTLS(ctx)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.budgetWarn {
		s.warnings = append(s.warnings, fmt.Sprintf("dast: request budget reached (%d requests)", s.maxReq))
	}
	out := make([]model.Finding, 0, len(s.findings))
	for _, f := range s.findings {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if model.SeverityRank(out[i].Severity) != model.SeverityRank(out[j].Severity) {
			return model.SeverityRank(out[i].Severity) > model.SeverityRank(out[j].Severity)
		}
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		if out[i].Location.File != out[j].Location.File {
			return out[i].Location.File < out[j].Location.File
		}
		return out[i].Sink < out[j].Sink
	})
	warnings := append([]string{}, s.warnings...)
	return out, warnings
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

func effectivePort(u *url.URL) string {
	if u == nil {
		return ""
	}
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func (s *scanner) inScope(u *url.URL) bool {
	if u == nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if s.scopeAnyPort[host] {
		return true
	}
	return s.scopeExact[host+":"+effectivePort(u)]
}

func (s *scanner) resolve(raw string, base *url.URL) (*url.URL, bool) {
	raw = strings.TrimSpace(html.UnescapeString(raw))
	if raw == "" || strings.HasPrefix(raw, "#") {
		return nil, false
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "mailto:") || strings.HasPrefix(lower, "javascript:") ||
		strings.HasPrefix(lower, "tel:") || strings.HasPrefix(lower, "data:") {
		return nil, false
	}
	ref, err := url.Parse(raw)
	if err != nil {
		return nil, false
	}
	u := base.ResolveReference(ref)
	u.Fragment = ""
	if !s.inScope(u) {
		return nil, false
	}
	if skipPath(u.Path) {
		return nil, false
	}
	return u, true
}

var staticExts = map[string]bool{
	".css": true, ".js": true, ".mjs": true, ".png": true, ".jpg": true, ".jpeg": true,
	".gif": true, ".svg": true, ".ico": true, ".webp": true, ".woff": true, ".woff2": true,
	".ttf": true, ".eot": true, ".map": true, ".pdf": true, ".zip": true, ".gz": true,
	".tar": true, ".mp4": true, ".mp3": true, ".avi": true, ".mov": true,
}

func skipPath(p string) bool {
	lower := strings.ToLower(p)
	for _, word := range []string{"logout", "signout", "sign-out", "log-out"} {
		if strings.Contains(lower, word) {
			return true
		}
	}
	return staticExts[strings.ToLower(path.Ext(lower))]
}

func (s *scanner) fetch(ctx context.Context, method, rawURL string, body []byte, contentType string, authenticated bool) (*Exchange, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if !s.inScope(u) {
		return nil, errOutOfScope
	}
	s.mu.Lock()
	if s.reqCount >= s.maxReq {
		s.budgetWarn = true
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
	req.Header.Set("User-Agent", "vulnera/1.0 (safe DAST)")
	req.Header.Set("Accept", "*/*")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	s.applyHeaders(req, authenticated)
	resp, err := s.client.Do(req)
	if err != nil {
		return &Exchange{
			Method: method, URL: u.String(), ReqHeaders: headersToMap(req.Header),
			ReqBody: string(body),
		}, err
	}
	defer resp.Body.Close()
	data, rerr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if rerr != nil {
		return nil, rerr
	}
	ex := &Exchange{
		Method: method, URL: u.String(), ReqHeaders: headersToMap(req.Header),
		ReqBody: string(body), Status: resp.StatusCode, RespHeaders: resp.Header.Clone(),
		RespCookies: resp.Cookies(), Body: string(data),
	}
	return ex, nil
}

func headersToMap(h http.Header) map[string]string {
	out := map[string]string{}
	for k, vals := range h {
		out[k] = strings.Join(vals, ", ")
	}
	return out
}

func (s *scanner) applyHeaders(req *http.Request, authenticated bool) {
	for k, v := range s.cfg.Headers {
		if !authenticated && sensitiveHeader(k) {
			continue
		}
		req.Header.Set(k, v)
	}
	cookies := map[string]string{}
	if authenticated {
		for k, v := range s.cfg.Cookies {
			cookies[k] = v
		}
	}
	if authenticated && s.auth != nil {
		switch strings.ToLower(s.auth.Type) {
		case "bearer":
			tok := strings.TrimSpace(s.auth.Token)
			if tok != "" {
				if !strings.HasPrefix(strings.ToLower(tok), "bearer ") {
					tok = "Bearer " + tok
				}
				req.Header.Set("Authorization", tok)
			}
		case "basic":
			if s.auth.Username != "" || s.auth.Password != "" {
				req.SetBasicAuth(s.auth.Username, s.auth.Password)
			}
		case "header":
			name := s.auth.HeaderName
			if name == "" {
				name = "Authorization"
			}
			val := s.auth.Token
			if val == "" {
				val = s.auth.Password
			}
			if val != "" {
				req.Header.Set(name, val)
			}
		case "cookie":
			for _, part := range strings.Split(s.auth.Token, ";") {
				part = strings.TrimSpace(part)
				if idx := strings.Index(part, "="); idx > 0 {
					cookies[strings.TrimSpace(part[:idx])] = strings.TrimSpace(part[idx+1:])
				}
			}
		case "form":
			for k, v := range s.sess.headers {
				req.Header.Set(k, v)
			}
			for _, c := range s.sess.cookies {
				cookies[c.Name] = c.Value
			}
		}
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

func (s *scanner) initFormAuth(ctx context.Context) {
	if s.auth == nil || strings.EqualFold(s.auth.Type, "form") == false {
		return
	}
	loginURL := s.auth.LoginURL
	if loginURL == "" {
		loginURL = s.base.String()
	}
	base := s.base.ResolveReference(&url.URL{Path: loginURL})
	if strings.Contains(loginURL, "://") {
		parsed, err := url.Parse(loginURL)
		if err == nil {
			base = parsed
		}
	}
	if !s.inScope(base) {
		s.warn("dast: form login URL is outside scan scope")
		return
	}
	form := url.Values{}
	if len(s.auth.Fields) > 0 {
		for k, v := range s.auth.Fields {
			form.Set(k, v)
		}
	}
	if s.auth.Username != "" {
		if _, ok := form["username"]; !ok {
			form.Set("username", s.auth.Username)
		}
	}
	if s.auth.Password != "" {
		if _, ok := form["password"]; !ok {
			form.Set("password", s.auth.Password)
		}
	}
	ex, err := s.fetch(ctx, http.MethodPost, base.String(), []byte(form.Encode()), "application/x-www-form-urlencoded", false)
	if err != nil || ex == nil {
		s.warn("dast: form login request failed")
		return
	}
	body := ex.Body
	if s.auth.SuccessMark != "" && !strings.Contains(body, s.auth.SuccessMark) {
		s.warn("dast: form login success marker not found")
	}
	if ex.Status >= 400 {
		s.warn(fmt.Sprintf("dast: form login returned status %d", ex.Status))
		return
	}
	s.sess.cookies = append(s.sess.cookies, ex.RespCookies...)
	// Capture a JSON token or Authorization header when present.
	var tokenResp struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal([]byte(body), &tokenResp) == nil {
		tok := tokenResp.Token
		if tok == "" {
			tok = tokenResp.AccessToken
		}
		if tok != "" {
			s.sess.headers["Authorization"] = "Bearer " + tok
		}
	}
	if loc := ex.RespHeaders.Get("Authorization"); loc != "" {
		s.sess.headers["Authorization"] = loc
	}
}

type crawlItem struct {
	url   string
	depth int
}

type crawlResult struct {
	item crawlItem
	ex   *Exchange
	err  error
}

func (s *scanner) crawl(ctx context.Context) *Exchange {
	visited := map[string]bool{}
	norm := func(u *url.URL) string {
		c := *u
		c.Fragment = ""
		return c.String()
	}
	visited[norm(s.base)] = true
	current := []crawlItem{{url: s.base.String(), depth: 0}}
	var rootEx *Exchange
	for depth := 0; depth <= s.cfg.Depth && len(current) > 0; depth++ {
		select {
		case <-ctx.Done():
			return rootEx
		default:
		}
		results := make([]crawlResult, len(current))
		sem := make(chan struct{}, s.cfg.Concurrency)
		var wg sync.WaitGroup
		for i, it := range current {
			wg.Add(1)
			go func(i int, it crawlItem) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				ex, err := s.fetch(ctx, http.MethodGet, it.url, nil, "", true)
				results[i] = crawlResult{item: it, ex: ex, err: err}
			}(i, it)
		}
		wg.Wait()
		var next []crawlItem
		for i := range results {
			r := results[i]
			if r.err != nil {
				if errors.Is(r.err, errBudget) {
					continue
				}
				continue
			}
			if r.ex == nil {
				continue
			}
			if rootEx == nil {
				rootEx = r.ex
			}
			u, _ := url.Parse(r.ex.URL)
			if u == nil {
				continue
			}
			s.discoverURL(u, r.item.depth)
			s.scanResponseSecrets(r.ex)
			s.checkCookies(r.ex)
			links, forms, scripts := parseHTML(r.ex.Body, u)
			for _, link := range links {
				lu, ok := s.resolve(link, u)
				if !ok {
					continue
				}
				s.discoverURL(lu, r.item.depth+1)
				key := norm(lu)
				if r.item.depth < s.cfg.Depth && !visited[key] {
					visited[key] = true
					next = append(next, crawlItem{url: key, depth: r.item.depth + 1})
				}
			}
			for _, f := range forms {
				action := f.Action
				fu, ok := s.resolve(action, u)
				if !ok {
					continue
				}
				method := strings.ToUpper(f.Method)
				if method == "" {
					method = http.MethodGet
				}
				if method == http.MethodGet {
					s.addFormTarget(http.MethodGet, fu, f.Fields, "query")
					key := norm(fu)
					if r.item.depth < s.cfg.Depth && !visited[key] {
						visited[key] = true
						next = append(next, crawlItem{url: key, depth: r.item.depth + 1})
					}
				} else if method == http.MethodPost {
					s.addFormTarget(http.MethodPost, fu, f.Fields, "form")
				}
			}
			for _, sc := range scripts {
				su, ok := s.resolve(sc, u)
				if !ok {
					continue
				}
				s.discoverURL(su, r.item.depth+1)
				key := norm(su)
				if r.item.depth < s.cfg.Depth && !visited[key] {
					visited[key] = true
					next = append(next, crawlItem{url: key, depth: r.item.depth + 1})
				}
			}
		}
		current = next
	}
	return rootEx
}

func (s *scanner) discoverURL(u *url.URL, depth int) {
	q := u.Query()
	for name, vals := range q {
		orig := ""
		if len(vals) > 0 {
			orig = vals[0]
		}
		s.addTarget(probeTarget{Method: http.MethodGet, URL: u, Location: "query", Param: name, Original: orig})
	}
	if len(q) == 0 {
		return
	}
	_ = depth
}

func (s *scanner) addFormTarget(method string, u *url.URL, fields map[string]string, location string) {
	if len(fields) == 0 {
		return
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if location == "query" {
		for _, k := range keys {
			s.addTarget(probeTarget{Method: method, URL: u, Location: "query", Param: k, Original: fields[k]})
		}
		return
	}
	vals := url.Values{}
	for k, v := range fields {
		vals.Set(k, v)
	}
	for _, k := range keys {
		s.addTarget(probeTarget{Method: http.MethodPost, URL: u, Location: "form", Param: k, Original: fields[k], Fields: vals})
	}
}

func (s *scanner) addTarget(t probeTarget) {
	key := t.Method + "|" + t.Location + "|" + t.URL.Host + t.URL.Path + "|" + t.Param
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.targetKeys[key] {
		return
	}
	s.targetKeys[key] = true
	s.targets = append(s.targets, t)
}

type formInfo struct {
	Action string
	Method string
	Fields map[string]string
}

var (
	linkRe      = regexp.MustCompile(`(?is)(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	formRe      = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	actionRe    = regexp.MustCompile(`(?is)\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	methodRe    = regexp.MustCompile(`(?is)\bmethod\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	inputNameRe = regexp.MustCompile(`(?is)<(?:input|select|textarea|button)\b[^>]*\bname\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	inputValRe  = regexp.MustCompile(`(?is)<(?:input|select|textarea|button)\b[^>]*\bvalue\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	scriptRe    = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	scriptSrcRe = regexp.MustCompile(`(?is)\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	fetchRe     = regexp.MustCompile(`(?is)(?:fetch|axios\.(?:get|post|put|delete))\s*\(\s*["']([^"']+)["']`)
	openRe      = regexp.MustCompile(`(?is)\.open\s*\(\s*["'][A-Z]+["']\s*,\s*["']([^"']+)["']`)
)

func attrVal(m []string) string {
	for _, s := range m {
		if s != "" {
			return s
		}
	}
	return ""
}

func parseHTML(body string, base *url.URL) (links []string, forms []formInfo, scripts []string) {
	for _, m := range linkRe.FindAllStringSubmatch(body, -1) {
		v := attrVal(m[1:])
		if v != "" {
			links = append(links, v)
		}
	}
	for _, fm := range formRe.FindAllStringSubmatch(body, -1) {
		attrs := fm[1]
		inner := fm[2]
		action := ""
		if m := actionRe.FindStringSubmatch(attrs); m != nil {
			action = attrVal(m[1:])
		}
		if action == "" {
			action = base.String()
		}
		method := http.MethodGet
		if m := methodRe.FindStringSubmatch(attrs); m != nil {
			if mv := strings.TrimSpace(attrVal(m[1:])); mv != "" {
				method = strings.ToUpper(mv)
			}
		}
		fields := map[string]string{}
		for _, im := range inputNameRe.FindAllStringSubmatch(inner, -1) {
			name := attrVal(im[1:])
			if name == "" {
				continue
			}
			fields[name] = ""
		}
		// Pair input value attributes with the preceding name attribute when possible.
		inputTags := regexp.MustCompile(`(?is)<(?:input|select|textarea|button)\b[^>]*>`).FindAllString(inner, -1)
		for _, tag := range inputTags {
			nm := inputNameRe.FindStringSubmatch(tag)
			if nm == nil {
				continue
			}
			name := attrVal(nm[1:])
			if vm := inputValRe.FindStringSubmatch(tag); vm != nil {
				fields[name] = attrVal(vm[1:])
			}
		}
		forms = append(forms, formInfo{Action: action, Method: method, Fields: fields})
	}
	for _, sm := range scriptRe.FindAllStringSubmatch(body, -1) {
		scriptBody := sm[2]
		for _, m := range fetchRe.FindAllStringSubmatch(scriptBody, -1) {
			scripts = append(scripts, m[1])
		}
		for _, m := range openRe.FindAllStringSubmatch(scriptBody, -1) {
			scripts = append(scripts, m[1])
		}
		for _, m := range scriptSrcRe.FindAllStringSubmatch(sm[1], -1) {
			if v := attrVal(m[1:]); v != "" {
				links = append(links, v)
			}
		}
	}
	return links, forms, scripts
}

func (s *scanner) runProbes(ctx context.Context) {
	s.mu.Lock()
	targets := append([]probeTarget{}, s.targets...)
	s.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	jobs := make(chan probeTarget)
	var wg sync.WaitGroup
	workers := s.cfg.Concurrency
	if workers > len(targets) {
		workers = len(targets)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				if ctx.Err() != nil {
					return
				}
				target := t
				do := func(ctx context.Context, value string) (*Exchange, error) {
					if target.Location == "form" {
						vals := url.Values{}
						for k, vs := range target.Fields {
							for _, v := range vs {
								vals.Set(k, v)
							}
						}
						vals.Set(target.Param, value)
						return s.fetch(ctx, http.MethodPost, target.URL.String(), []byte(vals.Encode()), "application/x-www-form-urlencoded", true)
					}
					u := *target.URL
					q := u.Query()
					q.Set(target.Param, value)
					u.RawQuery = q.Encode()
					return s.fetch(ctx, target.Method, u.String(), nil, "", true)
				}
				found := ProbeParameter(ctx, target.Param, target.Original, do)
				for _, f := range found {
					s.addFinding(f)
				}
			}
		}()
	}
	for _, t := range targets {
		select {
		case jobs <- t:
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return
		}
	}
	close(jobs)
	wg.Wait()
}

func (s *scanner) addFinding(f model.Finding) {
	if f.Fingerprint == "" {
		f.Fingerprint = model.ComputeFingerprint(f.Engine, f.RuleID, f.Location.File, f.Source, f.Sink)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.findings[f.Fingerprint]; !exists {
		s.findings[f.Fingerprint] = f
	}
}

func (s *scanner) checkSecurityHeaders(ex *Exchange) {
	s.mu.Lock()
	if s.headerDone {
		s.mu.Unlock()
		return
	}
	s.headerDone = true
	s.mu.Unlock()
	if ex == nil || ex.Status == 0 {
		return
	}
	required := []struct{ name, label string }{
		{"Content-Security-Policy", "Content-Security-Policy"},
		{"X-Content-Type-Options", "X-Content-Type-Options"},
		{"X-Frame-Options", "X-Frame-Options"},
		{"Referrer-Policy", "Referrer-Policy"},
		{"Permissions-Policy", "Permissions-Policy"},
	}
	if strings.EqualFold(s.base.Scheme, "https") {
		required = append(required, struct{ name, label string }{"Strict-Transport-Security", "Strict-Transport-Security"})
	}
	var missing []string
	for _, r := range required {
		if strings.TrimSpace(ex.RespHeaders.Get(r.name)) == "" {
			missing = append(missing, r.label)
		}
	}
	if len(missing) == 0 {
		return
	}
	u, _ := url.Parse(ex.URL)
	path := "/"
	if u != nil && u.Path != "" {
		path = u.Path
	}
	f := model.Finding{
		Engine: model.EngineDAST, RuleID: "DAST-SECURITY-HEADERS", Category: "security_headers",
		Title: "Missing security response headers", Severity: model.SeverityLow,
		Status: model.StatusHighConfidence, Confidence: 75,
		Location: model.Location{File: path}, Source: ex.Method, Sink: "headers",
		Description: fmt.Sprintf("The response is missing security headers: %s.", strings.Join(missing, ", ")),
		Impact:      "Missing headers weaken browser isolation and clickjacking, MIME sniffing, and transport protections.",
		Remediation: "Set Content-Security-Policy, X-Content-Type-Options: nosniff, X-Frame-Options or frame-ancestors, Referrer-Policy, Permissions-Policy, and HSTS on HTTPS responses.",
		References:  []string{"OWASP Secure Headers Project"},
		Evidence: []model.Evidence{
			{Kind: "request", Label: "Request", Content: formatRequest(ex)},
			{Kind: "response", Label: "Response", Content: formatResponse(ex), Redacted: true},
		},
		Metadata: map[string]any{"url": ex.URL, "missing": missing, "deterministic": false},
	}
	s.addFinding(f)
}

func (s *scanner) checkCookies(ex *Exchange) {
	if ex == nil {
		return
	}
	for _, c := range ex.RespCookies {
		var issues []string
		if !c.HttpOnly {
			issues = append(issues, "HttpOnly")
		}
		if !c.Secure && strings.EqualFold(s.base.Scheme, "https") {
			issues = append(issues, "Secure")
		}
		if c.SameSite == http.SameSiteDefaultMode || c.SameSite == 0 {
			issues = append(issues, "SameSite")
		}
		if len(issues) == 0 {
			continue
		}
		u, _ := url.Parse(ex.URL)
		path := "/"
		if u != nil && u.Path != "" {
			path = u.Path
		}
		key := path + "|" + c.Name
		s.mu.Lock()
		if s.cookieSeen[key] {
			s.mu.Unlock()
			continue
		}
		s.cookieSeen[key] = true
		s.mu.Unlock()
		sev := model.SeverityLow
		if !c.HttpOnly {
			sev = model.SeverityMedium
		}
		f := model.Finding{
			Engine: model.EngineDAST, RuleID: "DAST-COOKIE-FLAGS", Category: "session_weakness",
			Title: fmt.Sprintf("Cookie %s missing protection flags", c.Name), Severity: sev,
			Status: model.StatusHighConfidence, Confidence: 78,
			Location: model.Location{File: path}, Source: ex.Method, Sink: c.Name,
			Description: fmt.Sprintf("Cookie %s is missing attributes: %s.", c.Name, strings.Join(issues, ", ")),
			Impact:      "A cookie without HttpOnly, Secure, or SameSite can be read by script, sent over HTTP, or attached to cross-site requests.",
			Remediation: "Set HttpOnly, Secure, and SameSite=Lax or Strict on session and authentication cookies.",
			References:  []string{"OWASP Session Management Cheat Sheet"},
			Evidence: []model.Evidence{
				{Kind: "request", Label: "Request", Content: formatRequest(ex)},
				{Kind: "response", Label: "Response", Content: formatResponse(ex), Redacted: true},
			},
			Metadata: map[string]any{"url": ex.URL, "cookie": c.Name, "missing": issues, "deterministic": false},
		}
		s.addFinding(f)
	}
}

func (s *scanner) scanResponseSecrets(ex *Exchange) {
	if ex == nil || ex.Body == "" {
		return
	}
	u, _ := url.Parse(ex.URL)
	p := "/"
	if u != nil && u.Path != "" {
		p = u.Path
	}
	for _, line := range strings.Split(ex.Body, "\n") {
		matches := secrets.DetectLine(line)
		for _, m := range matches {
			key := p + "|" + m.Detector.ID
			s.mu.Lock()
			if s.secretSeen[key] {
				s.mu.Unlock()
				continue
			}
			s.secretSeen[key] = true
			s.mu.Unlock()
			status := model.StatusHighConfidence
			conf := 78
			if m.Detector.Confirmed {
				status = model.StatusPotential
				conf = 70
			}
			f := model.Finding{
				Engine: model.EngineDAST, RuleID: "DAST-SENSITIVE-DATA", Category: "sensitive_data_exposure",
				Title: fmt.Sprintf("Sensitive data exposed in HTTP response (%s)", m.Detector.ID), Severity: m.Detector.Severity,
				Status: status, Confidence: conf,
				Location: model.Location{File: p}, Source: ex.Method, Sink: m.Detector.ID,
				Description: "The HTTP response contains a value matching the " + m.Detector.ID + " secret detector. The material is redacted in stored evidence.",
				Impact:      "Exposed credentials or tokens can be reused to access protected systems.",
				Remediation: "Remove sensitive data from responses, rotate the exposed credential, and enforce authorization on the endpoint.",
				References:  []string{"CWE-200", "OWASP A01:2021 Broken Access Control"},
				Evidence: []model.Evidence{
					{Kind: "request", Label: "Request", Content: formatRequest(ex)},
					{Kind: "response", Label: "Response", Content: formatResponse(ex), Redacted: true},
				},
				Metadata: map[string]any{"url": ex.URL, "detector": m.Detector.ID, "redacted": true, "deterministic": false},
			}
			s.addFinding(f)
		}
	}
}

func (s *scanner) checkOptions(ctx context.Context) {
	ex, err := s.fetch(ctx, http.MethodOptions, s.base.String(), nil, "", false)
	if err != nil || ex == nil || ex.Status < 200 || ex.Status >= 300 {
		return
	}
	allow := strings.ToUpper(ex.RespHeaders.Get("Allow"))
	var dangerous []string
	for _, m := range []string{"PUT", "DELETE", "PATCH"} {
		if strings.Contains(allow, m) {
			dangerous = append(dangerous, m)
		}
	}
	if len(dangerous) == 0 {
		return
	}
	f := model.Finding{
		Engine: model.EngineDAST, RuleID: "DAST-HTTP-METHODS", Category: "http_methods",
		Title: "Dangerous HTTP methods advertised", Severity: model.SeverityLow,
		Status: model.StatusHighConfidence, Confidence: 70,
		Location: model.Location{File: s.base.Path}, Source: "OPTIONS", Sink: "Allow",
		Description: fmt.Sprintf("OPTIONS advertises state-changing methods: %s.", strings.Join(dangerous, ", ")),
		Impact:      "Overly broad method support increases the attack surface if authorization is inconsistent.",
		Remediation: "Restrict allowed methods per route to those required by the application.",
		Evidence:    []model.Evidence{{Kind: "response", Label: "Response", Content: formatResponse(ex), Redacted: true}},
		Metadata:    map[string]any{"url": ex.URL, "allow": allow, "deterministic": false},
	}
	s.addFinding(f)
}

func (s *scanner) checkProtectedPaths(ctx context.Context) {
	if len(s.cfg.ProtectedPaths) == 0 || s.auth == nil {
		t := ""
		if s.auth != nil {
			t = strings.ToLower(strings.TrimSpace(s.auth.Type))
		}
		if t == "" || t == "none" {
			return
		}
	}
	for _, p := range s.cfg.ProtectedPaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		u, ok := s.resolve(p, s.base)
		if !ok {
			if parsed, err := url.Parse(p); err == nil {
				if strings.Contains(p, "://") {
					if s.inScope(parsed) {
						u = parsed
					}
				} else {
					u = s.base.ResolveReference(parsed)
				}
			}
		}
		if u == nil || !s.inScope(u) {
			continue
		}
		authEx, aerr := s.fetch(ctx, http.MethodGet, u.String(), nil, "", true)
		unauthEx, uerr := s.fetch(ctx, http.MethodGet, u.String(), nil, "", false)
		if aerr != nil || uerr != nil || authEx == nil || unauthEx == nil {
			continue
		}
		if authEx.Status != 200 || unauthEx.Status != 200 {
			continue
		}
		if !hasDataResponse(unauthEx) || !hasDataResponse(authEx) {
			continue
		}
		if looksLikeLogin(unauthEx) {
			continue
		}
		f := model.Finding{
			Engine: model.EngineDAST, RuleID: "DAST-AUTH-DIFF", Category: "broken_auth",
			Title: "Protected endpoint accessible without authentication", Severity: model.SeverityHigh,
			Status: model.StatusConfirmed, Confidence: 92,
			Location: model.Location{File: u.Path}, Source: http.MethodGet, Sink: u.Path,
			Description: "The endpoint returned data with HTTP 200 both with and without an authentication profile.",
			Impact:      "Unauthenticated users can read or invoke protected functionality.",
			Remediation: "Enforce authentication and authorization checks on the route before returning data.",
			References:  []string{"CWE-306", "OWASP API1:2023 Broken Object Level Authorization"},
			Evidence: []model.Evidence{
				{Kind: "request", Label: "Authenticated request", Content: formatRequest(authEx)},
				{Kind: "response", Label: "Authenticated response", Content: formatResponse(authEx), Redacted: true},
				{Kind: "request", Label: "Unauthenticated request", Content: formatRequest(unauthEx)},
				{Kind: "response", Label: "Unauthenticated response", Content: formatResponse(unauthEx), Redacted: true},
			},
			Metadata: map[string]any{
				"url": u.String(), "auth_status": authEx.Status, "unauth_status": unauthEx.Status,
				"deterministic": true, "verify_token": fmt.Sprintf("status: %d", unauthEx.Status),
			},
		}
		s.addFinding(f)
	}
}

func hasDataResponse(ex *Exchange) bool {
	if ex == nil {
		return false
	}
	body := strings.TrimSpace(ex.Body)
	if len(body) == 0 {
		return false
	}
	// Consider JSON, XML, or non-trivial text as data. Tiny empty pages are skipped.
	if len(body) >= 8 {
		return true
	}
	return strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[")
}

func looksLikeLogin(ex *Exchange) bool {
	if ex == nil {
		return false
	}
	lower := strings.ToLower(ex.Body)
	if strings.Contains(lower, "type=\"password\"") || strings.Contains(lower, "type='password'") {
		return true
	}
	return strings.Contains(ex.RespHeaders.Get("Content-Type"), "text/html") &&
		(strings.Contains(lower, "<form") && strings.Contains(lower, "login"))
}

var exposedFileSpecs = []struct {
	path  string
	check func(status int, body string) (string, bool)
	label string
}{
	{"/.git/HEAD", func(status int, body string) (string, bool) {
		if status == 200 && strings.Contains(body, "ref:") {
			return "ref:", true
		}
		return "", false
	}, "Git repository metadata exposed"},
	{"/.env", looksLikeEnvFile, "Environment configuration file exposed"},
	{"/swagger.json", func(status int, body string) (string, bool) {
		if status == 200 && (strings.Contains(body, "\"openapi\"") || strings.Contains(body, "\"swagger\"")) && strings.Contains(body, "\"paths\"") {
			return "\"paths\"", true
		}
		return "", false
	}, "Swagger specification exposed"},
	{"/openapi.json", func(status int, body string) (string, bool) {
		if status == 200 && (strings.Contains(body, "\"openapi\"") || strings.Contains(body, "\"swagger\"")) && strings.Contains(body, "\"paths\"") {
			return "\"paths\"", true
		}
		return "", false
	}, "OpenAPI specification exposed"},
	{"/.DS_Store", func(status int, body string) (string, bool) {
		if status == 200 && strings.Contains(body, "Bud1") {
			return "Bud1", true
		}
		return "", false
	}, "macOS metadata file exposed"},
	{"/actuator/health", func(status int, body string) (string, bool) {
		if status == 200 && strings.Contains(body, "\"status\"") {
			return "\"status\"", true
		}
		return "", false
	}, "Actuator health endpoint exposed"},
}

// looksLikeEnvFile guards the /.env probe against catch-all routers that
// return an HTML page with HTTP 200 for every path. A real exposed .env is a
// plain list of KEY=VALUE assignments (with optional export/comments), never
// an HTML document, and must contain at least one credential-like key.
func looksLikeEnvFile(status int, body string) (string, bool) {
	if status != 200 || len(body) == 0 || len(body) > 2*1024*1024 {
		return "", false
	}
	lower := strings.ToLower(body)
	for _, marker := range []string{"<html", "<!doctype", "<head", "<body", "<script", "<style", "<div"} {
		if strings.Contains(lower, marker) {
			return "", false
		}
	}
	assignRe := regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=`)
	sensitiveRe := regexp.MustCompile(`(?i)(secret|token|password|passwd|api[_-]?key|private[_-]?key|database_url|db_|jwt|aws_|access[_-]?key|client[_-]?secret|connection[_-]?string)`)
	token := ""
	assignments := 0
	hasSensitive := false
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := assignRe.FindStringSubmatch(line)
		if m == nil {
			return "", false
		}
		assignments++
		if token == "" {
			token = m[1] + "="
		}
		if sensitiveRe.MatchString(m[1]) {
			hasSensitive = true
		}
	}
	if assignments == 0 || !hasSensitive {
		return "", false
	}
	return token, true
}

func (s *scanner) checkExposedFiles(ctx context.Context) {
	for _, spec := range exposedFileSpecs {
		u := *s.base
		u.Path = spec.path
		u.RawQuery = ""
		ex, err := s.fetch(ctx, http.MethodGet, u.String(), nil, "", false)
		if err != nil || ex == nil {
			continue
		}
		token, ok := spec.check(ex.Status, ex.Body)
		if !ok {
			continue
		}
		f := model.Finding{
			Engine: model.EngineDAST, RuleID: "DAST-EXPOSED-FILE", Category: "sensitive_file_exposure",
			Title: spec.label, Severity: model.SeverityHigh,
			Status: model.StatusConfirmed, Confidence: 96,
			Location: model.Location{File: spec.path}, Source: http.MethodGet, Sink: spec.path,
			Description: fmt.Sprintf("The path %s returned sensitive content without authentication.", spec.path),
			Impact:      "Exposed configuration or repository metadata can leak credentials, internal paths, and API definitions.",
			Remediation: "Block direct access to sensitive files at the web server or application router and remove them from deployed artifacts.",
			References:  []string{"CWE-538", "OWASP A05:2021 Security Misconfiguration"},
			Evidence: []model.Evidence{
				{Kind: "request", Label: "Request", Content: formatRequest(ex)},
				{Kind: "response", Label: "Response", Content: formatResponse(ex), Redacted: true},
			},
			Metadata: map[string]any{
				"url": u.String(), "path": spec.path, "deterministic": true, "verify_token": token,
			},
		}
		s.addFinding(f)
	}
}

func (s *scanner) checkTLS(ctx context.Context) {
	if !strings.EqualFold(s.base.Scheme, "https") {
		return
	}
	port := s.base.Port()
	if port == "" {
		port = "443"
	}
	host := s.base.Hostname()
	addr := net.JoinHostPort(host, port)
	dialer := &net.Dialer{Timeout: time.Duration(s.cfg.TimeoutSec) * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: host})
	if err != nil {
		s.warn("dast: TLS inspection failed: " + err.Error())
		return
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return
	}
	cert := state.PeerCertificates[0]
	makeFinding := func(rule, title, severity, desc string) {
		f := model.Finding{
			Engine: model.EngineDAST, RuleID: rule, Category: "tls_configuration",
			Title: title, Severity: severity, Status: model.StatusHighConfidence, Confidence: 78,
			Location: model.Location{File: "/"}, Source: "TLS", Sink: host,
			Description: desc,
			Impact:      "Weak transport configuration exposes traffic to interception or clients to untrusted certificates.",
			Remediation: "Use a valid CA-issued certificate, renew before expiry, and require TLS 1.2 or later.",
			References:  []string{"OWASP Transport Layer Security Cheat Sheet"},
			Evidence:    []model.Evidence{{Kind: "reasoning", Label: "TLS observation", Content: fmt.Sprintf("host: %s\nTLS version: %x\nissuer: %s\nsubject: %s\nexpires: %s", host, state.Version, cert.Issuer.String(), cert.Subject.String(), cert.NotAfter.Format(time.RFC3339))}},
			Metadata:    map[string]any{"host": host, "deterministic": false},
		}
		s.addFinding(f)
	}
	if state.Version < tls.VersionTLS12 {
		makeFinding("DAST-TLS-VERSION", "Legacy TLS protocol version", model.SeverityMedium, fmt.Sprintf("The server negotiated TLS version %x, below TLS 1.2.", state.Version))
	}
	now := time.Now()
	if cert.NotAfter.Before(now) {
		makeFinding("DAST-TLS-EXPIRED", "Expired TLS certificate", model.SeverityHigh, "The server certificate is expired.")
	} else if cert.NotAfter.Before(now.Add(30 * 24 * time.Hour)) {
		makeFinding("DAST-TLS-EXPIRY", "TLS certificate expires soon", model.SeverityLow, fmt.Sprintf("The server certificate expires at %s.", cert.NotAfter.Format(time.RFC3339)))
	}
	if cert.Issuer.String() == cert.Subject.String() {
		makeFinding("DAST-TLS-SELF-SIGNED", "Self-signed TLS certificate", model.SeverityMedium, "The server certificate is self-signed and is not issued by a trusted CA.")
	}
}
