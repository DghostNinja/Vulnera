package sca

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"vulnera/internal/model"
	"vulnera/internal/store"
)

const (
	DefaultOSVBaseURL = "https://api.osv.dev"
	DefaultNVDBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	DefaultKEVURL     = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultIntelTTL   = 24 * time.Hour
)

type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

func defaultHTTPClient() *http.Client {
	return &http.Client{Timeout: 20 * time.Second}
}

type OSVQuery struct {
	Ecosystem string
	Name      string
	Version   string
}

type OSVClient struct {
	BaseURL string
	Client  HTTPClient
}

func (c *OSVClient) base() string {
	if c.BaseURL != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return DefaultOSVBaseURL
}

func (c *OSVClient) http() HTTPClient {
	if c.Client != nil {
		return c.Client
	}
	return defaultHTTPClient()
}

type osvVuln struct {
	ID               string         `json:"id"`
	Summary          string         `json:"summary"`
	Details          string         `json:"details"`
	Published        string         `json:"published"`
	Modified         string         `json:"modified"`
	Aliases          []string       `json:"aliases"`
	Severity         []osvSeverity  `json:"severity"`
	Affected         []osvAffected  `json:"affected"`
	DatabaseSpecific map[string]any `json:"database_specific"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []struct {
		Type   string              `json:"type"`
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
	Versions         []string       `json:"versions"`
	DatabaseSpecific map[string]any `json:"database_specific"`
}

func (c *OSVClient) post(ctx context.Context, path string, body any, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base()+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "vulnera/1.0")
	resp, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("osv http %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return json.Unmarshal(data, out)
}

func (c *OSVClient) Query(ctx context.Context, ecosystem, name, version string) ([]model.Advisory, error) {
	var resp struct {
		Vulns []osvVuln `json:"vulns"`
	}
	body := map[string]any{
		"package": map[string]string{"ecosystem": ecosystem, "name": name},
		"version": version,
	}
	if err := c.post(ctx, "/v1/query", body, &resp); err != nil {
		return nil, err
	}
	var out []model.Advisory
	for i := range resp.Vulns {
		if a := convertOSVVuln(&resp.Vulns[i]); a != nil {
			out = append(out, *a)
		}
	}
	return out, nil
}

func (c *OSVClient) QueryBatch(ctx context.Context, queries []OSVQuery) ([][]model.Advisory, error) {
	type query struct {
		Package map[string]string `json:"package"`
		Version string            `json:"version"`
	}
	qs := make([]query, 0, len(queries))
	for _, q := range queries {
		qs = append(qs, query{Package: map[string]string{"ecosystem": q.Ecosystem, "name": q.Name}, Version: q.Version})
	}
	var resp struct {
		Results []struct {
			Vulns []osvVuln `json:"vulns"`
		} `json:"results"`
	}
	if err := c.post(ctx, "/v1/querybatch", map[string]any{"queries": qs}, &resp); err != nil {
		return nil, err
	}
	out := make([][]model.Advisory, len(queries))
	cache := map[string]*model.Advisory{}
	for i, res := range resp.Results {
		if i >= len(queries) {
			break
		}
		var list []model.Advisory
		for j := range res.Vulns {
			v := res.Vulns[j]
			var adv *model.Advisory
			if v.Summary != "" || len(v.Affected) > 0 {
				adv = convertOSVVuln(&v)
			} else {
				if cached, ok := cache[v.ID]; ok {
					adv = cached
				} else {
					full, err := c.FetchVuln(ctx, v.ID)
					if err != nil {
						continue
					}
					adv = full
				}
				if adv != nil {
					cache[v.ID] = adv
				}
			}
			if adv != nil {
				list = append(list, *adv)
			}
		}
		out[i] = list
	}
	return out, nil
}

func (c *OSVClient) FetchVuln(ctx context.Context, id string) (*model.Advisory, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base()+"/v1/vulns/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vulnera/1.0")
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("osv http %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var v osvVuln
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	return convertOSVVuln(&v), nil
}

func convertOSVVuln(v *osvVuln) *model.Advisory {
	if v == nil || v.ID == "" {
		return nil
	}
	adv := &model.Advisory{
		ID:               v.ID,
		Aliases:          v.Aliases,
		Summary:          v.Summary,
		Details:          v.Details,
		Published:        v.Published,
		Modified:         v.Modified,
		Source:           "osv",
		DatabaseSpecific: v.DatabaseSpecific,
	}
	// Package and ranges from affected entries.
	var allFixed []string
	for _, aff := range v.Affected {
		if adv.Ecosystem == "" && aff.Package.Ecosystem != "" {
			adv.Ecosystem = aff.Package.Ecosystem
			adv.Package = aff.Package.Name
		}
		var introduced, lastAff string
		rangeAdded := false
		for _, rng := range aff.Ranges {
			introduced = ""
			for _, ev := range rng.Events {
				if val, ok := ev["introduced"]; ok {
					introduced = val
				}
				if val, ok := ev["fixed"]; ok {
					adv.Affected = append(adv.Affected, model.AffectedRange{Introduced: introduced, Fixed: val})
					allFixed = append(allFixed, val)
					rangeAdded = true
					introduced = ""
				}
				if val, ok := ev["last_affected"]; ok {
					adv.Affected = append(adv.Affected, model.AffectedRange{Introduced: introduced, LastAffected: val})
					rangeAdded = true
					introduced = ""
				}
			}
			if introduced != "" {
				adv.Affected = append(adv.Affected, model.AffectedRange{Introduced: introduced})
				rangeAdded = true
			}
		}
		if len(aff.Versions) > 0 {
			adv.Affected = append(adv.Affected, model.AffectedRange{Versions: append([]string{}, aff.Versions...)})
			rangeAdded = true
		}
		if adv.Severity == "" {
			if sev := severityFromMap(aff.DatabaseSpecific); sev != "" {
				adv.Severity = sev
			}
		}
		_ = rangeAdded
		_ = lastAff
	}
	if adv.Severity == "" {
		adv.Severity = severityFromMap(v.DatabaseSpecific)
	}
	if adv.Severity == "" {
		adv.Severity = severityFromCVSS(v.Severity)
	}
	if adv.Severity == "" {
		adv.Severity = model.SeverityMedium
	}
	if len(allFixed) > 0 {
		best := allFixed[0]
		for _, f := range allFixed[1:] {
			if CompareVersions(f, best) > 0 {
				best = f
			}
		}
		adv.FixedVersion = best
	}
	lowerSummary := strings.ToLower(v.Summary + " " + v.Details)
	adv.Malicious = strings.HasPrefix(v.ID, "MAL-") ||
		boolFromMap(v.DatabaseSpecific, "malicious") ||
		boolFromMap(v.DatabaseSpecific, "malicious_package") ||
		strings.Contains(lowerSummary, "malicious package")
	if len(v.DatabaseSpecific) > 0 && v.DatabaseSpecific["malicious"] != nil {
		if b, ok := v.DatabaseSpecific["malicious"].(bool); ok && b {
			adv.Malicious = true
		}
	}
	raw, _ := json.Marshal(v)
	adv.Raw = string(raw)
	return adv
}

func severityFromMap(m map[string]any) string {
	if m == nil {
		return ""
	}
	if v, ok := m["severity"]; ok {
		if s, ok := v.(string); ok {
			return normalizeSeverity(s)
		}
	}
	if v, ok := m["cvss_severity"]; ok {
		if s, ok := v.(string); ok {
			return normalizeSeverity(s)
		}
	}
	return ""
}

func boolFromMap(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	v, ok := m[key]
	if !ok {
		return false
	}
	b, _ := v.(bool)
	return b
}

func severityFromCVSS(list []osvSeverity) string {
	best := ""
	bestScore := -1.0
	for _, s := range list {
		if f, err := strconv.ParseFloat(s.Score, 64); err == nil {
			if f > bestScore {
				bestScore = f
			}
		}
	}
	if bestScore < 0 {
		return ""
	}
	switch {
	case bestScore >= 9.0:
		best = model.SeverityCritical
	case bestScore >= 7.0:
		best = model.SeverityHigh
	case bestScore >= 4.0:
		best = model.SeverityMedium
	default:
		best = model.SeverityLow
	}
	return best
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "blocker", "severe":
		return model.SeverityCritical
	case "high", "important":
		return model.SeverityHigh
	case "medium", "moderate":
		return model.SeverityMedium
	case "low", "minor":
		return model.SeverityLow
	case "info", "informational", "none":
		return model.SeverityInfo
	}
	return ""
}

// NVDClient queries the NVD API v2 for CVE enrichment.
type NVDClient struct {
	BaseURL string
	APIKey  string
	Client  HTTPClient
}

func (c *NVDClient) base() string {
	if c.BaseURL != "" {
		return c.BaseURL
	}
	return DefaultNVDBaseURL
}

func (c *NVDClient) http() HTTPClient {
	if c.Client != nil {
		return c.Client
	}
	return defaultHTTPClient()
}

type nvdResponse struct {
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			LastModified string `json:"lastModified"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				V31 []nvdMetric `json:"cvssMetricV31"`
				V30 []nvdMetric `json:"cvssMetricV30"`
				V2  []nvdMetric `json:"cvssMetricV2"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdMetric struct {
	CVSSData struct {
		BaseSeverity string  `json:"baseSeverity"`
		BaseScore    float64 `json:"baseScore"`
	} `json:"cvssData"`
}

func (c *NVDClient) get(ctx context.Context, query url.Values) (*nvdResponse, error) {
	u := c.base()
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if c.APIKey != "" {
		req.Header.Set("apiKey", c.APIKey)
	}
	req.Header.Set("User-Agent", "vulnera/1.0")
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("nvd http %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var out nvdResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *NVDClient) GetCVE(ctx context.Context, id string) (*model.Advisory, error) {
	q := url.Values{}
	q.Set("cveId", id)
	resp, err := c.get(ctx, q)
	if err != nil {
		return nil, err
	}
	if len(resp.Vulnerabilities) == 0 {
		return nil, fmt.Errorf("cve %s not found", id)
	}
	advs := convertNVDResponse(resp)
	if len(advs) == 0 {
		return nil, fmt.Errorf("cve %s could not be parsed", id)
	}
	return &advs[0], nil
}

func (c *NVDClient) Recent(ctx context.Context, days, limit int) ([]model.Advisory, error) {
	if days <= 0 {
		days = 7
	}
	if limit <= 0 {
		limit = 20
	}
	now := time.Now().UTC()
	q := url.Values{}
	q.Set("lastModStartDate", now.AddDate(0, 0, -days).Format("2006-01-02T15:04:05.000Z"))
	q.Set("lastModEndDate", now.Format("2006-01-02T15:04:05.000Z"))
	q.Set("resultsPerPage", strconv.Itoa(limit))
	resp, err := c.get(ctx, q)
	if err != nil {
		return nil, err
	}
	return convertNVDResponse(resp), nil
}

func convertNVDResponse(resp *nvdResponse) []model.Advisory {
	var out []model.Advisory
	for _, v := range resp.Vulnerabilities {
		cve := v.CVE
		if cve.ID == "" {
			continue
		}
		desc := ""
		for _, d := range cve.Descriptions {
			if strings.EqualFold(d.Lang, "en") {
				desc = d.Value
				break
			}
		}
		if desc == "" && len(cve.Descriptions) > 0 {
			desc = cve.Descriptions[0].Value
		}
		sev := ""
		score := -1.0
		addMetric := func(ms []nvdMetric) {
			for _, m := range ms {
				if s := normalizeSeverity(m.CVSSData.BaseSeverity); s != "" && sev == "" {
					sev = s
				}
				if m.CVSSData.BaseScore > score {
					score = m.CVSSData.BaseScore
				}
			}
		}
		addMetric(cve.Metrics.V31)
		addMetric(cve.Metrics.V30)
		addMetric(cve.Metrics.V2)
		if sev == "" && score >= 0 {
			switch {
			case score >= 9:
				sev = model.SeverityCritical
			case score >= 7:
				sev = model.SeverityHigh
			case score >= 4:
				sev = model.SeverityMedium
			default:
				sev = model.SeverityLow
			}
		}
		if sev == "" {
			sev = model.SeverityMedium
		}
		raw, _ := json.Marshal(v)
		out = append(out, model.Advisory{
			ID: cve.ID, Summary: truncate(desc, 300), Details: desc, Severity: sev,
			Published: cve.Published, Modified: cve.LastModified, Source: "nvd", Raw: string(raw),
		})
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// KEVClient fetches the CISA Known Exploited Vulnerabilities catalog.
type KEVClient struct {
	URL    string
	Client HTTPClient
}

func (c *KEVClient) url() string {
	if c.URL != "" {
		return c.URL
	}
	return DefaultKEVURL
}

func (c *KEVClient) http() HTTPClient {
	if c.Client != nil {
		return c.Client
	}
	return defaultHTTPClient()
}

func (c *KEVClient) Fetch(ctx context.Context) ([]model.KEVEntry, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vulnera/1.0")
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("kev http %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var raw struct {
		Vulnerabilities []struct {
			CVEID             string `json:"cveID"`
			VendorProject     string `json:"vendorProject"`
			Product           string `json:"product"`
			VulnerabilityName string `json:"vulnerabilityName"`
			DateAdded         string `json:"dateAdded"`
			RequiredAction    string `json:"requiredAction"`
			DueDate           string `json:"dueDate"`
			KnownRansomware   string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	now := model.Now().UTC().Format(time.RFC3339)
	out := make([]model.KEVEntry, 0, len(raw.Vulnerabilities))
	for _, v := range raw.Vulnerabilities {
		if v.CVEID == "" {
			continue
		}
		out = append(out, model.KEVEntry{
			CVEID: v.CVEID, Vendor: v.VendorProject, Product: v.Product, Name: v.VulnerabilityName,
			DateAdded: v.DateAdded, RequiredAction: v.RequiredAction, DueDate: v.DueDate,
			KnownRansomware: v.KnownRansomware, FetchedAt: now,
		})
	}
	return out, nil
}

type SyncOptions struct {
	OSVBaseURL string
	NVDBaseURL string
	KEVURL     string
	APIKey     string
	Client     HTTPClient
	NVDDays    int
	NVDLimit   int
	SkipNVD    bool
}

// SyncIntel refreshes cached threat intelligence. OSV is queried per package
// on demand, KEV and recent NVD CVEs are bulk refreshed here.
func SyncIntel(ctx context.Context, st *store.Store, opts SyncOptions) (map[string]int, map[string]string) {
	counts := map[string]int{}
	errs := map[string]string{}
	client := opts.Client
	if client == nil {
		client = defaultHTTPClient()
	}
	kev := &KEVClient{URL: opts.KEVURL, Client: client}
	if entries, err := kev.Fetch(ctx); err != nil {
		errs["kev"] = err.Error()
		if st != nil {
			_ = st.RecordIntelSync("kev", 0, err.Error())
		}
	} else {
		count := 0
		for i := range entries {
			if st != nil {
				if err := st.UpsertKEV(&entries[i]); err == nil {
					count++
				}
			} else {
				count++
			}
		}
		counts["kev"] = count
		if st != nil {
			_ = st.RecordIntelSync("kev", count, "")
		}
	}
	if !opts.SkipNVD {
		nvd := &NVDClient{BaseURL: opts.NVDBaseURL, APIKey: opts.APIKey, Client: client}
		advs, err := nvd.Recent(ctx, opts.NVDDays, opts.NVDLimit)
		if err != nil {
			errs["nvd"] = err.Error()
			if st != nil {
				_ = st.RecordIntelSync("nvd", 0, err.Error())
			}
		} else {
			count := 0
			for i := range advs {
				if st != nil {
					if err := st.UpsertAdvisory(&advs[i]); err == nil {
						count++
					}
				} else {
					count++
				}
			}
			counts["nvd"] = count
			if st != nil {
				_ = st.RecordIntelSync("nvd", count, "")
			}
		}
	}
	return counts, errs
}

// LoadOfflineIntel loads advisory fixtures from a file or conventional fixture
// paths. Supported formats are an OSV array, {"vulns": [...]}, or
// {"advisories": [...]}.
func LoadOfflineIntel(path string) ([]model.Advisory, error) {
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	candidates := []string{path}
	if info.IsDir() {
		candidates = []string{
			filepath.Join(path, "offline_intel.json"),
			filepath.Join(path, "offline-intel.json"),
			filepath.Join(path, "intel", "osv.json"),
			filepath.Join(path, "intel", "advisories.json"),
		}
	}
	for _, c := range candidates {
		data, err := os.ReadFile(c)
		if err != nil {
			continue
		}
		return parseOfflineIntel(data)
	}
	return nil, nil
}

func parseOfflineIntel(data []byte) ([]model.Advisory, error) {
	trim := bytes.TrimSpace(data)
	if len(trim) == 0 {
		return nil, nil
	}
	var advs []model.Advisory
	if trim[0] == '[' {
		var vulns []osvVuln
		if err := json.Unmarshal(trim, &vulns); err != nil {
			return nil, err
		}
		for i := range vulns {
			if a := convertOSVVuln(&vulns[i]); a != nil {
				a.Source = "offline"
				a.FetchedAt = model.Now().UTC().Format(time.RFC3339)
				advs = append(advs, *a)
			}
		}
		return advs, nil
	}
	var wrapper struct {
		Vulns      []osvVuln        `json:"vulns"`
		Advisories []model.Advisory `json:"advisories"`
	}
	if err := json.Unmarshal(trim, &wrapper); err != nil {
		return nil, err
	}
	for i := range wrapper.Vulns {
		if a := convertOSVVuln(&wrapper.Vulns[i]); a != nil {
			a.Source = "offline"
			a.FetchedAt = model.Now().UTC().Format(time.RFC3339)
			advs = append(advs, *a)
		}
	}
	for i := range wrapper.Advisories {
		a := wrapper.Advisories[i]
		if a.Source == "" {
			a.Source = "offline"
		}
		if a.FetchedAt == "" {
			a.FetchedAt = model.Now().UTC().Format(time.RFC3339)
		}
		advs = append(advs, a)
	}
	return advs, nil
}

// CompareVersions compares two version strings. It understands numeric
// segments, leading v prefixes, and basic semver prerelease ordering.
func CompareVersions(a, b string) int {
	a = normalizeVersion(a)
	b = normalizeVersion(b)
	if a == b {
		return 0
	}
	aCore, aPre := splitPrerelease(a)
	bCore, bPre := splitPrerelease(b)
	as := splitVersionSegments(aCore)
	bs := splitVersionSegments(bCore)
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		av, bv := "0", "0"
		if i < len(as) {
			av = as[i]
		}
		if i < len(bs) {
			bv = bs[i]
		}
		if av == bv {
			continue
		}
		ai, aerr := strconv.Atoi(av)
		bi, berr := strconv.Atoi(bv)
		if aerr == nil && berr == nil {
			if ai < bi {
				return -1
			}
			return 1
		}
		if aerr == nil && berr != nil {
			return -1
		}
		if aerr != nil && berr == nil {
			return 1
		}
		if av < bv {
			return -1
		}
		return 1
	}
	if aPre == bPre {
		return 0
	}
	if aPre == "" {
		return 1
	}
	if bPre == "" {
		return -1
	}
	ap := strings.FieldsFunc(aPre, func(r rune) bool { return r == '.' || r == '-' })
	bp := strings.FieldsFunc(bPre, func(r rune) bool { return r == '.' || r == '-' })
	for i := 0; i < len(ap) && i < len(bp); i++ {
		if ap[i] == bp[i] {
			continue
		}
		ai, aerr := strconv.Atoi(ap[i])
		bi, berr := strconv.Atoi(bp[i])
		if aerr == nil && berr == nil {
			if ai < bi {
				return -1
			}
			return 1
		}
		if aerr == nil && berr != nil {
			return -1
		}
		if aerr != nil && berr == nil {
			return 1
		}
		if ap[i] < bp[i] {
			return -1
		}
		return 1
	}
	if len(ap) < len(bp) {
		return -1
	}
	if len(ap) > len(bp) {
		return 1
	}
	return 0
}

func normalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	if idx := strings.Index(v, "+"); idx >= 0 {
		v = v[:idx]
	}
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
	return v
}

func splitPrerelease(v string) (string, string) {
	if idx := strings.Index(v, "-"); idx >= 0 {
		return v[:idx], v[idx+1:]
	}
	return v, ""
}

func splitVersionSegments(core string) []string {
	core = strings.ReplaceAll(core, "_", ".")
	parts := strings.Split(core, ".")
	var out []string
	for _, p := range parts {
		if p == "" {
			continue
		}
		// Split numeric prefix from text suffix like 3RELEASE.
		out = append(out, p)
	}
	if len(out) == 0 {
		return []string{"0"}
	}
	return out
}

// VersionAffected returns true when version falls in any affected range of adv.
func VersionAffected(adv *model.Advisory, version string) bool {
	if adv == nil || len(adv.Affected) == 0 {
		return false
	}
	for _, ar := range adv.Affected {
		if len(ar.Versions) > 0 {
			for _, v := range ar.Versions {
				if CompareVersions(v, version) == 0 {
					return true
				}
			}
			continue
		}
		if ar.Introduced == "" && ar.Fixed == "" && ar.LastAffected == "" {
			continue
		}
		lowerOK := ar.Introduced == "" || ar.Introduced == "0" || CompareVersions(version, ar.Introduced) >= 0
		if !lowerOK {
			continue
		}
		if ar.Fixed != "" {
			if CompareVersions(version, ar.Fixed) < 0 {
				return true
			}
			continue
		}
		if ar.LastAffected != "" {
			if CompareVersions(version, ar.LastAffected) <= 0 {
				return true
			}
			continue
		}
		return true
	}
	return false
}

// AffectedRangeLabel formats the affected ranges that include version.
func AffectedRangeLabel(adv *model.Advisory, version string) string {
	var parts []string
	for _, ar := range adv.Affected {
		if len(ar.Versions) > 0 {
			matched := false
			for _, v := range ar.Versions {
				if CompareVersions(v, version) == 0 {
					matched = true
					break
				}
			}
			if matched {
				parts = append(parts, "= "+version)
			}
			continue
		}
		if ar.Fixed != "" {
			parts = append(parts, "< "+ar.Fixed)
		} else if ar.LastAffected != "" {
			parts = append(parts, "<= "+ar.LastAffected)
		} else if ar.Introduced != "" && ar.Introduced != "0" {
			parts = append(parts, ">= "+ar.Introduced)
		} else {
			parts = append(parts, "all versions")
		}
	}
	sort.Strings(parts)
	return strings.Join(uniqueStrings(parts), ", ")
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
