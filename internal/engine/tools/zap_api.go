package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"vulnera/internal/model"
)

// zapBaseURL returns the ZAP daemon base URL. ZAP is not bundled in the Docker
// image; point ZAP_API_URL at a running ZAP daemon (default local port 8090).
func zapBaseURL() string {
	base := strings.TrimSpace(os.Getenv("ZAP_API_URL"))
	if base == "" {
		base = "http://127.0.0.1:8090"
	}
	return strings.TrimRight(base, "/")
}

func zapAPIKey() string { return strings.TrimSpace(os.Getenv("ZAP_API_KEY")) }

// ZapBaseURL returns the configured ZAP daemon URL (for status displays).
func ZapBaseURL() string { return zapBaseURL() }

// ZapReachable reports whether a ZAP daemon answers its version API.
func ZapReachable() bool {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(zapBaseURL() + "/JSON/core/view/version/")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200
}

func zapCall(ctx context.Context, client *http.Client, path string, params url.Values) ([]byte, error) {
	if zapAPIKey() != "" {
		params.Set("apikey", zapAPIKey())
	}
	u := zapBaseURL() + path
	if len(params) > 0 {
		u += "?" + params.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vulnera-zap/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ZAP API %s returned HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body[:min(len(body), 200)])))
	}
	return body, nil
}

// RunZapAPI runs a safe ZAP daemon session (spider plus passive scan, and an
// active scan only when ZAP_ACTIVE_SCAN=1) and converts its alerts to findings.
func RunZapAPI(ctx context.Context, target string, opts Options) ([]model.Finding, []string) {
	target = strings.TrimSpace(target)
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		return nil, nil
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	if !ZapReachable() {
		return nil, []string{fmt.Sprintf("tool zap: daemon not reachable at %s (start ZAP with: zaproxy -daemon -host 127.0.0.1 -port 8090 -config api.disablekey=true, or set ZAP_API_URL and ZAP_API_KEY)", zapBaseURL())}
	}
	var warnings []string
	// 1. Spider
	if body, err := zapCall(ctx, client, "/JSON/spider/action/scan/", url.Values{"url": {target}, "maxChildren": {"30"}, "recurse": {"true"}}); err != nil {
		warnings = append(warnings, "zap spider: "+err.Error())
	} else {
		var start struct {
			Scan string `json:"scan"`
		}
		_ = json.Unmarshal(body, &start)
		if start.Scan != "" {
			warnings = append(warnings, waitZapScan(ctx, client, "/JSON/spider/view/status/", "scanId", start.Scan, minDuration(timeout/2, 45*time.Second))...)
		}
	}
	// 2. Wait for passive scan queue to drain.
	deadline := time.Now().Add(minDuration(timeout/2, 30*time.Second))
	for time.Now().Before(deadline) && ctx.Err() == nil {
		body, err := zapCall(ctx, client, "/JSON/pscan/view/recordsToScan/", nil)
		if err != nil {
			warnings = append(warnings, "zap passive scan: "+err.Error())
			break
		}
		var out struct {
			Records string `json:"recordsToScan"`
		}
		_ = json.Unmarshal(body, &out)
		n, _ := strconv.Atoi(strings.TrimSpace(out.Records))
		if n <= 0 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	// 3. Optional active scan.
	if strings.EqualFold(os.Getenv("ZAP_ACTIVE_SCAN"), "1") || strings.EqualFold(os.Getenv("ZAP_ACTIVE_SCAN"), "true") {
		if body, err := zapCall(ctx, client, "/JSON/ascan/action/scan/", url.Values{"url": {target}, "recurse": {"true"}}); err != nil {
			warnings = append(warnings, "zap active scan: "+err.Error())
		} else {
			var start struct {
				Scan string `json:"scan"`
			}
			_ = json.Unmarshal(body, &start)
			if start.Scan != "" {
				warnings = append(warnings, waitZapScan(ctx, client, "/JSON/ascan/view/status/", "scanId", start.Scan, timeout/2)...)
			}
		}
	}
	// 4. Fetch alerts for the target.
	body, err := zapCall(ctx, client, "/JSON/core/view/alerts/", url.Values{"baseurl": {target}, "start": {"0"}, "count": {"1000"}})
	if err != nil {
		return nil, append(warnings, "zap alerts: "+err.Error())
	}
	var wrapper struct {
		Alerts []map[string]any `json:"alerts"`
	}
	if err := json.Unmarshal(body, &wrapper); err != nil {
		return nil, append(warnings, "zap alerts: invalid response")
	}
	if len(wrapper.Alerts) == 0 {
		return nil, warnings
	}
	findings, parseWarnings := parseZAP(body, target)
	// Mark provenance and keep solution text when ZAP supplied it.
	for i := range findings {
		findings[i].Engine = model.EngineTool
		findings[i].Metadata["tool"] = "zap"
		findings[i].Metadata["url"] = target
		findings[i].Metadata["deterministic"] = false
		if findings[i].Status == "" {
			findings[i].Status = model.StatusPotential
		}
	}
	return findings, append(warnings, parseWarnings...)
}

func waitZapScan(ctx context.Context, client *http.Client, statusPath, param, scanID string, maxWait time.Duration) []string {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return nil
		}
		body, err := zapCall(ctx, client, statusPath, url.Values{param: {scanID}})
		if err != nil {
			return []string{"zap scan status: " + err.Error()}
		}
		var out struct {
			Status string `json:"status"`
		}
		_ = json.Unmarshal(body, &out)
		if n, _ := strconv.Atoi(strings.TrimSpace(out.Status)); n >= 100 {
			return nil
		}
		time.Sleep(700 * time.Millisecond)
	}
	return []string{"zap scan did not finish within the time budget; using alerts collected so far"}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
