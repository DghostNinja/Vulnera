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
	"strings"
	"time"

	"vulnera/internal/model"
)

type uploadProject struct {
	Name    string `json:"name"`
	RepoURL string `json:"repo_url,omitempty"`
	Branch  string `json:"branch,omitempty"`
}

type uploadScan struct {
	ID         string         `json:"id,omitempty"`
	Types      []string       `json:"types,omitempty"`
	StartedAt  *time.Time     `json:"started_at,omitempty"`
	FinishedAt *time.Time     `json:"finished_at,omitempty"`
	DurationMS int64          `json:"duration_ms"`
	Summary    *model.Summary `json:"summary,omitempty"`
}

type uploadPayload struct {
	Project  uploadProject   `json:"project"`
	Scan     uploadScan      `json:"scan"`
	Findings []model.Finding `json:"findings"`
}

type uploadResponse struct {
	ScanID    string `json:"scan_id"`
	ProjectID string `json:"project_id"`
	Findings  int    `json:"findings"`
	New       int    `json:"new"`
	Existing  int    `json:"existing"`
}

// buildUploadPayload assembles the ingest request from a local scan and its
// findings. projectOverride, when non-empty, replaces the local project name.
func buildUploadPayload(sc *model.Scan, proj *model.Project, findings []model.Finding, projectOverride string) uploadPayload {
	payload := uploadPayload{
		Findings: make([]model.Finding, len(findings)),
	}
	copy(payload.Findings, findings)
	if proj != nil {
		payload.Project.RepoURL = proj.RepoURL
		payload.Project.Branch = proj.SourceRef
	}
	name := strings.TrimSpace(projectOverride)
	if name == "" && proj != nil {
		name = proj.Name
	}
	payload.Project.Name = name
	if sc == nil {
		return payload
	}
	payload.Scan = uploadScan{
		ID:         sc.ID,
		Types:      append([]string(nil), sc.Types...),
		StartedAt:  sc.StartedAt,
		FinishedAt: sc.FinishedAt,
		DurationMS: sc.DurationMS,
		Summary:    sc.Summary,
	}
	return payload
}

func uploadErrorDetail(body []byte) string {
	var wrap struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &wrap) == nil && strings.TrimSpace(wrap.Error) != "" {
		return strings.TrimSpace(wrap.Error)
	}
	msg := strings.TrimSpace(string(body))
	if len(msg) > 240 {
		msg = msg[:240]
	}
	return msg
}

func sendUpload(ctx context.Context, client *http.Client, serverURL, token string, payload uploadPayload) (uploadResponse, error) {
	var res uploadResponse
	base := strings.TrimSpace(serverURL)
	if base == "" {
		return res, errors.New("server URL is required")
	}
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return res, fmt.Errorf("server URL must start with http:// or https://")
	}
	endpoint := strings.TrimRight(base, "/") + "/api/scans/ingest"
	body, err := json.Marshal(payload)
	if err != nil {
		return res, fmt.Errorf("encode upload payload: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return res, fmt.Errorf("build upload request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Vulnera-Request", "1")
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return res, fmt.Errorf("could not reach Vulnera server at %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if readErr != nil {
		return res, fmt.Errorf("read server response: %w", readErr)
	}
	detail := uploadErrorDetail(respBody)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			if detail == "" {
				detail = "authentication required"
			}
			return res, fmt.Errorf("server rejected the API token (401): %s", detail)
		case http.StatusForbidden:
			if detail == "" {
				detail = "permission denied"
			}
			return res, fmt.Errorf("server denied the upload (403): %s", detail)
		case http.StatusBadRequest:
			if detail == "" {
				detail = "invalid payload"
			}
			return res, fmt.Errorf("server rejected the upload payload (400): %s", detail)
		case http.StatusRequestEntityTooLarge:
			if detail == "" {
				detail = "payload exceeds the 64 MiB limit"
			}
			return res, fmt.Errorf("scan payload is too large for the server (413): %s", detail)
		default:
			if detail == "" {
				detail = http.StatusText(resp.StatusCode)
			}
			return res, fmt.Errorf("server returned HTTP %d: %s", resp.StatusCode, detail)
		}
	}
	if err := json.Unmarshal(respBody, &res); err != nil {
		return res, fmt.Errorf("server returned an invalid response: %w", err)
	}
	return res, nil
}

func uploadFail(stderr io.Writer, format string, a ...any) int {
	msg := fmt.Sprintf(format, a...)
	if !strings.HasPrefix(msg, "vulnera:") {
		msg = "vulnera: " + msg
	}
	fmt.Fprintln(stderr, msg)
	return 1
}

func cmdUpload(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	fs.SetOutput(stderr)
	serverURL := fs.String("server", "", "base URL of the self-hosted Vulnera server (required).")
	tokenEnv := fs.String("token-env", "VULNERA_TOKEN", "environment variable holding the API token (never pass tokens as flags).")
	scanID := fs.String("scan", "latest", "scan id or latest.")
	dataDir := fs.String("data-dir", "", "data directory containing vulnera.db.")
	projectName := fs.String("project", "", "project name override on the server (default: scan project name).")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vulnera upload --server https://vulnera.example.com [flags]")
		fs.PrintDefaults()
	}
	positionals, err := parseFlexible(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if len(positionals) > 0 {
		return uploadFail(stderr, "unexpected argument %q", positionals[0])
	}
	if strings.TrimSpace(*serverURL) == "" {
		return uploadFail(stderr, "--server is required")
	}
	envName := strings.TrimSpace(*tokenEnv)
	if envName == "" {
		return uploadFail(stderr, "--token-env must name an environment variable")
	}
	token := strings.TrimSpace(os.Getenv(envName))
	if token == "" {
		return uploadFail(stderr, "environment variable %s is empty", envName)
	}
	st, err := openStore(*dataDir)
	if err != nil {
		return uploadFail(stderr, "open store: %v", err)
	}
	defer st.Close()
	sc, err := resolveScan(st, *scanID)
	if err != nil {
		return uploadFail(stderr, "%v", err)
	}
	findings, err := st.ScanFindings(sc.ID)
	if err != nil {
		return uploadFail(stderr, "load scan findings: %v", err)
	}
	var proj *model.Project
	if sc.ProjectID != "" {
		if p, perr := st.GetProject(sc.ProjectID); perr == nil {
			proj = p
		}
	}
	name := strings.TrimSpace(*projectName)
	if name == "" && proj != nil {
		name = proj.Name
	}
	if name == "" {
		return uploadFail(stderr, "could not determine project name for scan; pass --project")
	}
	payload := buildUploadPayload(sc, proj, findings, name)
	client := &http.Client{Timeout: 60 * time.Second}
	res, err := sendUpload(context.Background(), client, *serverURL, token, payload)
	if err != nil {
		return uploadFail(stderr, "%v", err)
	}
	fmt.Fprintf(stdout, "uploaded scan %s (%d findings: %d new, %d existing)\n", res.ScanID, res.Findings, res.New, res.Existing)
	return 0
}
