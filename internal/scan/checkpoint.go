package scan

import (
	"encoding/json"
	"strings"

	"vulnera/internal/aireview"
	"vulnera/internal/model"
	"vulnera/internal/store"
)

// scanCheckpoint is saved after each major scan stage so an interrupted scan
// can continue from the last finished stage instead of redoing AI calls.
type scanCheckpoint struct {
	Stage            string               `json:"stage"` // verified, investigate, triage, ai
	Types            []string             `json:"types,omitempty"`
	Path             string               `json:"path,omitempty"`
	Target           string               `json:"target,omitempty"`
	Findings         []model.Finding      `json:"findings,omitempty"`
	Warnings         []string             `json:"warnings,omitempty"`
	RunNames         []string             `json:"run_names,omitempty"`
	Skipped          []string             `json:"skipped,omitempty"`
	ToolIntegrations []string             `json:"tool_integrations,omitempty"`
	FilesScanned     int                  `json:"files_scanned,omitempty"`
	LinesScanned     int                  `json:"lines_scanned,omitempty"`
	BaselineFixed    []model.Finding      `json:"baseline_fixed,omitempty"`
	Investigation    *model.Investigation `json:"investigation,omitempty"`
	AllowAuto        bool                 `json:"allow_auto,omitempty"`
	AI               *aireview.Checkpoint `json:"ai,omitempty"`
	Bench            *aireview.Checkpoint `json:"bench,omitempty"`
}

func loadScanCheckpoint(st *store.Store, scanID string, types []string, path, target string) *scanCheckpoint {
	if st == nil || scanID == "" {
		return nil
	}
	raw, err := st.GetScanCheckpoint(scanID)
	if err != nil || strings.TrimSpace(raw) == "" {
		return nil
	}
	var cp scanCheckpoint
	if err := json.Unmarshal([]byte(raw), &cp); err != nil || cp.Stage == "" {
		return nil
	}
	if strings.Join(cp.Types, ",") != strings.Join(types, ",") || cp.Path != path || cp.Target != target {
		return nil
	}
	return &cp
}

func writeScanCheckpoint(st *store.Store, scanID string, cp *scanCheckpoint) {
	if st == nil || scanID == "" || cp == nil {
		return
	}
	if data, err := json.Marshal(cp); err == nil {
		_ = st.SaveScanCheckpoint(scanID, string(data))
	}
}
