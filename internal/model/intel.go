package model

// Advisory is a cached vulnerability advisory (OSV/NVD/GitHub) keyed by ID.
type Advisory struct {
	ID               string          `json:"id"`
	Ecosystem        string          `json:"ecosystem,omitempty"`
	Package          string          `json:"package,omitempty"`
	Aliases          []string        `json:"aliases,omitempty"`
	Summary          string          `json:"summary,omitempty"`
	Details          string          `json:"details,omitempty"`
	Severity         string          `json:"severity,omitempty"`
	Affected         []AffectedRange `json:"affected,omitempty"`
	FixedVersion     string          `json:"fixed_version,omitempty"`
	Published        string          `json:"published,omitempty"`
	Modified         string          `json:"modified,omitempty"`
	Source           string          `json:"source,omitempty"` // osv, nvd, offline
	Malicious        bool            `json:"malicious,omitempty"`
	DatabaseSpecific map[string]any  `json:"database_specific,omitempty"`
	Raw              string          `json:"-"`
	FetchedAt        string          `json:"fetched_at,omitempty"`
}

type AffectedRange struct {
	Introduced   string   `json:"introduced,omitempty"`
	Fixed        string   `json:"fixed,omitempty"`
	LastAffected string   `json:"last_affected,omitempty"`
	Versions     []string `json:"versions,omitempty"`
}

type KEVEntry struct {
	CVEID           string `json:"cve_id"`
	Vendor          string `json:"vendor,omitempty"`
	Product         string `json:"product,omitempty"`
	Name            string `json:"name,omitempty"`
	DateAdded       string `json:"date_added,omitempty"`
	RequiredAction  string `json:"required_action,omitempty"`
	DueDate         string `json:"due_date,omitempty"`
	KnownRansomware string `json:"known_ransomware,omitempty"`
	FetchedAt       string `json:"fetched_at,omitempty"`
}

type IntelSyncState struct {
	Source    string `json:"source"`
	LastSync  string `json:"last_sync,omitempty"`
	LastError string `json:"last_error,omitempty"`
	Items     int    `json:"items"`
}
