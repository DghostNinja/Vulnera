package model

// CVE exposure types shared by the dashboard API and reports.

type CVEInfo struct {
	CVE          string       `json:"cve"`
	Aliases      []string     `json:"aliases,omitempty"`
	Title        string       `json:"title,omitempty"`
	Type         string       `json:"type,omitempty"`
	Severity     string       `json:"severity"`
	KEV          bool         `json:"kev,omitempty"`
	Exploited    bool         `json:"exploited,omitempty"`
	Ransomware   bool         `json:"ransomware,omitempty"`
	Sources      []string     `json:"sources,omitempty"`
	Packages     []CVEPackage `json:"packages,omitempty"`
	Projects     []CVEProject `json:"projects,omitempty"`
	ProjectCount int          `json:"project_count,omitempty"`
	FixedVersion string       `json:"fixed_version,omitempty"`
	Remediation  string       `json:"remediation,omitempty"`
	Published    string       `json:"published,omitempty"`
	FindingID    string       `json:"finding_id,omitempty"`
	FindingCount int          `json:"finding_count,omitempty"`
}

type CVEPackage struct {
	Ecosystem    string `json:"ecosystem,omitempty"`
	Name         string `json:"name,omitempty"`
	Version      string `json:"version,omitempty"`
	FixedVersion string `json:"fixed_version,omitempty"`
}

type CVEProject struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type CVETotals struct {
	Unique    int `json:"unique"`
	Findings  int `json:"findings"`
	Critical  int `json:"critical"`
	High      int `json:"high"`
	Medium    int `json:"medium"`
	Low       int `json:"low"`
	KEV       int `json:"kev"`
	Exploited int `json:"exploited"`
	Projects  int `json:"projects"`
}

type CVEProjectStat struct {
	ProjectID   string `json:"project_id"`
	ProjectName string `json:"project_name"`
	CVEs        int    `json:"cves"`
	Critical    int    `json:"critical"`
	High        int    `json:"high"`
	Medium      int    `json:"medium"`
	Low         int    `json:"low"`
	KEV         int    `json:"kev"`
	Exploited   int    `json:"exploited"`
	Findings    int    `json:"findings"`
	TopCVE      string `json:"top_cve,omitempty"`
}

type CVESourceCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type CVEExposure struct {
	Totals    CVETotals        `json:"totals"`
	ByProject []CVEProjectStat `json:"by_project"`
	Items     []CVEInfo        `json:"items"`
	Sources   []CVESourceCount `json:"sources"`
}
