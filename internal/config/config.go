package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	AppName    = "vulnera"
	AppVersion = "1.0.0"
)

type ServerConfig struct {
	Addr              string `yaml:"addr" json:"addr"`
	DataDir           string `yaml:"data_dir" json:"data_dir"`
	SessionTTLHours   int    `yaml:"session_ttl_hours" json:"session_ttl_hours"`
	RateLimitPerMin   int    `yaml:"rate_limit_per_min" json:"rate_limit_per_min"`
	AllowRegistration bool   `yaml:"allow_registration" json:"allow_registration"`
}

type AIProviderConfig struct {
	Type            string  `yaml:"type" json:"type"` // ollama, openai_compatible, external_openai, external_anthropic
	BaseURL         string  `yaml:"base_url" json:"base_url"`
	Model           string  `yaml:"model" json:"model"`
	FastModel       string  `yaml:"fast_model" json:"fast_model"`
	APIKeyEnv       string  `yaml:"api_key_env" json:"api_key_env"`
	External        bool    `yaml:"external" json:"external"`
	MaxContext      int     `yaml:"max_context" json:"max_context"`
	TimeoutSec      int     `yaml:"timeout_sec" json:"timeout_sec"`
	InputCostPer1M  float64 `yaml:"input_cost_per_1m" json:"input_cost_per_1m"`
	OutputCostPer1M float64 `yaml:"output_cost_per_1m" json:"output_cost_per_1m"`
	// Headers are optional extra HTTP headers sent with provider requests
	// (for example OpenCode Go requires x-opencode-session).
	Headers map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
}

type AIConfig struct {
	// External providers are disabled by default. Both flags must be true for
	// any provider marked external to be used.
	ExternalProvidersEnabled bool                        `yaml:"external_providers_enabled" json:"external_providers_enabled"`
	DataSharingApproved      bool                        `yaml:"data_sharing_approved" json:"data_sharing_approved"`
	DefaultProvider          string                      `yaml:"default_provider" json:"default_provider"`
	Routing                  map[string]string           `yaml:"routing" json:"routing"` // task -> provider name
	Providers                map[string]AIProviderConfig `yaml:"providers" json:"providers"`
	MaxTokens                int                         `yaml:"max_tokens" json:"max_tokens"`
	TimeoutSec               int                         `yaml:"timeout_sec" json:"timeout_sec"`
	AuditEnabled             bool                        `yaml:"audit_enabled" json:"audit_enabled"`
	MonthlyBudgetUSD         float64                     `yaml:"monthly_budget_usd" json:"monthly_budget_usd"`
}

type ScanDefaults struct {
	Concurrency  int            `yaml:"concurrency" json:"concurrency"`
	MaxFileBytes int64          `yaml:"max_file_bytes" json:"max_file_bytes"`
	Excludes     []string       `yaml:"excludes" json:"excludes"`
	Intensity    string         `yaml:"intensity" json:"intensity"`
	MaxRequests  int            `yaml:"max_requests" json:"max_requests"`
	TimeoutSec   int            `yaml:"timeout_sec"`
	SLADays      map[string]int `yaml:"sla_days,omitempty" json:"sla_days,omitempty"`
	FailOn       string         `yaml:"fail_on" json:"fail_on"`
	UseTools     bool           `yaml:"use_tools" json:"use_tools"`
}

type BenchmarkConfig struct {
	Dir        string  `yaml:"dir" json:"dir"`
	BaselineID string  `yaml:"baseline_id" json:"baseline_id"`
	MinRecall  float64 `yaml:"min_recall" json:"min_recall"`
	MaxF1Drop  float64 `yaml:"max_f1_drop" json:"max_f1_drop"`
}

type Config struct {
	Server    ServerConfig      `yaml:"server" json:"server"`
	AI        AIConfig          `yaml:"ai" json:"ai"`
	Scan      ScanDefaults      `yaml:"scan" json:"scan"`
	Benchmark BenchmarkConfig   `yaml:"benchmark" json:"benchmark"`
	Branding  map[string]string `yaml:"branding,omitempty" json:"branding,omitempty"`

	LoadedFrom string `yaml:"-" json:"-"`
}

func Default() *Config {
	home, _ := os.UserHomeDir()
	dataDir := filepath.Join(home, ".vulnera")
	if env := os.Getenv("VULNERA_DATA_DIR"); env != "" {
		dataDir = env
	}
	return &Config{
		Server: ServerConfig{
			Addr:            "127.0.0.1:8080",
			DataDir:         dataDir,
			SessionTTLHours: 24 * 7,
			RateLimitPerMin: 240,
		},
		AI: AIConfig{
			ExternalProvidersEnabled: false,
			DataSharingApproved:      false,
			DefaultProvider:          "ollama",
			MaxTokens:                2048,
			TimeoutSec:               120,
			AuditEnabled:             true,
			Routing: map[string]string{
				"classify":    "ollama",
				"reasoning":   "ollama",
				"remediation": "ollama",
				"report":      "ollama",
			},
			Providers: map[string]AIProviderConfig{
				"ollama": {
					Type:       "ollama",
					BaseURL:    "http://127.0.0.1:11434",
					Model:      "qwen2.5-coder:7b",
					FastModel:  "qwen2.5-coder:1.5b",
					MaxContext: 16384,
					TimeoutSec: 120,
				},
				"local-openai": {
					Type:       "openai_compatible",
					BaseURL:    "http://127.0.0.1:8000/v1",
					Model:      "local-model",
					MaxContext: 16384,
					TimeoutSec: 120,
				},
			},
		},
		Scan: ScanDefaults{
			Concurrency:  8,
			MaxFileBytes: 2 * 1024 * 1024,
			Excludes:     []string{".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__", ".tox", "target", "testdata"},
			Intensity:    "standard",
			MaxRequests:  300,
			TimeoutSec:   300,
			FailOn:       "high",
			UseTools:     false,
		},
		Benchmark: BenchmarkConfig{
			Dir:       "benchmarks",
			MinRecall: 0.0,
			MaxF1Drop: 0.03,
		},
	}
}

// Load reads config from path if non-empty, else searches standard locations:
// VULNERA_CONFIG, ./vulnera.yaml, ~/.vulnera/config.yaml. Missing file is
// fine; defaults apply.
func Load(path string) (*Config, error) {
	cfg := Default()
	candidates := []string{}
	if path != "" {
		candidates = append(candidates, path)
	} else {
		if env := os.Getenv("VULNERA_CONFIG"); env != "" {
			candidates = append(candidates, env)
		}
		candidates = append(candidates, "vulnera.yaml", "vulnera.yml", filepath.Join(cfg.Server.DataDir, "config.yaml"))
	}
	for _, c := range candidates {
		data, err := os.ReadFile(c)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("read config %s: %w", c, err)
		}
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config %s: %w", c, err)
		}
		cfg.LoadedFrom = c
		break
	}
	cfg.normalize()
	return cfg, nil
}

func (c *Config) normalize() {
	d := Default()
	if c.Server.Addr == "" {
		c.Server.Addr = d.Server.Addr
	}
	if c.Server.DataDir == "" {
		c.Server.DataDir = d.Server.DataDir
	}
	if env := os.Getenv("VULNERA_DATA_DIR"); env != "" {
		c.Server.DataDir = env
	}
	if env := strings.TrimSpace(os.Getenv("VULNERA_ADDR")); env != "" {
		c.Server.Addr = env
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("VULNERA_USE_TOOLS"))); v == "1" || v == "true" || v == "yes" {
		c.Scan.UseTools = true
	}
	c.Server.DataDir, _ = expandPath(c.Server.DataDir)
	if c.Server.SessionTTLHours <= 0 {
		c.Server.SessionTTLHours = d.Server.SessionTTLHours
	}
	if c.Server.RateLimitPerMin <= 0 {
		c.Server.RateLimitPerMin = d.Server.RateLimitPerMin
	}
	if c.AI.MaxTokens <= 0 {
		c.AI.MaxTokens = d.AI.MaxTokens
	}
	if c.AI.TimeoutSec <= 0 {
		c.AI.TimeoutSec = d.AI.TimeoutSec
	}
	if c.AI.Providers == nil {
		c.AI.Providers = d.AI.Providers
	}
	if c.AI.Routing == nil {
		c.AI.Routing = d.AI.Routing
	}
	if c.Scan.Concurrency <= 0 {
		c.Scan.Concurrency = d.Scan.Concurrency
	}
	if c.Scan.MaxFileBytes <= 0 {
		c.Scan.MaxFileBytes = d.Scan.MaxFileBytes
	}
	if len(c.Scan.Excludes) == 0 {
		c.Scan.Excludes = d.Scan.Excludes
	}
	if c.Scan.Intensity == "" {
		c.Scan.Intensity = d.Scan.Intensity
	}
	if c.Scan.MaxRequests <= 0 {
		c.Scan.MaxRequests = d.Scan.MaxRequests
	}
	if c.Scan.TimeoutSec <= 0 {
		c.Scan.TimeoutSec = d.Scan.TimeoutSec
	}
	if c.Scan.FailOn == "" {
		c.Scan.FailOn = d.Scan.FailOn
	}
	if c.Benchmark.Dir == "" {
		c.Benchmark.Dir = d.Benchmark.Dir
	}
	if c.Benchmark.MaxF1Drop == 0 {
		c.Benchmark.MaxF1Drop = d.Benchmark.MaxF1Drop
	}
}

func expandPath(p string) (string, error) {
	if p == "" {
		return p, nil
	}
	if strings.HasPrefix(p, "~") {
		home, err := os.UserHomeDir()
		if err != nil {
			return p, err
		}
		p = filepath.Join(home, strings.TrimPrefix(p, "~"))
	}
	return filepath.Abs(p)
}

// ExpandPath resolves ~ and relative paths against a base directory.
func ExpandPath(p, base string) string {
	if p == "" {
		return p
	}
	if strings.HasPrefix(p, "~") {
		home, _ := os.UserHomeDir()
		p = filepath.Join(home, strings.TrimPrefix(p, "~"))
	}
	if !filepath.IsAbs(p) && base != "" {
		p = filepath.Join(base, p)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return abs
}

// Save writes the config to path as YAML.
func (c *Config) Save(path string) error {
	if path == "" {
		path = c.LoadedFrom
	}
	if path == "" {
		path = filepath.Join(c.Server.DataDir, "config.yaml")
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// ProviderUsable reports whether a provider may be called given the current
// privacy policy. External providers require BOTH an admin enable flag and a
// data-sharing approval.
func (c *Config) ProviderUsable(name string) bool {
	p, ok := c.AI.Providers[name]
	if !ok {
		return false
	}
	if p.External || p.Type == "external_openai" || p.Type == "external_anthropic" {
		return c.AI.ExternalProvidersEnabled && c.AI.DataSharingApproved
	}
	return true
}

// Redacted renders the config for API responses with secrets removed.
func (c *Config) Redacted() *Config {
	cp := *c
	cp.AI.Providers = map[string]AIProviderConfig{}
	for k, v := range c.AI.Providers {
		v.APIKeyEnv = ""
		cp.AI.Providers[k] = v
	}
	if c.Branding != nil {
		cp.Branding = map[string]string{}
		for k, v := range c.Branding {
			cp.Branding[k] = v
		}
	}
	return &cp
}
