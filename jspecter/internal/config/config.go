// Package config holds JSpecter's full configuration schema. Every CLI flag
// has exactly one corresponding field here, grouped exactly like the help
// output sections. Precedence: built-in defaults < YAML config file < CLI
// flags. The cmd package binds flags directly onto these struct fields, so
// there is a single source of truth for names, defaults and help text.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Version placeholders for env vars referenced in docs.
const (
	EnvURLScanKey  = "URLSCAN_API_KEY"
	EnvOTXKey      = "OTX_API_KEY"
	EnvGitHubToken = "GITHUB_TOKEN"
)

// ---------------------------------------------------------------------------
// Schema. Group struct == help section. Field == one flag.
// ---------------------------------------------------------------------------

// InputConfig — section "Input".
type InputConfig struct {
	Domain           string `yaml:"domain"`        // -d, --domain
	ListFile         string `yaml:"list"`          // -l, --list FILE
	Stdin            bool   `yaml:"stdin"`         // --stdin
	ScopeFile        string `yaml:"scope"`         // --scope FILE
	ExcludeScopeFile string `yaml:"exclude_scope"` // --exclude-scope FILE
	JSListFile       string `yaml:"js_list"`       // --js-list FILE
	LocalDir         string `yaml:"local_dir"`     // --local-dir DIR
}

// ModeConfig — section "Mode".
type ModeConfig struct {
	Mode       string   `yaml:"mode"`        // quick|normal|deep (default normal)
	Tools      []string `yaml:"tools"`       // --tools LIST
	Skip       []string `yaml:"skip"`        // --skip LIST
	NativeOnly bool     `yaml:"native_only"` // --native-only
	Resume     string   `yaml:"resume"`      // --resume SCAN_ID
}

// CollectionConfig — section "Collection".
type CollectionConfig struct {
	NoWayback     bool `yaml:"no_wayback"`
	NoCommonCrawl bool `yaml:"no_commoncrawl"`
	NoOTX         bool `yaml:"no_otx"`
	NoURLScan     bool `yaml:"no_urlscan"`
	Subdomains    bool `yaml:"subdomains"`
	Since         int  `yaml:"since"`    // --since YEAR, 0 = all
	MaxURLs       int  `yaml:"max_urls"` // default 100000
}

// CrawlingConfig — section "Crawling".
type CrawlingConfig struct {
	Crawl        bool `yaml:"crawl"`
	Depth        int  `yaml:"depth"` // default 3
	Headless     bool `yaml:"headless"`
	NoChunks     bool `yaml:"no_chunks"`
	NoSourcemaps bool `yaml:"no_sourcemaps"`
	JSInHTML     bool `yaml:"js_in_html"`
}

// RequestConfig — section "Request Settings".
type RequestConfig struct {
	Headers         []string `yaml:"headers"` // repeatable "K: V"
	Cookie          string   `yaml:"cookie"`
	AuthFile        string   `yaml:"auth_file"`
	UserAgent       string   `yaml:"user_agent"`
	Proxy           string   `yaml:"proxy"`
	TimeoutSeconds  int      `yaml:"timeout"` // default 15
	Retries         int      `yaml:"retries"` // default 2
	FollowRedirects bool     `yaml:"follow_redirects"`
	Insecure        bool     `yaml:"insecure"`
}

// PerformanceConfig — section "Performance".
type PerformanceConfig struct {
	Threads   int     `yaml:"threads"`  // default 20
	Rate      float64 `yaml:"rate"`     // req/s, default 10
	DelayMS   int     `yaml:"delay"`    // per-request delay
	MaxSizeMB int     `yaml:"max_size"` // max JS body size, default 10
}

// FilteringConfig — section "Filtering".
type FilteringConfig struct {
	Allowlist      string   `yaml:"allowlist"`
	NoVendorFilter bool     `yaml:"no_vendor_filter"`
	Ext            []string `yaml:"ext"`            // default [js, mjs, map]
	MinConfidence  string   `yaml:"min_confidence"` // low|medium|high
}

// ExtractionConfig — section "Extraction".
type ExtractionConfig struct {
	Extract   []string `yaml:"extract"` // categories or "all"
	RulesPath string   `yaml:"rules"`
	RulesOnly []string `yaml:"rules_only"`
	NoAST     bool     `yaml:"no_ast"`
	Beautify  bool     `yaml:"beautify"` // default true
}

// ValidationConfig — section "Validation".
type ValidationConfig struct {
	Verify      bool    `yaml:"verify"` // off by default; needs a provider key
	Probe       bool    `yaml:"probe"`
	Entropy     float64 `yaml:"entropy"`      // default 3.5
	ShowSecrets bool    `yaml:"show_secrets"` // default masked
}

// OutputConfig — section "Output".
type OutputConfig struct {
	OutDir       string   `yaml:"out"`
	Formats      []string `yaml:"format"` // jsonl,html,txt,csv
	Export       []string `yaml:"export"` // endpoints,params,domains,secrets
	SaveJS       bool     `yaml:"save_js"`
	KeepVersions bool     `yaml:"keep_versions"`
	Notify       string   `yaml:"notify"` // webhook URL
	Silent       bool     `yaml:"silent"`
	NoColor      bool     `yaml:"no_color"`
}

// GeneralConfig — section "General" (persistent root flags).
type GeneralConfig struct {
	Verbose        bool   `yaml:"verbose"`
	Debug          bool   `yaml:"debug"`
	ConfigPath     string `yaml:"config"`
	NoBanner       bool   `yaml:"no_banner"`
	SkipDisclaimer bool   `yaml:"skip_disclaimer"`
}

// Config is the root schema. YAML files mirror this layout exactly;
// see docs in the README (stage 9) for an annotated example.
type Config struct {
	Input       InputConfig       `yaml:"input"`
	Mode        ModeConfig        `yaml:"mode"`
	Collection  CollectionConfig  `yaml:"collection"`
	Crawling    CrawlingConfig    `yaml:"crawling"`
	Request     RequestConfig     `yaml:"request"`
	Performance PerformanceConfig `yaml:"performance"`
	Filtering   FilteringConfig   `yaml:"filtering"`
	Extraction  ExtractionConfig  `yaml:"extraction"`
	Validation  ValidationConfig  `yaml:"validation"`
	Output      OutputConfig      `yaml:"output"`
	General     GeneralConfig     `yaml:"general"`

	ScanID string `yaml:"-"` // generated per run, never in the schema
}

// Default returns the built-in defaults. The cmd package uses these values
// as pflag defaults, so --help always documents them and a YAML file can
// override them, while explicit CLI flags override both.
func Default() *Config {
	return &Config{
		Mode:        ModeConfig{Mode: "normal"},
		Collection:  CollectionConfig{MaxURLs: 100000},
		Crawling:    CrawlingConfig{Depth: 3},
		Request:     RequestConfig{TimeoutSeconds: 15, Retries: 2, FollowRedirects: true},
		Performance: PerformanceConfig{Threads: 20, Rate: 10, MaxSizeMB: 10},
		Filtering:   FilteringConfig{Ext: []string{"js", "mjs", "map"}, MinConfidence: "low"},
		Extraction: ExtractionConfig{
			Extract:  []string{"all"},
			Beautify: true,
		},
		Validation: ValidationConfig{Entropy: 3.5},
		Output:     OutputConfig{OutDir: "./jspecter-output", Formats: []string{"jsonl", "txt"}},
	}
}

// Load reads a YAML config file over the defaults.
func (c *Config) Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := yaml.Unmarshal(data, c); err != nil {
		return fmt.Errorf("config: parse %s: %w", path, err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Validation. Returns clear, flag-anchored errors before the pipeline starts.
// ---------------------------------------------------------------------------

var validModes = map[string]bool{"quick": true, "normal": true, "deep": true}
var validConfidence = map[string]bool{"low": true, "medium": true, "high": true}
var validFormats = map[string]bool{"jsonl": true, "html": true, "txt": true, "csv": true}

// extractCategories matches model.FindingType values + "all".
var extractCategories = map[string]bool{
	"all": true, "endpoints": true, "params": true, "secrets": true,
	"domains": true, "buckets": true, "sinks": true, "graphql": true,
	"emails": true, "flags": true, "routes": true, "js": true, "sourcemaps": true,
}

// Validate checks invariants and cross-flag rules. Errors name the offending
// flag so users get actionable messages, e.g. "--verify requires at least one
// provider key (URLSCAN_API_KEY, OTX_API_KEY or GITHUB_TOKEN)".
func (c *Config) Validate() error {
	// A resumed scan already stores its inputs, so it needs no new input source.
	if c.Mode.Resume == "" && c.Input.Domain == "" && c.Input.ListFile == "" && !c.Input.Stdin &&
		c.Input.JSListFile == "" && c.Input.LocalDir == "" {
		return fmt.Errorf("no input: use -d/--domain, -l/--list FILE, --stdin, --js-list FILE or --local-dir DIR")
	}
	if !validModes[c.Mode.Mode] {
		return fmt.Errorf("--mode must be quick, normal or deep (got %q)", c.Mode.Mode)
	}
	if !validConfidence[c.Filtering.MinConfidence] {
		return fmt.Errorf("--min-confidence must be low, medium or high (got %q)", c.Filtering.MinConfidence)
	}
	for _, f := range c.Output.Formats {
		if !validFormats[f] {
			return fmt.Errorf("--format must be one of jsonl,html,txt,csv (got %q)", f)
		}
	}
	for _, e := range c.Extraction.Extract {
		if !extractCategories[e] {
			return fmt.Errorf("--extract: unknown category %q (see scan -h)", e)
		}
	}
	if c.Extraction.Beautify == false && c.Crawling.NoSourcemaps && c.Extraction.NoAST {
		return fmt.Errorf("no extraction path left: at least one of --beautify, sourcemap recovery or AST extraction must stay enabled")
	}
	// NOTE: --verify is not gated on the collection API keys (URLSCAN/OTX/GITHUB):
	// those are not verification credentials. Per-provider verifiers (stage 6)
	// report "unsupported" for providers they cannot check.
	if c.Collection.Since != 0 && (c.Collection.Since < 1990 || c.Collection.Since > 2100) {
		return fmt.Errorf("--since must be a year between 1990 and 2100 (got %d)", c.Collection.Since)
	}
	if c.Request.TimeoutSeconds <= 0 {
		return fmt.Errorf("--timeout must be > 0")
	}
	if c.Performance.Threads <= 0 {
		return fmt.Errorf("--threads must be > 0")
	}
	if c.Performance.Rate <= 0 {
		return fmt.Errorf("--rate must be > 0")
	}
	// Every file/dir the user names must exist: a typo in --scope must never be
	// silently ignored (that would scan outside the intended scope).
	for _, chk := range []struct {
		flag, path string
		dir        bool
	}{
		{"--list", c.Input.ListFile, false},
		{"--scope", c.Input.ScopeFile, false},
		{"--exclude-scope", c.Input.ExcludeScopeFile, false},
		{"--js-list", c.Input.JSListFile, false},
		{"--local-dir", c.Input.LocalDir, true},
		{"--allowlist", c.Filtering.Allowlist, false},
		{"--auth-file", c.Request.AuthFile, false},
	} {
		if chk.path == "" {
			continue
		}
		info, err := os.Stat(chk.path)
		if err != nil {
			return fmt.Errorf("%s: file not found or unreadable: %s", chk.flag, chk.path)
		}
		if chk.dir && !info.IsDir() {
			return fmt.Errorf("%s: %s is not a directory", chk.flag, chk.path)
		}
	}
	if c.Mode.Resume != "" && c.ResumeConflicts() {
		return fmt.Errorf("--resume cannot be combined with a new input source (-d/-l/--stdin/--js-list/--local-dir)")
	}
	return nil
}

// ResumeConflicts reports whether a new input source was also given.
// (The resume target already stores its inputs.)
func (c *Config) ResumeConflicts() bool {
	return c.Input.Domain != "" || c.Input.ListFile != "" || c.Input.Stdin ||
		c.Input.JSListFile != "" || c.Input.LocalDir != ""
}

// ParseHeader splits a "K: V" header string, validating the colon separator.
func ParseHeader(s string) (string, string, error) {
	k, v, ok := strings.Cut(s, ":")
	if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
		return "", "", fmt.Errorf("--header expects \"K: V\" format (got %q)", s)
	}
	return strings.TrimSpace(k), strings.TrimSpace(v), nil
}

// AtoiRange is a small helper for flag validation of year filters.
func AtoiRange(s string, min, max int) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("value out of range [%d, %d]: %q", min, max, s)
	}
	return n, nil
}
