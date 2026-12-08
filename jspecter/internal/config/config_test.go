package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultIsValid(t *testing.T) {
	cfg := Default()
	cfg.Input.Domain = "example.com"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults + one input must validate: %v", err)
	}
}

func TestValidateRequiresInput(t *testing.T) {
	cfg := Default()
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "no input") {
		t.Fatalf("want 'no input' error, got: %v", err)
	}
}

func TestVerifyIsNotGatedOnCollectionKeys(t *testing.T) {
	cfg := Default()
	cfg.Input.Domain = "example.com"
	cfg.Validation.Verify = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("--verify must not require URLSCAN/OTX/GITHUB keys: %v", err)
	}
}

func TestResumeNeedsNoInput(t *testing.T) {
	cfg := Default()
	cfg.Mode.Resume = "20260101-150405-ab12cd34"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("--resume alone must validate: %v", err)
	}
	cfg.Input.Domain = "example.com"
	if err := cfg.Validate(); err == nil {
		t.Fatal("--resume combined with a new input must fail")
	}
}

func TestSinceRange(t *testing.T) {
	cfg := Default()
	cfg.Input.Domain = "example.com"
	cfg.Collection.Since = 12
	if err := cfg.Validate(); err == nil {
		t.Fatal("--since 12 must be rejected")
	}
	cfg.Collection.Since = 2023
	if err := cfg.Validate(); err != nil {
		t.Fatalf("--since 2023 must pass: %v", err)
	}
}

func TestValidateBadEnumFlags(t *testing.T) {
	cfg := Default()
	cfg.Input.Domain = "x"
	cfg.Mode.Mode = "turbo"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "--mode") {
		t.Fatalf("bad mode must name --mode, got: %v", err)
	}
	cfg.Mode.Mode = "normal"
	cfg.Filtering.MinConfidence = "ultra"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "--min-confidence") {
		t.Fatalf("bad confidence must name --min-confidence, got: %v", err)
	}
	cfg.Filtering.MinConfidence = "low"
	cfg.Extraction.Extract = []string{"all", "nope"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "--extract") {
		t.Fatalf("bad extract category must name --extract, got: %v", err)
	}
}

func TestYAMLOverridesDefaults(t *testing.T) {
	yaml := `
mode:
  mode: deep
performance:
  rate: 3.5
filtering:
  min_confidence: high
output:
  format: [html, txt]
`
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Default()
	if err := cfg.Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Mode.Mode != "deep" {
		t.Errorf("mode = %q, want deep", cfg.Mode.Mode)
	}
	if cfg.Performance.Rate != 3.5 {
		t.Errorf("rate = %v, want 3.5", cfg.Performance.Rate)
	}
	if cfg.Filtering.MinConfidence != "high" {
		t.Errorf("min_confidence = %q, want high", cfg.Filtering.MinConfidence)
	}
	if len(cfg.Output.Formats) != 2 || cfg.Output.Formats[0] != "html" {
		t.Errorf("format = %v, want [html txt]", cfg.Output.Formats)
	}
	// Untouched defaults survive the merge.
	if cfg.Collection.MaxURLs != 100000 {
		t.Errorf("MaxURLs = %d, want 100000", cfg.Collection.MaxURLs)
	}
	if !cfg.Extraction.Beautify {
		t.Error("Beautify default (true) must survive the merge")
	}
}

func TestMissingInputFilesAreErrors(t *testing.T) {
	cfg := Default()
	cfg.Input.Domain = "example.com"
	cfg.Input.ScopeFile = "/nonexistent/scope.txt"
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "--scope") {
		t.Fatalf("a missing --scope file must be a clear error, got %v", err)
	}
}
