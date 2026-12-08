package cmd

import (
	"testing"

	"github.com/jspecter/jspecter/internal/config"
	"github.com/spf13/pflag"
)

func buildFlags(cfg *config.Config) *pflag.FlagSet {
	fs := pflag.NewFlagSet("scan", pflag.ContinueOnError)
	declareScanFlags(newFlagBuilder(cfg, fs))
	return fs
}

// Regression: bool flags used to be declared with a hard-coded false default,
// which wiped values loaded from the YAML config file.
func TestBoolFlagsKeepConfigFileValues(t *testing.T) {
	cfg := config.Default()
	cfg.Crawling.Crawl = true
	cfg.Crawling.Headless = true
	cfg.Mode.NativeOnly = true
	cfg.Request.Insecure = true
	cfg.Output.Silent = true
	cfg.Output.SaveJS = true
	buildFlags(cfg)
	if !cfg.Crawling.Crawl || !cfg.Crawling.Headless || !cfg.Mode.NativeOnly ||
		!cfg.Request.Insecure || !cfg.Output.Silent || !cfg.Output.SaveJS {
		t.Fatalf("YAML bool values were overwritten by flag defaults: %+v", cfg)
	}
}

func TestCLIOverridesConfigFileBool(t *testing.T) {
	cfg := config.Default()
	cfg.Crawling.Crawl = true
	fs := buildFlags(cfg)
	if err := fs.Parse([]string{"--crawl=false"}); err != nil {
		t.Fatal(err)
	}
	if cfg.Crawling.Crawl {
		t.Fatal("explicit --crawl=false must override the config file")
	}
}

func TestHeaderShorthandIsRepeatable(t *testing.T) {
	cfg := config.Default()
	fs := buildFlags(cfg)
	if err := fs.Parse([]string{"-H", "A: 1", "-H", "B: 2, still one header"}); err != nil {
		t.Fatalf("-H must be accepted: %v", err)
	}
	if len(cfg.Request.Headers) != 2 {
		t.Fatalf("want 2 headers, got %v", cfg.Request.Headers)
	}
}
