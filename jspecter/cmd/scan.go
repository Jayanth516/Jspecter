package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/jspecter/jspecter/internal/config"
	"github.com/jspecter/jspecter/internal/pipeline"
	"github.com/spf13/cobra"
)

// newScanCmd wires the scan subcommand. Flag defaults come from the active
// config (built-in defaults merged with --config YAML), so precedence is:
// built-in defaults < YAML config < explicit CLI flags.
func newScanCmd() *cobra.Command {
	cfg := config.Default()

	if path := preloadConfigPath(osArgs()); path != "" {
		if err := cfg.Load(path); err != nil {
			// Fail fast: an unreadable config is always a hard error.
			exitWithError(err)
		}
	}

	b := newFlagBuilder(cfg, nil)
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Run a full JS reconnaissance pipeline on the given targets",
		Long: Banner + "\n\n" + VersionLine() + `

Run the JSpecter pipeline: collect JS URLs, fetch and dedupe files, recover
sourcemaps/chunks, extract findings, validate and score them, then report.
Only use against targets you are explicitly authorized to test.`,
		Example: scanExamples,
		PreRunE: func(c *cobra.Command, args []string) error {
			return cfg.Validate()
		},
		RunE: func(c *cobra.Command, args []string) error {
			return runScan(c, cfg)
		},
	}

	fs := cmd.Flags()
	b.set = fs
	declareScanFlags(b)

	// Grouped usage: synopsis + grouped flag sections + Examples at the end.
	cmd.SetUsageFunc(func(c *cobra.Command) error {
		var sb strings.Builder
		fmt.Fprintf(&sb, "Usage:\n  %s\n\n", c.UseLine())
		if len(c.Aliases) > 0 {
			fmt.Fprintf(&sb, "Aliases:\n  %s\n\n", strings.Join(c.Aliases, ", "))
		}
		sb.WriteString(b.UsageText())
		sb.WriteString("\n\nGeneral flags (also available on all subcommands):\n")
		sb.WriteString(c.Root().PersistentFlags().FlagUsages())
		if c.Example != "" {
			sb.WriteString("\nExamples:\n")
			sb.WriteString(indentLines(c.Example, "  "))
			sb.WriteString("\n")
		}
		_, err := fmt.Fprint(c.OutOrStdout(), sb.String())
		return err
	})
	// Long help reuses the grouped usage so -h always shows the groups.
	cmd.SetHelpFunc(func(c *cobra.Command, args []string) {
		fmt.Println(c.Long)
		fmt.Println()
		fmt.Println(c.UsageString())
	})
	return cmd
}

// runScan validates input, then runs the scan pipeline.
func runScan(c *cobra.Command, cfg *config.Config) error {
	applyGeneralFlags(c, cfg)
	if cfg.ScanID == "" {
		cfg.ScanID = newScanID()
	}
	if cfg.Mode.Resume != "" {
		return fmt.Errorf("--resume is not implemented yet (planned for a later stage)")
	}
	if !cfg.General.NoBanner && !cfg.Output.Silent {
		fmt.Fprintln(os.Stderr, Banner)
		fmt.Fprintln(os.Stderr, VersionLine())
	}
	if !cfg.General.SkipDisclaimer && !cfg.Output.Silent {
		fmt.Fprintln(os.Stderr, "[!] By running JSpecter you confirm you are authorized to test the targets in scope.")
	}

	targets, err := resolveTargets(cfg)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := &pipeline.Logger{Silent: cfg.Output.Silent, Verbose: cfg.General.Verbose || cfg.General.Debug}
	log.Infof("[*] scan %s | %d target(s) | mode=%s | %d threads @ %.1f req/s",
		cfg.ScanID, len(targets), cfg.Mode.Mode, cfg.Performance.Threads, cfg.Performance.Rate)
	_, err = pipeline.Run(ctx, cfg, targets, log)
	return err
}

// resolveTargets gathers the input targets from flags/stdin. The full
// scoping engine lands in stage 2/3; here we only read and count inputs.
func resolveTargets(cfg *config.Config) ([]string, error) {
	switch {
	case cfg.Input.Domain != "":
		return []string{cfg.Input.Domain}, nil
	case cfg.Input.ListFile != "":
		return readLines(cfg.Input.ListFile)
	case cfg.Input.Stdin:
		return readStdinLines()
	case cfg.Input.JSListFile != "":
		return readLines(cfg.Input.JSListFile)
	case cfg.Input.LocalDir != "":
		return []string{cfg.Input.LocalDir}, nil
	default:
		return nil, fmt.Errorf("no input: use -d/--domain, -l/--list FILE, --stdin, --js-list FILE or --local-dir DIR")
	}
}
