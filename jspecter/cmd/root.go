// Package cmd contains the cobra command tree. All scan flags are declared
// in exactly one place (flags.go) with their help section, default value and
// the config field they bind to — the grouped -h output is generated from
// those declarations, and the README usage section will be generated from
// the same table in stage 9.
package cmd

import (
	"fmt"
	"os"

	"github.com/jspecter/jspecter/internal/buildinfo"
	"github.com/jspecter/jspecter/internal/config"
	"github.com/spf13/cobra"
)

// Banner is the ASCII art shown on -h and on first run. This exact art was
// specified in the JSpecter design brief and must not be regenerated.
const Banner = `     _ ____                       _
    | / ___| _ __   ___  ___ ___| |_ ___ _ __
 _  | \___ \| '_ \ / _ \/ __/ _ \ __/ _ \ '__|
| |_| |___) | |_) |  __/ (_|  __/ ||  __/ |
 \___/|____/| .__/ \___|\___\___|\__\___|_|
            |_|`

// VersionLine is printed right after the banner everywhere it appears.
func VersionLine() string {
	return fmt.Sprintf("JSpecter %s | For authorized testing only", buildinfo.Short())
}

// NewRootCmd assembles the full command tree.
func NewRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "jspecter",
		Short: "JavaScript reconnaissance orchestrator for authorized bug bounty and pentest work",
		Long: Banner + "\n\n" + VersionLine() + `

JSpecter merges the best existing recon tools into one pipeline: it collects
JS URLs (wayback, CommonCrawl, crawlers, gau, katana, ...), fetches and
dedupes the files, recovers sourcemaps and webpack chunks, extracts endpoints,
secrets, parameters, domains, buckets and risky sinks, then validates and
scores every finding so you can trust the top of the list.

Use it only against targets you are explicitly authorized to test.`,
		SilenceUsage:  true, // usage shown on -h or explicit error printing, not on every failure
		SilenceErrors: true, // errors printed by Execute() with proper formatting
	}

	// General flags — persistent so they work on every subcommand.
	pf := root.PersistentFlags()
	pf.BoolVarP(&general.Verbose, "verbose", "v", false, "verbose output")
	pf.BoolVar(&general.Debug, "debug", false, "debug output (shows raw external tool commands)")
	pf.StringVar(&general.ConfigPath, "config", "", "YAML config file (CLI flags override it)")
	pf.BoolVar(&general.NoBanner, "no-banner", false, "do not print the banner")
	pf.BoolVar(&general.SkipDisclaimer, "skip-disclaimer", false, "do not print the authorized-use disclaimer")

	root.AddCommand(
		newScanCmd(),
		newDoctorCmd(),
		newDiffCmd(),
		newMonitorCmd(),
		newRulesCmd(),
		newReportCmd(),
		newUpdateCmd(),
		newVersionCmd(),
	)
	// cobra ships bash/zsh/fish/powershell completion out of the box; keep
	// the default `completion` subcommand it installs.
	return root
}

// general holds persistent root flags; bound once in NewRootCmd.
var general struct {
	Verbose, Debug, NoBanner, SkipDisclaimer bool
	ConfigPath                               string
}

// applyGeneralFlags copies the persistent General flags into the scan config,
// but only those the user actually passed on the CLI (Changed()), so values
// from a YAML config file are not clobbered by pflag zero values.
func applyGeneralFlags(root *cobra.Command, cfg *config.Config) {
	pf := root.Root().PersistentFlags()
	if pf.Changed("verbose") {
		cfg.General.Verbose = general.Verbose
	}
	if pf.Changed("debug") {
		cfg.General.Debug = general.Debug
	}
	if pf.Changed("no-banner") {
		cfg.General.NoBanner = general.NoBanner
	}
	if pf.Changed("skip-disclaimer") {
		cfg.General.SkipDisclaimer = general.SkipDisclaimer
	}
}

// Execute is the single entry point from main().
func Execute() {
	root := NewRootCmd()
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}
