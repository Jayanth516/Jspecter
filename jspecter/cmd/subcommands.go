package cmd

import (
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/jspecter/jspecter/internal/buildinfo"
	"github.com/jspecter/jspecter/internal/config"
	"github.com/jspecter/jspecter/internal/wrappers"
	"github.com/spf13/cobra"
)

// newDoctorCmd prints the tool inventory table. Stage 2 registers real
// wrappers; the table then fills in installed/missing + version + path.
func newDoctorCmd() *cobra.Command {
	var fix, checkKeys bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check external tool availability, versions and environment",
		Long: Banner + "\n\n" + VersionLine() + `

doctor inspects every external tool JSpecter can orchestrate and prints an
install command for anything missing. It never fails the scan pipeline —
missing tools are skipped at runtime.`,
		Example: `  jspecter doctor
  jspecter doctor --fix
  jspecter doctor --check-keys`,
		RunE: func(c *cobra.Command, args []string) error {
			if !general.NoBanner {
				fmt.Println(Banner)
				fmt.Println(VersionLine())
				fmt.Println()
			}

			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "TOOL\tSTATUS\tVERSION\tINSTALL")
			registered := wrappers.All()
			if len(registered) == 0 {
				fmt.Fprintln(w, "(none)\t-\t-\twrappers are registered in stage 2")
			}
			for _, wr := range registered {
				status, ver := "missing", ""
				if wr.IsInstalled() {
					status = "installed"
					ver, _ = wr.Version()
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", wr.Name(), status, ver, installHint(wr.Name()))
			}
			w.Flush()

			if checkKeys {
				fmt.Println()
				fmt.Println("Provider keys:")
				for _, env := range []string{config.EnvURLScanKey, config.EnvOTXKey, config.EnvGitHubToken} {
					state := "not set"
					if os.Getenv(env) != "" {
						state = "set"
					}
					fmt.Printf("  %-18s %s\n", env, state)
				}
			}
			if fix {
				fmt.Println()
				fmt.Println("note: --fix will auto-install missing Go tools (added in stage 2 when wrappers exist)")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&fix, "fix", false, "attempt to install missing tools")
	cmd.Flags().BoolVar(&checkKeys, "check-keys", false, "also verify provider API keys (URLSCAN_API_KEY, OTX_API_KEY, GITHUB_TOKEN)")
	return cmd
}

// installHint returns the canonical install command per tool name.
func installHint(name string) string {
	known := map[string]string{
		"gau":         "go install github.com/lc/gau/v2/cmd/gau@latest",
		"waybackurls": "go install github.com/tomnomnom/waybackurls@latest",
		"katana":      "go install github.com/projectdiscovery/katana/cmd/katana@latest",
		"hakrawler":   "go install github.com/hakluke/hakrawler@latest",
		"gospider":    "go install github.com/jaeles-project/gospider@latest",
		"subjs":       "go install github.com/lc/subjs@latest",
		"getJS":       "go install github.com/003random/getJS/v2@latest",
		"jsluice":     "go install github.com/BishopFox/jsluice/cmd/jsluice@latest",
		"LinkFinder":  "git clone https://github.com/GerbenJavado/LinkFinder && pip install -r LinkFinder/requirements.txt",
		"xnLinkFinder": "pip install xnLinkFinder",
		"trufflehog":  "brew install trufflehog  (or download a release binary: https://github.com/trufflesecurity/trufflehog/releases)",
		"gitleaks":    "go install github.com/gitleaks/gitleaks/v8@latest",
		"mantra":      "go install github.com/Brosck/mantra@latest",
		"subfinder":   "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
		"httpx":       "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
		"nuclei":      "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
		"arjun":       "pip install arjun",
		"ffuf":        "go install github.com/ffuf/ffuf/v2@latest",
	}
	if c, ok := known[name]; ok {
		return c
	}
	return "(see tool docs)"
}

// newDiffCmd compares two saved scans. Implementation: stage 8.
func newDiffCmd() *cobra.Command {
	var only, ftype, format string
	cmd := &cobra.Command{
		Use:   "diff <scan1> <scan2>",
		Short: "Compare two scans: new, removed and changed findings",
		Args:  cobra.ExactArgs(2),
		Example: `  jspecter diff scan_A scan_B --only new
  jspecter diff scan_A scan_B --type secret --format json`,
		RunE: func(c *cobra.Command, args []string) error {
			if !validDiffOnly(only) {
				return fmt.Errorf("--only must be new, removed, changed or all (got %q)", only)
			}
			return fmt.Errorf("diff is implemented in stage 8 (scans %s vs %s queued)", args[0], args[1])
		},
	}
	cmd.Flags().StringVar(&only, "only", "all", "show only: new|removed|changed|all")
	cmd.Flags().StringVar(&ftype, "type", "", "filter by finding type (endpoint, secret, ...)")
	cmd.Flags().StringVar(&format, "format", "table", "output format: table|json|markdown")
	return cmd
}

func validDiffOnly(s string) bool {
	switch s {
	case "new", "removed", "changed", "all":
		return true
	}
	return false
}

// newMonitorCmd runs scheduled scans with change alerts. Implementation: stage 8.
func newMonitorCmd() *cobra.Command {
	var interval, domain, notify string
	var maxRuns int
	var onlyNew bool
	cmd := &cobra.Command{
		Use:   "monitor",
		Short: "Run repeated scans and alert only on changes",
		Example: `  jspecter monitor -d example.com --interval 24h --notify https://hooks.slack.com/...
  jspecter monitor -d example.com --only-new --max-runs 5`,
		RunE: func(c *cobra.Command, args []string) error {
			return fmt.Errorf("monitor is implemented in stage 8")
		},
	}
	cmd.Flags().StringVar(&interval, "interval", "24h", "time between runs (e.g. 12h, 24h)")
	cmd.Flags().IntVar(&maxRuns, "max-runs", 0, "stop after N runs (0 = forever)")
	cmd.Flags().BoolVar(&onlyNew, "only-new", false, "alert only for findings that were not seen before")
	cmd.Flags().StringVarP(&domain, "domain", "d", "", "target domain to monitor")
	cmd.Flags().StringVar(&notify, "notify", "", "webhook URL (Slack/Discord/Telegram)")
	return cmd
}

// newRulesCmd manages the YAML rules directory. Implementation: stage 5,
// but `rules list`/`rules validate` work as soon as rule files exist.
func newRulesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Manage extraction rules: list, test, import, validate",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List all rules with category and confidence",
			RunE: func(c *cobra.Command, args []string) error {
				return fmt.Errorf("rules engine lands in stage 5")
			},
		},
		&cobra.Command{
			Use:   "test <rule-id> <file>",
			Short: "Test one rule against a JS file and show matches",
			Args:  cobra.ExactArgs(2),
			RunE: func(c *cobra.Command, args []string) error {
				return fmt.Errorf("rules engine lands in stage 5")
			},
		},
		&cobra.Command{
			Use:   "import <source>",
			Short: "Convert rules from gitleaks or nuclei-templates",
			RunE: func(c *cobra.Command, args []string) error {
				return fmt.Errorf("rule import lands in stage 5")
			},
		},
		&cobra.Command{
			Use:   "validate [dir]",
			Short: "Validate rule YAML files against the schema",
			RunE: func(c *cobra.Command, args []string) error {
				return fmt.Errorf("rule validation lands in stage 5")
			},
		},
	)
	return cmd
}

// newReportCmd regenerates reports from a saved scan. Implementation: stage 7.
func newReportCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "report <scan-id>",
		Short: "Regenerate HTML/JSON/TXT reports from a saved scan",
		Args:  cobra.ExactArgs(1),
		Example: `  jspecter report 20260101-150405-ab12cd34 --format html
  jspecter report last --format txt --export endpoints,secrets`,
		RunE: func(c *cobra.Command, args []string) error {
			return fmt.Errorf("reporting lands in stage 7")
		},
	}
	cmd.Flags().String("format", "html", "report format: html|json|txt|csv")
	cmd.Flags().String("export", "", "txt export lists: endpoints,params,domains,secrets")
	return cmd
}

// newUpdateCmd updates rules and the binary. Implementation: stage 9.
func newUpdateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "update",
		Short: "Update rules and (if built with updater) the binary",
		RunE: func(c *cobra.Command, args []string) error {
			return fmt.Errorf("updater lands in stage 9")
		},
	}
}

// newVersionCmd prints build metadata.
func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the JSpecter version",
		Run: func(c *cobra.Command, args []string) {
			fmt.Printf("JSpecter %s\ncommit: %s\nbuilt:  %s\n",
				buildinfo.Short(), buildinfo.Commit, buildinfo.Date)
		},
	}
}

// validTypeForDiff lists finding types accepted by --type (kept in sync with
// model.AllFindingTypes); declared here to avoid an import cycle in stubs.
func validTypeForDiff(s string) bool { return s != "" && !strings.ContainsAny(s, " \t") }
