package cmd

import (
	"strings"

	"github.com/jspecter/jspecter/internal/config"
	"github.com/spf13/pflag"
)

// This file is the SINGLE SOURCE OF TRUTH for every `jspecter scan` flag.
// Each flag is declared exactly once via a section builder, stating:
//   - its name/shorthand,
//   - its default (taken from the active config, which already merged the
//     YAML file, so --help shows built-in defaults and the runtime honors
//     config-file values unless the user overrides them on the CLI),
//   - its usage line,
//   - and the config field it binds to.
//
// The grouped usage output is generated from these sections, and stage 9
// generates the README usage table from the same declarations.

// section is one titled block of flags in the help output.
type section struct {
	title string
	flags []*pflag.Flag
}

// flagBuilder binds flags onto a *config.Config in one pass.
type flagBuilder struct {
	cfg      *config.Config
	set      *pflag.FlagSet
	sections []*section
}

func newFlagBuilder(cfg *config.Config, set *pflag.FlagSet) *flagBuilder {
	return &flagBuilder{cfg: cfg, set: set}
}

// Section opens a new titled help block; subsequent flags land in it.
func (b *flagBuilder) Section(title string) {
	b.sections = append(b.sections, &section{title: title})
}

func (b *flagBuilder) track(f *pflag.Flag) {
	if len(b.sections) == 0 {
		b.Section("Options")
	}
	cur := b.sections[len(b.sections)-1]
	cur.flags = append(cur.flags, f)
}

func (b *flagBuilder) String(p *string, name, short, def, usage string) {
	if short != "" {
		b.set.StringVarP(p, name, short, def, usage)
	} else {
		b.set.StringVar(p, name, def, usage)
	}
	b.track(b.set.Lookup(name))
}

func (b *flagBuilder) Bool(p *bool, name, short string, def bool, usage string) {
	if short != "" {
		b.set.BoolVarP(p, name, short, def, usage)
	} else {
		b.set.BoolVar(p, name, def, usage)
	}
	b.track(b.set.Lookup(name))
}

func (b *flagBuilder) Int(p *int, name, short string, def int, usage string) {
	if short != "" {
		b.set.IntVarP(p, name, short, def, usage)
	} else {
		b.set.IntVar(p, name, def, usage)
	}
	b.track(b.set.Lookup(name))
}

func (b *flagBuilder) Float(p *float64, name, short string, def float64, usage string) {
	if short != "" {
		b.set.Float64VarP(p, name, short, def, usage)
	} else {
		b.set.Float64Var(p, name, def, usage)
	}
	b.track(b.set.Lookup(name))
}

func (b *flagBuilder) StringSlice(p *[]string, name string, def []string, usage string) {
	b.set.StringSliceVar(p, name, def, usage)
	b.track(b.set.Lookup(name))
}

// UsageText renders the grouped help block from the declared sections.
// pflag.FlagUsages handles alignment; we only add the section titles.
func (b *flagBuilder) UsageText() string {
	var sb strings.Builder
	for _, s := range b.sections {
		fs := pflag.NewFlagSet("", pflag.ContinueOnError)
		for _, f := range s.flags {
			fs.AddFlag(f)
		}
		sb.WriteString(s.title + ":\n")
		sb.WriteString(fs.FlagUsages())
		sb.WriteString("\n")
	}
	return strings.TrimRight(sb.String(), "\n")
}

// declareScanFlags defines every scan flag bound to cfg. Keep the section
// titles in sync with the design brief; flags are listed in help order.
func declareScanFlags(b *flagBuilder) {
	in, m, col, crawl := &b.cfg.Input, &b.cfg.Mode, &b.cfg.Collection, &b.cfg.Crawling
	req, perf, flt, ext := &b.cfg.Request, &b.cfg.Performance, &b.cfg.Filtering, &b.cfg.Extraction
	val, out := &b.cfg.Validation, &b.cfg.Output

	b.Section("Input")
	b.String(&in.Domain, "domain", "d", in.Domain, "target domain (e.g. example.com)")
	b.String(&in.ListFile, "list", "l", in.ListFile, "file with one domain per line")
	b.Bool(&in.Stdin, "stdin", "", in.Stdin, "read targets from stdin (pipe-friendly)")
	b.String(&in.ScopeFile, "scope", "", in.ScopeFile, "scope file: only URLs matching it are processed")
	b.String(&in.ExcludeScopeFile, "exclude-scope", "", in.ExcludeScopeFile, "URLs matching this file are always dropped")
	b.String(&in.JSListFile, "js-list", "", in.JSListFile, "file with JS URLs to analyze directly (skips collection)")
	b.String(&in.LocalDir, "local-dir", "", in.LocalDir, "analyze JS files from a local directory instead of fetching")

	b.Section("Mode")
	b.String(&m.Mode, "mode", "", m.Mode, "quick|normal|deep (quick=built-in collectors only, deep=also runs crawlers (katana))")
	b.StringSlice(&m.Tools, "tools", m.Tools, "comma-separated tools to run (e.g. gau,katana,jsluice)")
	b.StringSlice(&m.Skip, "skip", m.Skip, "comma-separated tools to skip")
	b.Bool(&m.NativeOnly, "native-only", "", m.NativeOnly, "use only built-in collectors/extractors (zero external tools)")
	b.String(&m.Resume, "resume", "", m.Resume, "resume scan by SCAN_ID")

	b.Section("Collection")
	b.Bool(&col.NoWayback, "no-wayback", "", col.NoWayback, "skip Wayback CDX collector")
	b.Bool(&col.NoCommonCrawl, "no-commoncrawl", "", col.NoCommonCrawl, "skip CommonCrawl collector")
	b.Bool(&col.NoOTX, "no-otx", "", col.NoOTX, "skip OTX collector")
	b.Bool(&col.NoURLScan, "no-urlscan", "", col.NoURLScan, "skip urlscan.io collector (uses URLSCAN_API_KEY)")
	b.Bool(&col.Subdomains, "subdomains", "", col.Subdomains, "include subdomains of the target in scope")
	b.Int(&col.Since, "since", "", col.Since, "only archive URLs from this year onwards (e.g. 2023)")
	b.Int(&col.MaxURLs, "max-urls", "", col.MaxURLs, "cap on collected URLs before filtering")

	b.Section("Crawling")
	b.Bool(&crawl.Crawl, "crawl", "", crawl.Crawl, "enable live crawling (katana/gospider/hakrawler)")
	b.Int(&crawl.Depth, "depth", "", crawl.Depth, "crawl depth")
	b.Bool(&crawl.Headless, "headless", "", crawl.Headless, "use headless chrome crawlers (slower, finds more)")
	b.Bool(&crawl.NoChunks, "no-chunks", "", crawl.NoChunks, "skip webpack/vite chunk map discovery")
	b.Bool(&crawl.NoSourcemaps, "no-sourcemaps", "", crawl.NoSourcemaps, "skip sourcemap detection and source recovery")
	b.Bool(&crawl.JSInHTML, "js-in-html", "", crawl.JSInHTML, "also parse <script src> from fetched HTML pages")

	b.Section("Request Settings")
	// Headers are repeatable: -H "X: 1" -H "Y: 2".
	b.set.StringArrayVarP(&req.Headers, "header", "H", req.Headers, "extra header \"K: V\" (repeatable)")
	b.track(b.set.Lookup("header"))
	b.String(&req.Cookie, "cookie", "", req.Cookie, "cookie string sent with every request")
	b.String(&req.AuthFile, "auth-file", "", req.AuthFile, "file with auth headers/cookies (session reuse)")
	b.String(&req.UserAgent, "user-agent", "A", req.UserAgent, "custom User-Agent")
	b.String(&req.Proxy, "proxy", "", req.Proxy, "HTTP(S)/SOCKS proxy URL")
	b.Int(&req.TimeoutSeconds, "timeout", "", req.TimeoutSeconds, "per-request timeout in seconds")
	b.Int(&req.Retries, "retries", "", req.Retries, "retry count with exponential backoff")
	b.Bool(&req.FollowRedirects, "follow-redirects", "", req.FollowRedirects, "follow HTTP redirects when fetching JS")
	b.Bool(&req.Insecure, "insecure", "", req.Insecure, "skip TLS verification")

	b.Section("Performance")
	b.Int(&perf.Threads, "threads", "t", perf.Threads, "worker pool size")
	b.Float(&perf.Rate, "rate", "", perf.Rate, "max requests per second (rate limiting)")
	b.Int(&perf.DelayMS, "delay", "", perf.DelayMS, "extra per-request delay in milliseconds")
	b.Int(&perf.MaxSizeMB, "max-size", "", perf.MaxSizeMB, "max JS file size to fetch, in MB")

	b.Section("Filtering")
	b.String(&flt.Allowlist, "allowlist", "", flt.Allowlist, "vendor-library allowlist file (skip e.g. jquery, angular)")
	b.Bool(&flt.NoVendorFilter, "no-vendor-filter", "", flt.NoVendorFilter, "analyze vendor/bundled libs too (louder output)")
	b.StringSlice(&flt.Ext, "ext", flt.Ext, "file extensions treated as JS assets")
	b.String(&flt.MinConfidence, "min-confidence", "", flt.MinConfidence, "drop findings below this confidence (low|medium|high)")

	b.Section("Extraction")
	b.StringSlice(&ext.Extract, "extract", ext.Extract, "categories: endpoints,params,secrets,domains,buckets,sinks,graphql,all")
	b.String(&ext.RulesPath, "rules", "", ext.RulesPath, "extra rules directory or file (YAML)")
	b.StringSlice(&ext.RulesOnly, "rules-only", ext.RulesOnly, "run only these rule IDs")
	b.Bool(&ext.NoAST, "no-ast", "", ext.NoAST, "disable AST extraction (regex only)")
	b.Bool(&ext.Beautify, "beautify", "", ext.Beautify, "beautify minified JS before extraction")

	b.Section("Validation")
	b.Bool(&val.Verify, "verify", "", val.Verify, "verify secret candidates with safe read-only provider checks (check program rules first)")
	b.Bool(&val.Probe, "probe", "", val.Probe, "probe endpoints: status code, size, auth required (read-only GET)")
	b.Float(&val.Entropy, "entropy", "", val.Entropy, "minimum Shannon entropy for high-entropy candidates")
	b.Bool(&val.ShowSecrets, "show-secrets", "", val.ShowSecrets, "do NOT mask secret values in output (use with care)")

	b.Section("Output")
	b.String(&out.OutDir, "out", "o", out.OutDir, "output directory for the scan")
	b.StringSlice(&out.Formats, "format", out.Formats, "output formats: jsonl,html,txt,csv")
	b.StringSlice(&out.Export, "export", out.Export, "txt export lists for other tools: endpoints,params,domains,secrets")
	b.Bool(&out.SaveJS, "save-js", "", out.SaveJS, "save fetched JS files next to the report")
	b.Bool(&out.KeepVersions, "keep-versions", "", out.KeepVersions, "keep per-run output instead of overwriting")
	b.String(&out.Notify, "notify", "", out.Notify, "webhook URL (Slack/Discord/Telegram) for scan completion")
	b.Bool(&out.Silent, "silent", "", out.Silent, "print findings only (pipe-safe, no banner/progress/ANSI)")
	b.Bool(&out.NoColor, "no-color", "", out.NoColor, "disable all ANSI color codes")
}

// scanExamples is printed at the bottom of `jspecter scan -h` and in the README.
const scanExamples = `  jspecter scan -d example.com
  jspecter scan -d example.com --mode deep --headless --verify
  jspecter scan -l domains.txt --scope scope.txt --rate 5 -o results/
  jspecter scan -d example.com --cookie "session=abc123" --crawl
  cat domains.txt | jspecter scan --stdin --silent | grep -i api
  jspecter scan --js-list js_urls.txt --extract secrets,endpoints
  jspecter diff scan_A scan_B --only new
  jspecter doctor --fix`

// preloadConfigPath scans os.Args for --config before flag definitions run,
// because config values must prefill flag defaults for the override
// precedence (defaults < YAML < CLI) to work.
func preloadConfigPath(args []string) string {
	for i, a := range args {
		if a == "--config" && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(a, "--config=") {
			return strings.TrimPrefix(a, "--config=")
		}
	}
	return ""
}
