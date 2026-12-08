// Package pipeline runs the JSpecter scan: collect -> filter -> fetch ->
// dedupe -> extract -> report.
package pipeline

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jspecter/jspecter/internal/collector"
	"github.com/jspecter/jspecter/internal/config"
	"github.com/jspecter/jspecter/internal/extractor"
	"github.com/jspecter/jspecter/internal/fetcher"
	"github.com/jspecter/jspecter/internal/model"
	"github.com/jspecter/jspecter/internal/processor"
	"github.com/jspecter/jspecter/internal/reporter"
	"github.com/jspecter/jspecter/internal/scope"
	"github.com/jspecter/jspecter/internal/wrappers"
)

// Logger prints progress to stderr (never to stdout, so --silent pipes stay clean).
type Logger struct {
	Silent  bool
	Verbose bool
	mu      sync.Mutex
}

// Infof prints a progress line unless Silent.
func (l *Logger) Infof(format string, a ...any) {
	if l == nil || l.Silent {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(os.Stderr, format+"\n", a...)
}

// Debugf prints only with -v/--debug.
func (l *Logger) Debugf(format string, a ...any) {
	if l == nil || !l.Verbose {
		return
	}
	l.Infof(format, a...)
}

// Result summarizes a finished scan.
type Result struct {
	OutDir   string
	Findings []model.Finding
	JSURLs   int
}

type stats struct {
	mu sync.Mutex
	n  map[string]int
}

func newStats() *stats { return &stats{n: map[string]int{}} }

func (s *stats) inc(k string) {
	s.mu.Lock()
	s.n[k]++
	s.mu.Unlock()
}

func (s *stats) set(k string, v int) {
	s.mu.Lock()
	s.n[k] = v
	s.mu.Unlock()
}

func (s *stats) get(k string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n[k]
}

var crawlerTools = map[string]bool{"katana": true, "hakrawler": true, "gospider": true}

var confRank = map[model.Confidence]int{model.ConfidenceLow: 1, model.ConfidenceMedium: 2, model.ConfidenceHigh: 3}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// enabled reports whether a built-in collector may run given --tools/--skip.
func enabled(cfg *config.Config, name string) bool {
	if len(cfg.Mode.Tools) > 0 && !contains(cfg.Mode.Tools, name) {
		return false
	}
	return !contains(cfg.Mode.Skip, name)
}

// Run executes a scan. targets are domains/URLs (or JS URLs with --js-list, or
// ignored with --local-dir). Cancelling ctx stops work but still writes the
// partial results gathered so far.
func Run(ctx context.Context, cfg *config.Config, targets []string, log *Logger) (*Result, error) {
	outDir := cfg.Output.OutDir
	if outDir == "" {
		outDir = "./jspecter-output"
	}
	if cfg.Output.KeepVersions {
		outDir = filepath.Join(outDir, cfg.ScanID)
	}
	jsDir := filepath.Join(outDir, "js")
	if err := os.MkdirAll(jsDir, 0o755); err != nil {
		return nil, fmt.Errorf("cannot create output directory %s: %w", outDir, err)
	}

	warnUnsupported(cfg, log)
	st := newStats()
	an := newAnalyzer(cfg, jsDir)

	var records []reporter.FileRecord
	var err error
	if cfg.Input.LocalDir != "" {
		records, err = runLocal(ctx, cfg, an, log)
	} else {
		records, err = runRemote(ctx, cfg, targets, an, st, log)
	}
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		log.Infof("[!] interrupted: writing the partial results gathered so far")
	}

	findings := an.results()
	written, warns, err := reporter.Write(outDir, findings, records, reporter.Options{
		Formats: cfg.Output.Formats, Export: cfg.Output.Export, ShowSecrets: cfg.Validation.ShowSecrets,
	})
	if err != nil {
		return nil, fmt.Errorf("writing results: %w", err)
	}
	for _, w := range warns {
		log.Infof("[!] %s", w)
	}
	printSummary(cfg, outDir, st, an, records, findings, written)
	return &Result{OutDir: outDir, Findings: findings, JSURLs: len(records)}, nil
}

func warnUnsupported(cfg *config.Config, log *Logger) {
	if cfg.Extraction.RulesPath != "" || len(cfg.Extraction.RulesOnly) > 0 {
		log.Infof("[!] --rules/--rules-only: custom YAML rules arrive in stage 5; using the built-in rules")
	}
	if cfg.Validation.Verify || cfg.Validation.Probe {
		log.Infof("[!] --verify/--probe are not implemented yet (stage 6); ignoring")
	}
	if cfg.Output.Notify != "" {
		log.Infof("[!] --notify is not implemented yet (stage 8); ignoring")
	}
	log.Infof("[*] built-in collectors: wayback, html (other sources via installed tools: gau, waybackurls, katana)")
	log.Infof("[*] chunk/sourcemap recovery and AST extraction arrive in later stages")
}

// ---------------------------------------------------------------------------
// remote scan
// ---------------------------------------------------------------------------

type target struct {
	Host  string
	Bases []string
}

func parseTargets(lines []string) []target {
	seen := map[string]bool{}
	var out []target
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		raw := f[0]
		var t target
		if strings.Contains(raw, "://") {
			u, err := url.Parse(raw)
			if err != nil || u.Host == "" {
				continue
			}
			t = target{Host: strings.ToLower(u.Hostname()), Bases: []string{u.Scheme + "://" + strings.ToLower(u.Host)}}
		} else {
			hp := strings.ToLower(strings.SplitN(raw, "/", 2)[0])
			h := scope.Host(hp)
			if h == "" {
				continue
			}
			t = target{Host: h, Bases: []string{"https://" + hp, "http://" + hp}}
		}
		if seen[t.Bases[0]] {
			continue
		}
		seen[t.Bases[0]] = true
		out = append(out, t)
	}
	return out
}

func buildHeaders(cfg *config.Config) (map[string]string, error) {
	h := map[string]string{}
	add := func(line string) error {
		k, v, err := config.ParseHeader(line)
		if err != nil {
			return err
		}
		h[strings.TrimSpace(k)] = strings.TrimSpace(v)
		return nil
	}
	if cfg.Request.AuthFile != "" {
		data, err := os.ReadFile(cfg.Request.AuthFile)
		if err != nil {
			return nil, fmt.Errorf("--auth-file: %w", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if err := add(line); err != nil {
				return nil, fmt.Errorf("--auth-file: %w", err)
			}
		}
	}
	for _, line := range cfg.Request.Headers {
		if err := add(line); err != nil {
			return nil, err
		}
	}
	if cfg.Request.Cookie != "" {
		h["Cookie"] = cfg.Request.Cookie
	}
	return h, nil
}

func runRemote(ctx context.Context, cfg *config.Config, lines []string, an *analyzer, st *stats, log *Logger) ([]reporter.FileRecord, error) {
	var allow []string
	if cfg.Filtering.Allowlist != "" {
		a, err := processor.LoadAllowlist(cfg.Filtering.Allowlist)
		if err != nil {
			return nil, fmt.Errorf("--allowlist: %w", err)
		}
		allow = a
	}
	hdr, err := buildHeaders(cfg)
	if err != nil {
		return nil, err
	}

	jsMode := cfg.Input.JSListFile != ""
	var tg []target
	var hosts []string
	if jsMode {
		for _, l := range lines {
			if f := strings.Fields(l); len(f) > 0 {
				hosts = append(hosts, scope.Host(f[0]))
			}
		}
	} else {
		tg = parseTargets(lines)
		if len(tg) == 0 {
			return nil, fmt.Errorf("no valid targets found in the input")
		}
		for _, t := range tg {
			hosts = append(hosts, t.Host)
		}
	}

	policy, err := scope.NewPolicy(hosts, cfg.Input.ScopeFile, cfg.Input.ExcludeScopeFile, cfg.Collection.Subdomains)
	if err != nil {
		return nil, err
	}

	lim := fetcher.NewLimiter(cfg.Performance.Rate)
	defer lim.Stop()
	timeout := time.Duration(cfg.Request.TimeoutSeconds) * time.Second
	maxMB := cfg.Performance.MaxSizeMB
	if maxMB <= 0 {
		maxMB = 10
	}
	site, err := fetcher.New(fetcher.Options{
		Timeout: timeout, Retries: cfg.Request.Retries, Headers: hdr, UserAgent: cfg.Request.UserAgent,
		Proxy: cfg.Request.Proxy, Insecure: cfg.Request.Insecure, FollowRedirects: cfg.Request.FollowRedirects,
		MaxBytes: int64(maxMB) << 20, Delay: time.Duration(cfg.Performance.DelayMS) * time.Millisecond,
		Limiter: lim, InScope: policy.Allowed,
	})
	if err != nil {
		return nil, err
	}
	// The archive client never receives the target's cookies/headers.
	archive, err := fetcher.New(fetcher.Options{
		Timeout: timeout, Retries: cfg.Request.Retries, UserAgent: cfg.Request.UserAgent,
		Proxy: cfg.Request.Proxy, FollowRedirects: true, Limiter: lim,
	})
	if err != nil {
		return nil, err
	}

	set := processor.NewURLSet()
	accept := func(raw, source string) {
		clean, _, ok := processor.Normalize(raw)
		if !ok {
			return
		}
		u, err := url.Parse(clean)
		if err != nil {
			return
		}
		st.inc("seen")
		if !policy.Allowed(u.Hostname()) {
			st.inc("out-of-scope")
			return
		}
		if !processor.IsJS(clean, cfg.Filtering.Ext) {
			st.inc("not-js")
			return
		}
		if !cfg.Filtering.NoVendorFilter && processor.IsVendor(clean, allow) {
			st.inc("vendor")
			return
		}
		st.inc("src:" + source)
		set.Add(clean, source)
	}

	if jsMode {
		for _, l := range lines {
			if f := strings.Fields(l); len(f) > 0 {
				accept(f[0], "js-list")
			}
		}
	} else {
		active := activeWrappers(cfg, log)
		collectAll(ctx, cfg, tg, policy, site, archive, active, accept, hdr, st, log, set)
	}
	st.set("urls", set.Len())
	entries := set.Entries()
	log.Infof("[*] %d unique in-scope JS URL(s) to fetch", len(entries))
	if len(entries) == 0 {
		return nil, nil
	}
	return fetchAll(ctx, cfg, site, entries, an, log), nil
}

func activeWrappers(cfg *config.Config, log *Logger) []wrappers.Wrapper {
	if cfg.Mode.NativeOnly || cfg.Mode.Mode == "quick" {
		return nil
	}
	sel, unknown := wrappers.Select(cfg.Mode.Tools, cfg.Mode.Skip)
	for _, u := range unknown {
		log.Infof("[!] unknown tool name %q in --tools/--skip", u)
	}
	var active []wrappers.Wrapper
	var missing, used []string
	for _, w := range sel {
		if !w.IsInstalled() {
			missing = append(missing, w.Name())
			continue
		}
		if crawlerTools[w.Name()] && !(cfg.Crawling.Crawl || cfg.Mode.Mode == "deep") {
			continue // crawlers only run with --crawl or --mode deep
		}
		active = append(active, w)
		used = append(used, w.Name())
	}
	if len(used) > 0 {
		log.Infof("[*] external tools: %s", strings.Join(used, ", "))
	}
	if len(missing) > 0 {
		log.Infof("[*] not installed (skipped): %s  (run: jspecter doctor)", strings.Join(missing, ", "))
	}
	if !cfg.Crawling.Crawl && cfg.Mode.Mode != "deep" {
		log.Infof("[*] live crawling is off: add --crawl to use katana")
	}
	return active
}

func collectAll(ctx context.Context, cfg *config.Config, tg []target, policy *scope.Policy, site, archive *fetcher.Client,
	active []wrappers.Wrapper, accept func(string, string), hdr map[string]string, st *stats, log *Logger, set *processor.URLSet) {

	workers := cfg.Performance.Threads
	if workers > 8 {
		workers = 8
	}
	if workers < 1 {
		workers = 1
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	var dmu sync.Mutex
	done := 0
	total := 0
	for _, t := range tg {
		if policy.Allowed(t.Host) {
			total++
		}
	}
	skipped := len(tg) - total
	for _, t := range tg {
		if ctx.Err() != nil {
			break
		}
		if !policy.Allowed(t.Host) {
			log.Debugf("[-] target %s is not in scope, skipping", t.Host)
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(t target) {
			defer wg.Done()
			defer func() { <-sem }()
			collectTarget(ctx, cfg, t, site, archive, active, accept, hdr, log)
			dmu.Lock()
			done++
			n := done
			dmu.Unlock()
			log.Infof("[*] collected %d/%d targets (%d unique JS URLs so far)", n, total, set.Len())
		}(t)
	}
	wg.Wait()
	if skipped > 0 {
		st.set("targets-skipped", skipped)
		log.Infof("[!] %d target(s) skipped because they are not in your scope file", skipped)
	}
}

func collectTarget(ctx context.Context, cfg *config.Config, t target, site, archive *fetcher.Client,
	active []wrappers.Wrapper, accept func(string, string), hdr map[string]string, log *Logger) {

	if enabled(cfg, "wayback") && !cfg.Collection.NoWayback {
		urls, err := collector.Wayback(ctx, archive, t.Host, cfg.Collection.Subdomains, cfg.Collection.Since, cfg.Collection.MaxURLs)
		if err != nil {
			log.Debugf("[-] wayback %s: %v", t.Host, err)
		}
		for _, u := range urls {
			accept(u, "wayback")
		}
	}
	if enabled(cfg, "html") {
		urls, err := collector.HTMLScripts(ctx, site, t.Bases)
		if err != nil {
			log.Debugf("[-] html %s: %v", t.Host, err)
		}
		for _, u := range urls {
			accept(u, "html")
		}
	}
	for _, w := range active {
		if ctx.Err() != nil {
			return
		}
		in := wrappers.Input{
			Timeout: time.Duration(cfg.Request.TimeoutSeconds) * time.Second, Retries: cfg.Request.Retries,
			Headers: hdr, Cookie: cfg.Request.Cookie, Proxy: cfg.Request.Proxy, UA: cfg.Request.UserAgent,
			Insecure: cfg.Request.Insecure, Depth: cfg.Crawling.Depth, RateLimit: cfg.Performance.Rate,
			Headless: cfg.Crawling.Headless, Subdomains: cfg.Collection.Subdomains,
		}
		if crawlerTools[w.Name()] {
			in.Targets = []string{t.Bases[0]}
		} else {
			in.Targets = []string{t.Host}
		}
		found, err := w.Run(ctx, in)
		if err != nil {
			log.Debugf("[-] %s %s: %v", w.Name(), t.Host, err)
		}
		for _, f := range found {
			accept(f.Value, w.Name())
		}
	}
}

func fetchAll(ctx context.Context, cfg *config.Config, site *fetcher.Client, entries []*processor.Entry, an *analyzer, log *Logger) []reporter.FileRecord {
	workers := cfg.Performance.Threads
	if workers > 100 {
		workers = 100
	}
	if workers < 1 {
		workers = 1
	}
	jobs := make(chan *processor.Entry)
	var mu sync.Mutex
	var recs []reporter.FileRecord
	var wg sync.WaitGroup
	done := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for e := range jobs {
				rec := reporter.FileRecord{URL: e.URL, Sources: e.Sources}
				resp, err := site.Get(ctx, e.URL)
				switch {
				case err != nil:
					rec.Note = "error: " + err.Error()
				case resp.Status != 200:
					rec.Status = resp.Status
					rec.Note = fmt.Sprintf("HTTP %d", resp.Status)
				default:
					rec.Status = resp.Status
					rec.Size = len(resp.Body)
					rec = an.process(rec, resp.Body, true)
				}
				mu.Lock()
				recs = append(recs, rec)
				done++
				n := done
				mu.Unlock()
				if n%25 == 0 || n == len(entries) {
					log.Infof("[*] fetched %d/%d JS files", n, len(entries))
				}
			}
		}()
	}
feed:
	for _, e := range entries {
		select {
		case jobs <- e:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	return recs
}

// ---------------------------------------------------------------------------
// local-dir scan
// ---------------------------------------------------------------------------

func runLocal(ctx context.Context, cfg *config.Config, an *analyzer, log *Logger) ([]reporter.FileRecord, error) {
	var paths []string
	err := filepath.WalkDir(cfg.Input.LocalDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if processor.HasExt(p, cfg.Filtering.Ext) {
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	log.Infof("[*] %d local JS file(s) to analyze in %s", len(paths), cfg.Input.LocalDir)
	maxBytes := int64(cfg.Performance.MaxSizeMB) << 20
	if maxBytes <= 0 {
		maxBytes = 10 << 20
	}
	var recs []reporter.FileRecord
	for _, p := range paths {
		if ctx.Err() != nil {
			break
		}
		rec := reporter.FileRecord{URL: "file://" + filepath.ToSlash(p), Sources: []string{"local"}}
		info, err := os.Stat(p)
		if err != nil {
			rec.Note = "error: " + err.Error()
			recs = append(recs, rec)
			continue
		}
		if info.Size() > maxBytes {
			rec.Note = "skipped: larger than --max-size"
			recs = append(recs, rec)
			continue
		}
		body, err := os.ReadFile(p)
		if err != nil {
			rec.Note = "error: " + err.Error()
			recs = append(recs, rec)
			continue
		}
		rec.Status = 200
		rec.Size = len(body)
		rec.LocalFile = p
		recs = append(recs, an.process(rec, body, false))
	}
	return recs, nil
}

// ---------------------------------------------------------------------------
// analysis: hash, dedupe, save, extract
// ---------------------------------------------------------------------------

type analyzer struct {
	cfg      *config.Config
	jsDir    string
	opt      extractor.Options
	minRank  int
	mu       sync.Mutex
	seen     map[string]string // content hash -> first URL
	findings []model.Finding
	uniq     int
	dups     int
	html     int
}

func newAnalyzer(cfg *config.Config, jsDir string) *analyzer {
	cats := map[string]bool{}
	for _, c := range cfg.Extraction.Extract {
		cats[c] = true
	}
	min := confRank[model.Confidence(cfg.Filtering.MinConfidence)]
	if min == 0 {
		min = 1
	}
	return &analyzer{
		cfg: cfg, jsDir: jsDir, minRank: min, seen: map[string]string{},
		opt: extractor.Options{
			Categories:    cats,
			MinEntropy:    cfg.Validation.Entropy,
			RedactSecrets: !cfg.Validation.ShowSecrets,
		},
	}
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func fileName(hash, rawURL string) string {
	base := "file"
	if u, err := url.Parse(rawURL); err == nil {
		if b := path.Base(u.Path); b != "" && b != "." && b != "/" {
			base = b
		}
	}
	base = unsafeName.ReplaceAllString(base, "_")
	if len(base) > 80 {
		base = base[len(base)-80:]
	}
	return hash[:12] + "_" + base
}

func looksLikeHTML(body []byte) bool {
	n := len(body)
	if n > 512 {
		n = 512
	}
	s := bytes.TrimLeft(body[:n], " \t\r\n\uFEFF")
	return len(s) > 0 && s[0] == '<'
}

// process hashes, dedupes, optionally saves, and extracts from one file body.
func (a *analyzer) process(rec reporter.FileRecord, body []byte, save bool) reporter.FileRecord {
	if len(body) == 0 {
		rec.Note = "empty body"
		return rec
	}
	if looksLikeHTML(body) {
		a.mu.Lock()
		a.html++
		a.mu.Unlock()
		rec.Note = "skipped: HTML response (soft 404 or login page)"
		return rec
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	rec.Hash = hash

	a.mu.Lock()
	if first, ok := a.seen[hash]; ok {
		a.dups++
		a.mu.Unlock()
		rec.Note = "duplicate content of " + first
		return rec
	}
	a.seen[hash] = rec.URL
	a.uniq++
	a.mu.Unlock()

	if save {
		local := filepath.Join(a.jsDir, fileName(hash, rec.URL))
		if err := os.WriteFile(local, body, 0o644); err == nil {
			rec.LocalFile = local
		}
	}

	matches := extractor.Extract(string(body), a.opt)

	// A secret can appear in the snippet (or value) of a non-secret finding,
	// e.g. an endpoint on the same line. Redact every detected secret across
	// all findings so it never reaches a reporter, not just the secret row.
	redact := func(s string) string { return s }
	if !a.cfg.Validation.ShowSecrets {
		type secretPair struct{ raw, masked string }
		var secrets []secretPair
		for _, m := range matches {
			if m.Type == model.TypeSecret {
				masked := model.Finding{Type: model.TypeSecret, Value: m.Value}.Masked(false)
				secrets = append(secrets, secretPair{raw: m.Value, masked: masked})
			}
		}
		// Longest first so a secret that contains another is masked whole.
		sort.SliceStable(secrets, func(i, j int) bool { return len(secrets[i].raw) > len(secrets[j].raw) })
		redact = func(s string) string {
			for _, p := range secrets {
				if p.raw != "" {
					s = strings.ReplaceAll(s, p.raw, p.masked)
				}
			}
			return s
		}
	}

	var batch []model.Finding
	for _, m := range matches {
		if confRank[m.Confidence] < a.minRank {
			continue
		}
		value := m.Value
		if m.Type != model.TypeSecret {
			value = redact(value)
		}
		f := model.NewFinding(a.cfg.ScanID, m.Type, value, rec.URL, m.RuleID, m.Line)
		f.FileHash = hash
		f.LocalFile = rec.LocalFile
		f.Snippet = redact(m.Snippet)
		f.Confidence = m.Confidence
		f.Score = float64(confRank[m.Confidence] * 3)
		f.AddTool("native")
		batch = append(batch, f)
	}
	a.mu.Lock()
	a.findings = append(a.findings, batch...)
	a.mu.Unlock()
	return rec
}

func (a *analyzer) results() []model.Finding {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]model.Finding, len(a.findings))
	copy(out, a.findings)
	return out
}

// ---------------------------------------------------------------------------
// summary
// ---------------------------------------------------------------------------

func printSummary(cfg *config.Config, outDir string, st *stats, an *analyzer, recs []reporter.FileRecord, findings []model.Finding, written []string) {
	if cfg.Output.Silent {
		for _, f := range findings {
			fmt.Printf("%s\t%s\t%s:%d\n", f.Type, f.Masked(cfg.Validation.ShowSecrets), f.SourceURL, f.Line)
		}
		return
	}
	an.mu.Lock()
	uniq, dups, html := an.uniq, an.dups, an.html
	an.mu.Unlock()
	failed := len(recs) - uniq - dups - html

	var srcs []string
	st.mu.Lock()
	for k, v := range st.n {
		if strings.HasPrefix(k, "src:") {
			srcs = append(srcs, fmt.Sprintf("%s=%d", strings.TrimPrefix(k, "src:"), v))
		}
	}
	st.mu.Unlock()
	sort.Strings(srcs)

	counts := map[model.FindingType]int{}
	for _, f := range findings {
		counts[f.Type]++
	}

	fmt.Println()
	fmt.Println("==== JSpecter results ====")
	fmt.Printf("JS URLs found (in scope): %d", st.get("urls"))
	if len(srcs) > 0 {
		fmt.Printf("   [%s]", strings.Join(srcs, ", "))
	}
	fmt.Println()
	fmt.Printf("Dropped: %d out-of-scope, %d non-JS, %d vendor libraries\n", st.get("out-of-scope"), st.get("not-js"), st.get("vendor"))
	fmt.Printf("Fetched & analyzed: %d unique files | duplicates: %d | HTML/soft-404: %d | failed/non-200: %d\n", uniq, dups, html, failed)
	fmt.Printf("Findings: %d total", len(findings))
	types := make([]string, 0, len(counts))
	for t := range counts {
		types = append(types, string(t))
	}
	sort.Strings(types)
	for _, t := range types {
		fmt.Printf(" | %s: %d", t, counts[model.FindingType(t)])
	}
	fmt.Println()

	secrets := 0
	for _, f := range findings {
		if f.Type != model.TypeSecret {
			continue
		}
		if secrets == 0 {
			fmt.Println("\nSecrets (masked unless --show-secrets):")
		}
		if secrets >= 25 {
			fmt.Println("  ... more in secrets.txt")
			break
		}
		secrets++
		fmt.Printf("  [%s] %-18s %s  %s:%d\n", f.Confidence, f.RuleID, f.Masked(cfg.Validation.ShowSecrets), f.SourceURL, f.Line)
	}

	fmt.Printf("\nResults saved to: %s\n", outDir)
	for _, w := range written {
		fmt.Printf("  %s\n", w)
	}
	fmt.Printf("  js/   (downloaded JS files)\n")

	if st.get("urls") == 0 {
		fmt.Println("\nNo JS URLs were found. Things to check:")
		fmt.Println("  - Is your scope file too narrow? URLs outside it are dropped (see the 'Dropped' line).")
		fmt.Println("  - Run `jspecter doctor` and install gau/waybackurls/katana for more coverage.")
		fmt.Println("  - Add --crawl to run katana, or -v to see why each source returned nothing.")
		fmt.Println("  - Wayback may be slow or empty for small sites; the homepage parser only sees public pages.")
	}
}
