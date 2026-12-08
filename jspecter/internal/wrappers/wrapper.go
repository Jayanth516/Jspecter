// Package wrappers defines the single Go interface every external tool
// (gau, katana, jsluice, trufflehog, ...) implements. Wrappers detect the
// binary, run it with sane timeouts/retries, parse its (version-dependent)
// output and normalize everything into []model.Finding.
//
// Missing tools are never fatal: the registry simply skips them and the
// doctor subcommand reports what to install. JSpecter must work with zero
// external tools via its native collectors and extractors.
package wrappers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jspecter/jspecter/internal/model"
)

// NormalizedResult is the spec name for the unified output record.
// Wrappers convert their tool's raw output into this type.
type NormalizedResult = model.Finding

// Input carries everything a wrapper may need to run its tool.
// It is populated by the pipeline from the validated Config.
type Input struct {
	Targets []string // domains or URLs to feed the tool

	WorkDir string // scratch dir for temp files the tool writes

	// Request settings (mirrors cfg.Request)
	Timeout  time.Duration
	Retries  int
	Headers  map[string]string
	Cookie   string
	Proxy    string
	UA       string
	Insecure bool

	// Crawl/collection settings used by crawler wrappers (katana, ...).
	Depth      int
	RateLimit  float64 // requests per second
	Headless   bool
	Subdomains bool

	// ExtraArgs lets power users append tool-specific args via --tools
	// config, e.g. katana: ["-xhr"].
	ExtraArgs []string

	// Progress, if set, receives one-line status updates while the tool runs.
	Progress func(format string, args ...any)
}

func (in Input) logf(format string, args ...any) {
	if in.Progress != nil {
		in.Progress(format, args...)
	}
}

// Wrapper is the only contract an external tool integration must satisfy.
type Wrapper interface {
	// Name is the canonical lowercase tool name used in --tools/--skip,
	// in findings' ToolsDetectedBy, and in doctor output.
	Name() string

	// IsInstalled reports whether the binary is on PATH.
	IsInstalled() bool

	// Version returns the tool's version string; may be "" for tools that
	// have no --version. Parsers use it to branch on output format changes.
	Version() (string, error)

	// Run executes the tool on in.Targets and returns normalized findings.
	// Implementations must honor ctx cancellation and never panic on
	// malformed output: bad lines are logged and skipped.
	Run(ctx context.Context, in Input) ([]NormalizedResult, error)
}

// ErrNotInstalled is returned by Run when the binary is missing; the pipeline
// turns this into a warning, not a failure.
var ErrNotInstalled = errors.New("wrapper binary not found on PATH")

// ---------------------------------------------------------------------------
// Base: shared plumbing so each wrapper only writes discovery + parsing.
// ---------------------------------------------------------------------------

// Base embeds the common fields and provides Exec with timeout + retry.
type Base struct {
	ToolName   string        // e.g. "gau"
	Binary     string        // binary to look up, defaults to ToolName
	InstallCmd string        // shown by `jspecter doctor`, e.g. "go install -v github.com/lc/gau/v2/cmd/gau@latest"
	RunTimeout time.Duration // per-invocation timeout (0 = 10m default)
	RunRetries int           // 0 = no retries

	// VersionArgs overrides how the version is probed (default: --version).
	// Go embedding has no virtual dispatch, so tools that use "-version" or
	// "version" set this field instead of overriding a method.
	VersionArgs []string
	// WorkDir is the directory the tool runs in (default: os.TempDir()).
	WorkDir string
}

// Name implements Wrapper.
func (b *Base) Name() string { return b.ToolName }

// IsInstalled implements Wrapper.
func (b *Base) IsInstalled() bool {
	_, err := exec.LookPath(b.bin())
	return err == nil
}

// Version implements Wrapper: runs "<bin> <verArgs>" and trims the output.
// Tools that fail --version return ("", nil) — not an error.
func (b *Base) Version() (string, error) {
	bin, err := exec.LookPath(b.bin())
	if err != nil {
		return "", ErrNotInstalled
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stdout, stderr, err := b.run(ctx, bin, b.versionArgs(), "")
	if err != nil {
		return "", nil // version probing is best-effort
	}
	// Several tools (e.g. ProjectDiscovery's) print their version to stderr.
	if v := firstLine(stdout); v != "" {
		return v, nil
	}
	return firstLine(stderr), nil
}

func (b *Base) bin() string {
	if b.Binary != "" {
		return b.Binary
	}
	return b.ToolName
}

func (b *Base) versionArgs() []string {
	if len(b.VersionArgs) > 0 {
		return b.VersionArgs
	}
	return []string{"--version"}
}

func (b *Base) timeout() time.Duration {
	if b.RunTimeout > 0 {
		return b.RunTimeout
	}
	return 10 * time.Minute
}

// Exec runs the binary with retries and exponential backoff, streaming stdin
// and capturing stdout. It is the only place wrappers shell out.
func (b *Base) Exec(ctx context.Context, args []string, stdin string) ([]byte, error) {
	bin, err := exec.LookPath(b.bin())
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrNotInstalled, b.bin())
	}
	attempts := b.RunRetries + 1
	var lastErr error
	var out []byte
	for i := 0; i < attempts; i++ {
		if i > 0 {
			backoff := time.Duration(1<<uint(i-1)) * time.Second // 1s, 2s, 4s...
			select {
			case <-ctx.Done():
				return out, ctx.Err()
			case <-time.After(backoff):
			}
		}
		out, lastErr = b.exec(ctx, bin, args, stdin)
		if lastErr == nil {
			return out, nil
		}
	}
	// Partial stdout is returned with the error: tools that time out or exit
	// non-zero have often already printed useful results.
	return out, lastErr
}

func (b *Base) exec(ctx context.Context, bin string, args []string, stdin string) ([]byte, error) {
	stdout, stderr, err := b.run(ctx, bin, args, stdin)
	if err != nil {
		if msg := strings.TrimSpace(string(stderr)); msg != "" {
			if len(msg) > 500 {
				msg = msg[:500] + "..."
			}
			err = fmt.Errorf("%w: %s", err, msg)
		}
	}
	return stdout, err
}

// run executes the binary and returns stdout and stderr separately.
func (b *Base) run(ctx context.Context, bin string, args []string, stdin string) ([]byte, []byte, error) {
	cctx, cancel := context.WithTimeout(ctx, b.timeout())
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Dir = b.WorkDir
	if cmd.Dir == "" {
		cmd.Dir = os.TempDir() // portable; keeps tools from writing into the cwd
	}
	if stdin != "" {
		cmd.Stdin = bytes.NewBufferString(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func firstLine(b []byte) string {
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte{'\n'}) {
		if len(bytes.TrimSpace(l)) > 0 {
			return string(bytes.TrimSpace(l))
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Registry: global set of wrappers, safe for concurrent registration during
// package init. The pipeline iterates All() and runs each wrapper in its own
// goroutine; doctor prints All() as a table.
// ---------------------------------------------------------------------------

type registry struct {
	mu    sync.RWMutex
	items map[string]Wrapper
	order []string // registration order for stable output
}

var globalRegistry = &registry{items: map[string]Wrapper{}}

// Register adds a wrapper to the global registry. Panics on duplicate names
// — that is a programming error caught at build/test time.
func Register(w Wrapper) {
	globalRegistry.mu.Lock()
	defer globalRegistry.mu.Unlock()
	if _, dup := globalRegistry.items[w.Name()]; dup {
		panic(fmt.Sprintf("wrappers: duplicate registration for %q", w.Name()))
	}
	globalRegistry.items[w.Name()] = w
	globalRegistry.order = append(globalRegistry.order, w.Name())
}

// Get returns the wrapper registered under name.
func Get(name string) (Wrapper, bool) {
	globalRegistry.mu.RLock()
	defer globalRegistry.mu.RUnlock()
	w, ok := globalRegistry.items[name]
	return w, ok
}

// All returns every registered wrapper sorted by name.
func All() []Wrapper {
	globalRegistry.mu.RLock()
	defer globalRegistry.mu.RUnlock()
	out := make([]Wrapper, 0, len(globalRegistry.items))
	for _, name := range globalRegistry.order {
		out = append(out, globalRegistry.items[name])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// Select filters All() by --tools (include list; empty = all) and --skip.
// Unknown names in either list are returned as (name, false) so the caller
// can warn the user instead of silently ignoring a typo.
func Select(include, skip []string) ([]Wrapper, []string) {
	all := All()
	unknown := []string{}
	if len(include) == 0 && len(skip) == 0 {
		return all, unknown
	}
	want := map[string]bool{}
	for _, n := range include {
		want[n] = true
	}
	for _, n := range include {
		if _, ok := Get(n); !ok && !builtinNativeName(n) {
			unknown = append(unknown, n)
		}
	}
	for _, n := range skip {
		if _, ok := Get(n); !ok && !builtinNativeName(n) {
			unknown = append(unknown, n)
		}
	}
	var out []Wrapper
	for _, w := range all {
		if len(include) > 0 && !want[w.Name()] {
			continue
		}
		if contains(skip, w.Name()) {
			continue
		}
		out = append(out, w)
	}
	return out, unknown
}

// builtinNativeName lists native engine names that --tools/--skip accept but
// which have no external binary (handled by JSpecter itself).
func builtinNativeName(n string) bool {
	switch n {
	case "wayback", "commoncrawl", "otx", "urlscan", "html", "chunks",
		"sourcemaps", "native-extract":
		return true
	}
	return false
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
