package wrappers

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/jspecter/jspecter/internal/model"
)

// urlTool wraps a tool that prints one URL per line (gau, waybackurls,
// katana). build returns the argument list and optional stdin for one target.
type urlTool struct {
	Base
	build func(in Input, target string) ([]string, string)
}

// Run executes the tool once per target and parses URLs from its stdout.
// Partial output is kept even when the tool exits non-zero or times out.
func (t *urlTool) Run(ctx context.Context, in Input) ([]NormalizedResult, error) {
	if !t.IsInstalled() {
		return nil, ErrNotInstalled
	}
	var res []NormalizedResult
	var firstErr error
	for _, target := range in.Targets {
		if ctx.Err() != nil {
			break
		}
		args, stdin := t.build(in, target)
		in.logf("%s: %s", t.ToolName, target)
		out, err := t.Exec(ctx, args, stdin)
		res = append(res, ParseURLLines(t.ToolName, out)...)
		if err != nil && len(out) == 0 && firstErr == nil {
			firstErr = err
		}
	}
	if len(res) > 0 {
		return res, nil
	}
	return res, firstErr
}

// ParseURLLines turns "one URL per line" tool output into findings. Lines
// that are not http(s) URLs (banners, warnings) are skipped.
func ParseURLLines(tool string, out []byte) []NormalizedResult {
	var res []NormalizedResult
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		u := f[0]
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			continue
		}
		fnd := model.NewFinding("", model.TypeJSFile, u, u, tool, 0)
		fnd.AddTool(tool)
		res = append(res, fnd)
	}
	return res
}

func katanaArgs(in Input, target string) ([]string, string) {
	depth := in.Depth
	if depth <= 0 {
		depth = 3
	}
	args := []string{"-u", target, "-silent", "-jc", "-d", strconv.Itoa(depth)}
	if in.RateLimit >= 1 {
		args = append(args, "-rl", strconv.Itoa(int(in.RateLimit)))
	}
	if in.Headless {
		args = append(args, "-headless")
	}
	if in.Proxy != "" {
		args = append(args, "-proxy", in.Proxy)
	}
	for k, v := range in.Headers {
		args = append(args, "-H", k+": "+v)
	}
	return args, ""
}

func init() {
	Register(&urlTool{
		Base: Base{ToolName: "gau", InstallCmd: "go install github.com/lc/gau/v2/cmd/gau@latest", RunTimeout: 5 * time.Minute},
		build: func(in Input, target string) ([]string, string) {
			args := []string{"--threads", "5"}
			if in.Subdomains {
				args = append(args, "--subs")
			}
			return append(args, target), ""
		},
	})
	Register(&urlTool{
		Base: Base{ToolName: "waybackurls", InstallCmd: "go install github.com/tomnomnom/waybackurls@latest", RunTimeout: 5 * time.Minute},
		build: func(in Input, target string) ([]string, string) {
			var args []string
			if !in.Subdomains {
				args = append(args, "-no-subs")
			}
			return args, target + "\n"
		},
	})
	Register(&urlTool{
		Base:  Base{ToolName: "katana", InstallCmd: "go install github.com/projectdiscovery/katana/cmd/katana@latest", RunTimeout: 10 * time.Minute, VersionArgs: []string{"-version"}},
		build: katanaArgs,
	})
}
