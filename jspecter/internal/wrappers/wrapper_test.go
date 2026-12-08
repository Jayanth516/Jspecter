package wrappers

import (
	"context"
	"os/exec"
	"strings"
	"testing"
)

// stdout must never contain stderr noise, or parsers would read warnings as data.
func TestExecKeepsStderrOutOfStdout(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	b := &Base{ToolName: "sh"}
	out, err := b.Exec(context.Background(), []string{"-c", "echo data; echo warning 1>&2"}, "")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSpace(string(out))
	if got != "data" {
		t.Fatalf("stdout must be exactly %q, got %q", "data", got)
	}
}

func TestVersionArgsOverride(t *testing.T) {
	b := &Base{ToolName: "x"}
	if a := b.versionArgs(); len(a) != 1 || a[0] != "--version" {
		t.Fatalf("default must be --version, got %v", a)
	}
	b.VersionArgs = []string{"-version"}
	if a := b.versionArgs(); a[0] != "-version" {
		t.Fatalf("override ignored: %v", a)
	}
}
