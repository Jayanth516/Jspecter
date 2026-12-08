package model

import (
	"strings"
	"testing"
)

func TestFindingKeyIsStableAcrossTools(t *testing.T) {
	a := NewFinding("scan1", TypeSecret, "AKIA1234", "https://x/y.js", "aws-access-key", 12)
	b := NewFinding("scan2", TypeSecret, "AKIA1234", "https://x/y.js", "aws-access-key", 12)
	if a.Key() != b.Key() {
		t.Fatalf("same finding must produce the same dedupe key:\n%q\n%q", a.Key(), b.Key())
	}
	if a.ID != b.ID {
		t.Fatalf("cross-scan ID must be stable for diff/monitor matching: %s vs %s", a.ID, b.ID)
	}
}

func TestFindingKeyDiffersOnChange(t *testing.T) {
	base := NewFinding("s", TypeSecret, "AKIA1234", "https://x/y.js", "aws-access-key", 12)
	sameTypeDiffValue := NewFinding("s", TypeSecret, "AKIA5678", "https://x/y.js", "aws-access-key", 12)
	if base.Key() == sameTypeDiffValue.Key() {
		t.Fatal("different values must not share a dedupe key")
	}
}

func TestAddToolMergesNotDuplicates(t *testing.T) {
	f := NewFinding("s", TypeEndpoint, "/api/v1", "https://x/a.js", "", 0)
	f.AddTool("gau")
	f.AddTool("katana")
	f.AddTool("gau") // duplicate must be ignored
	if len(f.ToolsDetectedBy) != 2 {
		t.Fatalf("want 2 tools, got %v", f.ToolsDetectedBy)
	}
	if f.ToolsDetectedBy[0] != "gau" || f.ToolsDetectedBy[1] != "katana" {
		t.Fatalf("tools must be sorted for stable output: %v", f.ToolsDetectedBy)
	}
}

func TestMasked(t *testing.T) {
	f := NewFinding("s", TypeSecret, "sk_live_abcdefgh12345678", "", "", 0)
	masked := f.Masked(false)
	if masked == f.Value {
		t.Fatal("secrets must be masked by default")
	}
	if f.Masked(true) != f.Value {
		t.Fatal("--show-secrets must reveal the value")
	}
	e := NewFinding("s", TypeEndpoint, "/api/v1/users", "", "", 0)
	if e.Masked(false) != e.Value {
		t.Fatal("non-secret types must never be masked")
	}
}

func TestMaskedHidesShortSecrets(t *testing.T) {
	short := NewFinding("s", TypeSecret, "abc12345", "", "", 0)
	if m := short.Masked(false); strings.Contains(m, "abc") {
		t.Fatalf("short secrets must be fully masked, got %q", m)
	}
	mid := NewFinding("s", TypeSecret, "abcdefghijklmnop", "", "", 0) // 16 chars
	if m := mid.Masked(false); len(m) >= len(mid.Value) || strings.Contains(m, "cdefghijklmn") {
		t.Fatalf("medium secrets must hide the middle, got %q", m)
	}
}
