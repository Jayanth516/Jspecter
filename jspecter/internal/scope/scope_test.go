package scope

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMatcher(t *testing.T) {
	m := NewMatcher()
	for _, e := range []string{"app.example.com", "*.corp.io", "re:^api[0-9]+\\.test\\.org$", "# comment", ""} {
		if err := m.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	yes := []string{"app.example.com", "APP.example.com:8443", "https://app.example.com/x.js", "corp.io", "a.b.corp.io", "api7.test.org"}
	no := []string{"example.com", "evil-app.example.com", "xcorp.io", "api.test.org", ""}
	for _, h := range yes {
		if !m.Match(h) {
			t.Errorf("%q should match", h)
		}
	}
	for _, h := range no {
		if m.Match(h) {
			t.Errorf("%q should not match", h)
		}
	}
}

func TestPolicyImplicitAndExclude(t *testing.T) {
	p, err := NewPolicy([]string{"app.example.com"}, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Allowed("app.example.com") || p.Allowed("cdn.example.com") || p.Allowed("x.app.example.com") {
		t.Fatal("implicit scope must be exactly the targets")
	}
	p, _ = NewPolicy([]string{"app.example.com"}, "", "", true)
	if !p.Allowed("x.app.example.com") {
		t.Fatal("--subdomains must include subdomains of targets")
	}

	dir := t.TempDir()
	inc := filepath.Join(dir, "scope.txt")
	exc := filepath.Join(dir, "out.txt")
	os.WriteFile(inc, []byte("*.example.com\n"), 0o600)
	os.WriteFile(exc, []byte("admin.example.com\n"), 0o600)
	p, err = NewPolicy(nil, inc, exc, false)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Allowed("cdn.example.com") || p.Allowed("admin.example.com") || p.Allowed("other.org") {
		t.Fatal("include/exclude files not honored")
	}
}

func TestMissingScopeFileIsAnError(t *testing.T) {
	if _, err := NewPolicy(nil, "/nonexistent/scope.txt", "", false); err == nil {
		t.Fatal("missing scope file must be an error")
	}
}
