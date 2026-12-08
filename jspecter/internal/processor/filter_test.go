package processor

import "testing"

func TestNormalizeAndSet(t *testing.T) {
	s := NewURLSet()
	if !s.Add("https://App.Example.com/static/app.js?v=1", "wayback") {
		t.Fatal("first add must be new")
	}
	if s.Add("http://app.example.com/static/app.js?v=2#x", "gau") {
		t.Fatal("same host+path must dedupe across scheme/query")
	}
	if s.Add("not a url", "x") {
		t.Fatal("garbage must be rejected")
	}
	e := s.Entries()
	if len(e) != 1 || len(e[0].Sources) != 2 {
		t.Fatalf("want 1 entry with 2 sources, got %+v", e)
	}
}

func TestIsJSAndVendor(t *testing.T) {
	exts := []string{"js", "mjs", "map"}
	if !IsJS("https://x.com/a/b.js?v=3", exts) || !IsJS("https://x.com/a.js.map", exts) || IsJS("https://x.com/a.css", exts) {
		t.Fatal("IsJS wrong")
	}
	for _, v := range []string{"https://x.com/jquery.min.js", "https://x.com/js/react-dom.production.min.js", "https://x.com/analytics.js"} {
		if !IsVendor(v, nil) {
			t.Errorf("%s should be vendor", v)
		}
	}
	for _, v := range []string{"https://x.com/reactions.js", "https://x.com/main.js", "https://x.com/vuex-store.js"} {
		if IsVendor(v, nil) {
			t.Errorf("%s must not be vendor", v)
		}
	}
	if !IsVendor("https://x.com/static/legacy-lib.js", []string{"legacy-lib"}) {
		t.Error("allowlist substring ignored")
	}
}
