package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jspecter/jspecter/internal/fetcher"
)

func TestExtractScriptURLs(t *testing.T) {
	page := `<html><head>
<script src="/static/app.js?v=3"></script>
<script type="module" src='https://cdn.other.com/lib.js'></script>
<script src="data:text/javascript,alert(1)"></script>
<link rel="modulepreload" href="/assets/chunk-abc.js">
<link rel="stylesheet" href="/a.css">
<script>var x="/static/inline-ref.js";</script></head></html>`
	got := strings.Join(ExtractScriptURLs("https://example.com/", []byte(page)), "\n")
	for _, want := range []string{
		"https://example.com/static/app.js?v=3",
		"https://cdn.other.com/lib.js",
		"https://example.com/assets/chunk-abc.js",
		"https://example.com/static/inline-ref.js",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "data:") || strings.Contains(got, ".css") {
		t.Errorf("must skip data: URLs and css:\n%s", got)
	}
}

func TestWayback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("url") != "example.com/*" {
			w.WriteHeader(400)
			return
		}
		w.Write([]byte("https://example.com/a.js\nhttps://example.com/b.js\n\n"))
	}))
	defer srv.Close()
	old := WaybackCDX
	WaybackCDX = srv.URL
	defer func() { WaybackCDX = old }()
	c, _ := fetcher.New(fetcher.Options{})
	got, err := Wayback(context.Background(), c, "example.com", false, 0, 100)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v, %v", got, err)
	}
}
