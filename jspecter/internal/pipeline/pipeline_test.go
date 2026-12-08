package pipeline

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jspecter/jspecter/internal/config"
	"github.com/jspecter/jspecter/internal/model"
)

const awsKey = "AKIAZ5Q7M2X9B4K1L8N3"

func newSite(hits *int32) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><script src="/static/app.js"></script><script src="/missing.js"></script><script src="/soft.js"></script></html>`))
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		w.Write([]byte("var k = \"" + awsKey + "\";\nfetch(\"/api/v1/users?id=1\");\n"))
	})
	mux.HandleFunc("/soft.js", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		w.Write([]byte("<html>custom 404 page served with status 200</html>"))
	})
	return httptest.NewServer(mux)
}

func testConfig(t *testing.T) *config.Config {
	cfg := config.Default()
	cfg.ScanID = "test"
	cfg.Mode.NativeOnly = true
	cfg.Collection.NoWayback = true
	cfg.Output.OutDir = t.TempDir()
	cfg.Output.Silent = true
	cfg.Performance.Rate = 1000
	cfg.Request.Retries = 0
	return cfg
}

func TestEndToEnd(t *testing.T) {
	var hits int32
	srv := newSite(&hits)
	defer srv.Close()
	cfg := testConfig(t)

	res, err := Run(context.Background(), cfg, []string{srv.URL}, &Logger{Silent: true})
	if err != nil {
		t.Fatal(err)
	}

	foundSecret, foundEndpoint := false, false
	for _, f := range res.Findings {
		if f.Type == model.TypeSecret && f.Value == awsKey && f.Line == 1 {
			foundSecret = true
		}
		if f.Type == model.TypeEndpoint && f.Value == "/api/v1/users?id=1" && f.Line == 2 {
			foundEndpoint = true
		}
	}
	if !foundSecret || !foundEndpoint {
		t.Fatalf("expected secret and endpoint findings, got %d findings (secret=%v endpoint=%v)", len(res.Findings), foundSecret, foundEndpoint)
	}
	if res.JSURLs != 3 {
		t.Fatalf("want 3 JS URLs (app, missing, soft), got %d", res.JSURLs)
	}

	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(res.OutDir, name))
		if err != nil {
			t.Fatalf("missing output file %s: %v", name, err)
		}
		return string(b)
	}
	if strings.Contains(read("findings.jsonl"), awsKey) || strings.Contains(read("secrets.txt"), awsKey) {
		t.Fatal("raw secret leaked into output files")
	}
	if !strings.Contains(read("endpoints.txt"), "/api/v1/users?id=1") || !strings.Contains(read("js_urls.txt"), "/static/app.js") {
		t.Fatal("endpoints.txt / js_urls.txt incomplete")
	}
	if !strings.Contains(read("fetch_report.tsv"), "soft 404") {
		t.Fatal("HTML soft-404 must be noted and skipped")
	}
	saved, _ := filepath.Glob(filepath.Join(res.OutDir, "js", "*app.js"))
	if len(saved) != 1 {
		t.Fatalf("downloaded JS file not saved: %v", saved)
	}
}

func TestScopeFileIsEnforced(t *testing.T) {
	var hits int32
	srv := newSite(&hits)
	defer srv.Close()
	cfg := testConfig(t)
	scopeFile := filepath.Join(t.TempDir(), "scope.txt")
	os.WriteFile(scopeFile, []byte("*.not-this-host.test\n"), 0o600)
	cfg.Input.ScopeFile = scopeFile

	res, err := Run(context.Background(), cfg, []string{srv.URL}, &Logger{Silent: true})
	if err != nil {
		t.Fatal(err)
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("out-of-scope target was contacted %d time(s)", n)
	}
	if len(res.Findings) != 0 {
		t.Fatal("no findings expected for an out-of-scope target")
	}
}

func TestLocalDir(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.js"), []byte("var token = \""+awsKey+"\";"), 0o600)
	os.WriteFile(filepath.Join(dir, "b.txt"), []byte("ignored"), 0o600)
	cfg := testConfig(t)
	cfg.Input.LocalDir = dir

	res, err := Run(context.Background(), cfg, nil, &Logger{Silent: true})
	if err != nil {
		t.Fatal(err)
	}
	ok := false
	for _, f := range res.Findings {
		if f.Type == model.TypeSecret && f.Value == awsKey {
			ok = true
		}
	}
	if !ok || res.JSURLs != 1 {
		t.Fatalf("local-dir scan failed: urls=%d findings=%d", res.JSURLs, len(res.Findings))
	}
}
