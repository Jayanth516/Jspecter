package wrappers

import "testing"

func TestParseURLLinesSkipsNoise(t *testing.T) {
	out := []byte("[INF] starting\nhttps://a.com/x.js\n  http://b.com/y.js [200]\nwarning: rate limited\n\n")
	got := ParseURLLines("katana", out)
	if len(got) != 2 || got[0].Value != "https://a.com/x.js" || got[1].Value != "http://b.com/y.js" {
		t.Fatalf("unexpected: %+v", got)
	}
	if len(got[0].ToolsDetectedBy) != 1 || got[0].ToolsDetectedBy[0] != "katana" {
		t.Fatalf("tool not recorded: %+v", got[0].ToolsDetectedBy)
	}
}

func TestKatanaArgs(t *testing.T) {
	args, _ := katanaArgs(Input{Depth: 2, RateLimit: 5, Headless: true}, "https://a.com")
	want := map[string]bool{"-u": true, "https://a.com": true, "-silent": true, "-jc": true, "-headless": true}
	for _, a := range args {
		delete(want, a)
	}
	if len(want) != 0 {
		t.Fatalf("missing args %v in %v", want, args)
	}
}

func TestToolsRegistered(t *testing.T) {
	for _, n := range []string{"gau", "waybackurls", "katana"} {
		if _, ok := Get(n); !ok {
			t.Errorf("%s not registered", n)
		}
	}
}
