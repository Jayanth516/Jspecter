package extractor

import (
	"strings"
	"testing"

	"github.com/jspecter/jspecter/internal/model"
)

func find(ms []Match, typ model.FindingType, val string) *Match {
	for i := range ms {
		if ms[i].Type == typ && ms[i].Value == val {
			return &ms[i]
		}
	}
	return nil
}

func TestExtract(t *testing.T) {
	js := "var a = 1;\n" +
		"var key = \"AKIAZ5Q7M2X9B4K1L8N3\";\n" +
		"fetch(\"/api/v1/users?id=1&role=admin\");\n" +
		"var cdn = \"https://assets.example.org/app.js\";\n" +
		"var apiKey = \"Qm9x7TzP2LkW8vNc4RhY\";\n" +
		"var password = \"changeme123456789012\";\n" +
		"var img = \"/static/logo.png\";\n" +
		"el.innerHTML = x;\n"
	got := Extract(js, Options{MinEntropy: 3.5})

	if m := find(got, model.TypeSecret, "AKIAZ5Q7M2X9B4K1L8N3"); m == nil || m.Line != 2 || m.Confidence != model.ConfidenceHigh {
		t.Errorf("AWS key not found on line 2: %+v", m)
	}
	if find(got, model.TypeSecret, "Qm9x7TzP2LkW8vNc4RhY") == nil {
		t.Error("high-entropy generic secret not found")
	}
	if find(got, model.TypeSecret, "changeme123456789012") != nil {
		t.Error("placeholder secret must be dropped")
	}
	if m := find(got, model.TypeEndpoint, "/api/v1/users?id=1&role=admin"); m == nil || m.Line != 3 || m.Confidence != model.ConfidenceMedium {
		t.Errorf("api endpoint missing or wrong: %+v", m)
	}
	if find(got, model.TypeParam, "id") == nil || find(got, model.TypeParam, "role") == nil {
		t.Error("query params not extracted")
	}
	if find(got, model.TypeDomain, "assets.example.org") == nil {
		t.Error("domain not extracted")
	}
	if find(got, model.TypeEndpoint, "/static/logo.png") != nil {
		t.Error("static assets must be skipped")
	}
	if len(got) == 0 {
		t.Fatal("nothing extracted")
	}
	foundSink := false
	for _, m := range got {
		if m.Type == model.TypeSink {
			foundSink = true
		}
	}
	if !foundSink {
		t.Error("innerHTML sink not found")
	}
}

func TestCategoryFilter(t *testing.T) {
	js := "var k = \"AKIAZ5Q7M2X9B4K1L8N3\"; fetch(\"/api/x\");"
	got := Extract(js, Options{Categories: map[string]bool{"secrets": true}})
	for _, m := range got {
		if m.Type != model.TypeSecret {
			t.Fatalf("only secrets expected, got %v", m.Type)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want 1 secret, got %d", len(got))
	}
}

func TestSnippetRedaction(t *testing.T) {
	const aws = "AKIAZ5Q7M2X9B4K1L8N3"
	const sg = "SG.abcdefghijklmnop.qrstuvwxyzABCDEF"
	js := "var k = \"" + aws + "\";\n" +
		"fetch(\"/api/v1/users?id=1\");\n" +
		"var cfg = { api_key: \"" + sg + "\" };\n"

	got := Extract(js, Options{MinEntropy: 3.5, RedactSecrets: true})
	if find(got, model.TypeSecret, aws) == nil || find(got, model.TypeSecret, sg) == nil {
		t.Fatal("secret findings must keep their raw values")
	}
	for _, m := range got {
		for _, leak := range []string{aws, sg, "SG.abcdefghijklmnop"} {
			if strings.Contains(m.Snippet, leak) {
				t.Fatalf("%s snippet leaked a secret: %q", m.Type, m.Snippet)
			}
		}
	}
}

func TestEntropy(t *testing.T) {
	if Entropy("aaaaaaaa") != 0 || Entropy("abcdefgh") < 2.9 {
		t.Fatal("entropy wrong")
	}
}
