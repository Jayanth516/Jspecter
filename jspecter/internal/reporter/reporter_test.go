package reporter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jspecter/jspecter/internal/model"
)

func TestWriteMasksSecretsAndWritesLists(t *testing.T) {
	dir := t.TempDir()
	secret := model.NewFinding("s", model.TypeSecret, "AKIAZ5Q7M2X9B4K1L8N3", "https://a.com/x.js", "aws-access-key", 2)
	secret.Confidence = model.ConfidenceHigh
	ep := model.NewFinding("s", model.TypeEndpoint, "/api/v1/users", "https://a.com/x.js", "native-endpoint", 3)
	files := []FileRecord{{URL: "https://a.com/x.js", Status: 200, Size: 10, Hash: "abc"}}

	written, warns, err := Write(dir, []model.Finding{secret, ep}, files, Options{Formats: []string{"jsonl", "txt", "html"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "html") {
		t.Fatalf("want an html warning, got %v", warns)
	}
	if len(written) < 5 {
		t.Fatalf("expected several files, got %v", written)
	}
	jl, _ := os.ReadFile(filepath.Join(dir, "findings.jsonl"))
	if strings.Contains(string(jl), "AKIAZ5Q7M2X9B4K1L8N3") {
		t.Fatal("raw secret leaked into findings.jsonl")
	}
	st, _ := os.ReadFile(filepath.Join(dir, "secrets.txt"))
	if strings.Contains(string(st), "AKIAZ5Q7M2X9B4K1L8N3") {
		t.Fatal("raw secret leaked into secrets.txt")
	}
	et, _ := os.ReadFile(filepath.Join(dir, "endpoints.txt"))
	if strings.TrimSpace(string(et)) != "/api/v1/users" {
		t.Fatalf("endpoints.txt wrong: %q", et)
	}

	// with ShowSecrets the real value is written
	dir2 := t.TempDir()
	if _, _, err := Write(dir2, []model.Finding{secret}, files, Options{Formats: []string{"jsonl"}, ShowSecrets: true}); err != nil {
		t.Fatal(err)
	}
	jl2, _ := os.ReadFile(filepath.Join(dir2, "findings.jsonl"))
	if !strings.Contains(string(jl2), "AKIAZ5Q7M2X9B4K1L8N3") {
		t.Fatal("--show-secrets must write the real value")
	}
}
