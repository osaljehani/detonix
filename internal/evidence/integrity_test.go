package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeBundle(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{
		"manifest.json":            `{"run_id":"x"}`,
		"network/dns.jsonl":        "a\n",
		"assessment/findings.json": "[]",
	} {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(content), 0o644)
	}
	return dir
}

func TestIntegrityVerifiesUntouchedBundle(t *testing.T) {
	dir := makeBundle(t)
	if err := WriteIntegrity(dir); err != nil {
		t.Fatal(err)
	}
	if err := VerifyIntegrity(dir); err != nil {
		t.Fatalf("untouched bundle failed verification: %v", err)
	}
}

func TestIntegrityDetectsModifiedFile(t *testing.T) {
	dir := makeBundle(t)
	WriteIntegrity(dir)
	os.WriteFile(filepath.Join(dir, "assessment/findings.json"), []byte(`[{"x":1}]`), 0o644)
	err := VerifyIntegrity(dir)
	if err == nil || !strings.Contains(err.Error(), "assessment/findings.json") {
		t.Fatalf("modified file not reported: %v", err)
	}
}

func TestIntegrityDetectsMissingFile(t *testing.T) {
	dir := makeBundle(t)
	WriteIntegrity(dir)
	os.Remove(filepath.Join(dir, "network/dns.jsonl"))
	err := VerifyIntegrity(dir)
	if err == nil || !strings.Contains(err.Error(), "network/dns.jsonl") {
		t.Fatalf("missing file not reported: %v", err)
	}
}

func TestIntegrityDetectsAddedFile(t *testing.T) {
	dir := makeBundle(t)
	WriteIntegrity(dir)
	os.WriteFile(filepath.Join(dir, "planted.txt"), []byte("x"), 0o644)
	err := VerifyIntegrity(dir)
	if err == nil || !strings.Contains(err.Error(), "planted.txt") {
		t.Fatalf("added file not reported: %v", err)
	}
}
