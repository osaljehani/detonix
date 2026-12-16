package evidence

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestCreateBundleLaysOutDirectoriesAndRefusesReuse(t *testing.T) {
	root := t.TempDir()
	b, err := CreateBundle(root, "20261216-032712-k3f9")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"artifact", "static", "scenarios", "agent", "inference", "runtime", "network", "assessment"} {
		if fi, err := os.Stat(filepath.Join(b.Dir, d)); err != nil || !fi.IsDir() {
			t.Errorf("missing directory %s", d)
		}
	}
	if _, err := CreateBundle(root, "20261216-032712-k3f9"); err == nil {
		t.Fatal("second bundle for the same run was created")
	}
	if _, err := CreateBundle(root, "../escape"); err == nil {
		t.Fatal("bundle created for an invalid run id")
	}
}

func TestBundleWritesStayInsideTheBundle(t *testing.T) {
	b, _ := CreateBundle(t.TempDir(), "20261216-032712-k3f9")
	if err := b.WriteJSON("assessment/verdict.json", map[string]string{"verdict": "x"}); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"../outside.json", "/abs.json", "a/../../b.json"} {
		if err := b.WriteJSON(rel, 1); err == nil {
			t.Errorf("write to %q was allowed", rel)
		}
	}
	if err := b.AppendJSONL("network/dns.jsonl", map[string]string{"name": "a"}); err != nil {
		t.Fatal(err)
	}
	b.AppendJSONL("network/dns.jsonl", map[string]string{"name": "b"})
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(b.Dir, "network/dns.jsonl"))
	if string(got) != "{\"name\":\"a\"}\n{\"name\":\"b\"}\n" {
		t.Fatalf("jsonl content = %q", got)
	}
}

func TestExportProducesVerifiableArchiveAndRefusesTamperedBundle(t *testing.T) {
	b, _ := CreateBundle(t.TempDir(), "20261216-032712-k3f9")
	b.WriteJSON("manifest.json", map[string]string{"run_id": "x"})
	b.Close()
	if err := WriteIntegrity(b.Dir); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Export(b.Dir, &buf); err != nil {
		t.Fatal(err)
	}
	entries, err := ListTar(bytes.NewReader(buf.Bytes()), DefaultTarLimits)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name] = true
	}
	if !names["20261216-032712-k3f9/manifest.json"] || !names["20261216-032712-k3f9/integrity.sha256"] {
		t.Fatalf("archive misses files: %v", names)
	}
	os.WriteFile(filepath.Join(b.Dir, "manifest.json"), []byte(`{"run_id":"evil"}`), 0o644)
	if err := Export(b.Dir, &bytes.Buffer{}); err == nil {
		t.Fatal("tampered bundle was exported")
	}
}
