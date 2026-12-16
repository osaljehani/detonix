package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osaljehani/detonix/internal/store"
)

// invoke runs the CLI against a private data directory and returns exit code and output.
func invoke(t *testing.T, home string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Main(args, Env{Home: home, Stdout: &out, Stderr: &errb})
	return code, out.String(), errb.String()
}

func seedRun(t *testing.T, home, id, verdict string) {
	t.Helper()
	os.MkdirAll(home, 0o755)
	s, err := store.Open(filepath.Join(home, "detonix.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.CreateRun(store.Run{ID: id, CreatedAt: time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC), Source: "./samples/x", ArtifactDigest: "sha256:aa", Model: "m", Status: store.StatusRunning, BundleDir: filepath.Join(home, "runs", id)})
	s.FinishRun(id, store.StatusComplete, verdict, 2, "")
}

func TestLsOnEmptyIndexSaysSo(t *testing.T) {
	code, out, _ := invoke(t, t.TempDir(), "ls")
	if code != 0 || !strings.Contains(out, "No runs yet") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestLsShowsRunsWithVerdict(t *testing.T) {
	home := t.TempDir()
	seedRun(t, home, "20261216-030000-aaaa", "Malicious")
	code, out, _ := invoke(t, home, "ls")
	if code != 0 || !strings.Contains(out, "20261216-030000-aaaa") || !strings.Contains(out, "Malicious") || !strings.Contains(out, "./samples/x") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestGcRemovesOrphanedWorkDirAndReportsIt(t *testing.T) {
	home := t.TempDir()
	orphan := filepath.Join(home, "work", "20261216-030000-dead")
	os.MkdirAll(orphan, 0o755)
	code, out, _ := invoke(t, home, "gc")
	if code != 0 || !strings.Contains(out, "20261216-030000-dead") {
		t.Fatalf("code=%d out=%q", code, out)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal("orphan kept")
	}
	code, out, _ = invoke(t, home, "gc")
	if code != 0 || !strings.Contains(out, "Nothing to clean") {
		t.Fatalf("second gc: code=%d out=%q", code, out)
	}
}

func TestEveryCommandSweepsFirst(t *testing.T) {
	home := t.TempDir()
	orphan := filepath.Join(home, "work", "20261216-030000-dead")
	os.MkdirAll(orphan, 0o755)
	invoke(t, home, "ls")
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal("ls did not sweep orphaned resources first")
	}
}

func TestUnknownCommandExitsWithUsage(t *testing.T) {
	code, _, errOut := invoke(t, t.TempDir(), "frobnicate")
	if code != 2 || !strings.Contains(errOut, "unknown command") || !strings.Contains(errOut, "detonix run") {
		t.Fatalf("code=%d err=%q", code, errOut)
	}
}

func TestNoArgumentsPrintsUsage(t *testing.T) {
	code, _, errOut := invoke(t, t.TempDir())
	if code != 2 || !strings.Contains(errOut, "Usage") {
		t.Fatalf("code=%d err=%q", code, errOut)
	}
}

func TestExportWritesVerifiedArchive(t *testing.T) {
	home := t.TempDir()
	id := "20261216-030000-aaaa"
	seedRun(t, home, id, "Suspicious")
	dir := filepath.Join(home, "runs", id)
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{}"), 0o644)
	out := filepath.Join(t.TempDir(), "bundle.tar")
	if code, _, errOut := invoke(t, home, "export", id, "-o", out); code == 0 {
		t.Fatalf("export of a bundle without an integrity file succeeded: %s", errOut)
	}
	os.WriteFile(filepath.Join(dir, "integrity.sha256"), []byte(strings.Repeat("0", 64)+"  manifest.json\n"), 0o644)
	if code, _, _ := invoke(t, home, "export", id, "-o", out); code == 0 {
		t.Fatal("export of a bundle that fails verification succeeded")
	}
	// Write the real checksum and expect success.
	os.Remove(filepath.Join(dir, "integrity.sha256"))
	if err := writeIntegrityForTest(dir); err != nil {
		t.Fatal(err)
	}
	code, stdout, errOut := invoke(t, home, "export", id, "-o", out)
	if code != 0 || !strings.Contains(stdout, out) {
		t.Fatalf("code=%d out=%q err=%q", code, stdout, errOut)
	}
	if fi, err := os.Stat(out); err != nil || fi.Size() == 0 {
		t.Fatal("archive not written")
	}
}
