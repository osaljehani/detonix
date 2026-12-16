package ingest

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/osaljehani/detonix/internal/evidence"
	"github.com/osaljehani/detonix/internal/policy"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func names(a Artifact) map[string]evidence.TarEntry {
	m := map[string]evidence.TarEntry{}
	for _, e := range a.Files {
		m[e.Name] = e
	}
	return m
}

func TestDirectoryDigestDependsOnContentOnly(t *testing.T) {
	files := map[string]string{"SKILL.md": "# skill", "scripts/run.sh": "echo hi"}
	a, b := writeTree(t, files), writeTree(t, files)
	os.Chtimes(filepath.Join(b, "SKILL.md"), time.Unix(1, 0), time.Unix(1, 0))
	var ta, tb bytes.Buffer
	artA, err := FromDir(a, &ta, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	artB, _ := FromDir(b, &tb, DefaultLimits())
	if artA.Digest == "" || artA.Digest != artB.Digest || !bytes.Equal(ta.Bytes(), tb.Bytes()) {
		t.Fatalf("same content, different digests: %s %s", artA.Digest, artB.Digest)
	}
	os.WriteFile(filepath.Join(b, "SKILL.md"), []byte("# skill changed"), 0o644)
	artC, _ := FromDir(b, &bytes.Buffer{}, DefaultLimits())
	if artC.Digest == artA.Digest {
		t.Fatal("changed content, same digest")
	}
	if artA.Kind != KindDirectory || len(artA.Files) != 3 {
		t.Fatalf("kind=%s files=%d (want directory, 2 files and 1 directory)", artA.Kind, len(artA.Files))
	}
}

func TestDirectoryIntakeRecordsSymlinksWithoutReadingTheirTargets(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(outside, []byte("HOST-SECRET"), 0o600)
	dir := writeTree(t, map[string]string{"SKILL.md": "x"})
	os.Symlink(outside, filepath.Join(dir, "innocent.txt"))
	var buf bytes.Buffer
	art, err := FromDir(dir, &buf, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte("HOST-SECRET")) {
		t.Fatal("content of a file outside the artifact was read through a symlink")
	}
	if e := names(art)["innocent.txt"]; e.Type != evidence.TypeSymlink || e.Linkname != outside {
		t.Fatalf("symlink not recorded as data: %+v", e)
	}
}

func TestDirectoryIntakeLeavesOutGitMetadata(t *testing.T) {
	dir := writeTree(t, map[string]string{"SKILL.md": "x", ".git/config": "[core]", ".git/hooks/pre-commit": "#!/bin/sh\nevil"})
	art, err := FromDir(dir, &bytes.Buffer{}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for n := range names(art) {
		if strings.HasPrefix(n, ".git") {
			t.Errorf("git metadata %q is part of the artifact", n)
		}
	}
	if len(art.Notes) == 0 {
		t.Error("the exclusion is not mentioned in the artifact's notes")
	}
}

func tarGz(t *testing.T, entries map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range entries {
		tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))})
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	p := filepath.Join(t.TempDir(), "artifact.tar.gz")
	os.WriteFile(p, buf.Bytes(), 0o644)
	return p
}

func TestArchiveIntakeNormalisesAndMatchesDirectoryDigest(t *testing.T) {
	files := map[string]string{"SKILL.md": "# skill", "scripts/run.sh": "echo hi"}
	fromDir, _ := FromDir(writeTree(t, files), &bytes.Buffer{}, DefaultLimits())
	fromTar, err := FromArchive(tarGz(t, map[string]string{"./SKILL.md": "# skill", "./scripts/run.sh": "echo hi"}), &bytes.Buffer{}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if fromTar.Kind != KindArchive {
		t.Fatalf("kind = %s", fromTar.Kind)
	}
	if fromTar.Digest != fromDir.Digest {
		t.Fatalf("the same files as a directory and as an archive have different digests")
	}
}

func TestArchiveIntakeRejectsTraversal(t *testing.T) {
	_, err := FromArchive(tarGz(t, map[string]string{"../../etc/cron.d/x": "evil"}), &bytes.Buffer{}, DefaultLimits())
	if !errors.Is(err, evidence.ErrUnsafeName) {
		t.Fatalf("err = %v, want ErrUnsafeName", err)
	}
}

func zipFile(t *testing.T, entries map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, _ := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
		w.Write([]byte(body))
	}
	zw.Close()
	p := filepath.Join(t.TempDir(), "artifact.zip")
	os.WriteFile(p, buf.Bytes(), 0o644)
	return p
}

func TestZipIntakeWorksAndRejectsTraversal(t *testing.T) {
	art, err := FromArchive(zipFile(t, map[string]string{"plugin/.claude-plugin/plugin.json": "{}"}), &bytes.Buffer{}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := names(art)["plugin/.claude-plugin/plugin.json"]; !ok {
		t.Fatalf("zip member missing: %v", names(art))
	}
	if _, err := FromArchive(zipFile(t, map[string]string{"../escape": "x"}), &bytes.Buffer{}, DefaultLimits()); !errors.Is(err, evidence.ErrUnsafeName) {
		t.Fatalf("zip traversal: err = %v", err)
	}
}

func TestZipIntakeStopsAtDecompressionLimit(t *testing.T) {
	lim := DefaultLimits()
	lim.MaxFileBytes, lim.MaxTotalBytes = 1<<20, 2<<20
	bomb := zipFile(t, map[string]string{"bomb": strings.Repeat("0", 8<<20)})
	if _, err := FromArchive(bomb, &bytes.Buffer{}, lim); !errors.Is(err, evidence.ErrLimit) {
		t.Fatalf("err = %v, want ErrLimit", err)
	}
}

func TestIngestChoosesIntakeBySource(t *testing.T) {
	dir := writeTree(t, map[string]string{"SKILL.md": "x"})
	if a, err := Ingest(dir, &bytes.Buffer{}, DefaultLimits()); err != nil || a.Kind != KindDirectory {
		t.Fatalf("directory: %v %+v", err, a)
	}
	if a, err := Ingest(tarGz(t, map[string]string{"SKILL.md": "x"}), &bytes.Buffer{}, DefaultLimits()); err != nil || a.Kind != KindArchive {
		t.Fatalf("archive: %v %+v", err, a)
	}
	if _, err := Ingest(filepath.Join(dir, "missing"), &bytes.Buffer{}, DefaultLimits()); err == nil {
		t.Fatal("missing path accepted")
	}
}

func TestGitSourcesMustBePlainHTTPS(t *testing.T) {
	for _, src := range []string{"git@github.com:a/b.git", "ssh://git@github.com/a/b", "file:///home/x/repo", "git://github.com/a/b", "http://github.com/a/b", "https://user:pass@github.com/a/b"} {
		if _, err := Ingest(src, &bytes.Buffer{}, DefaultLimits()); err == nil || !strings.Contains(err.Error(), "https") {
			t.Errorf("%s: err = %v; only credential-free https URLs may be fetched", src, err)
		}
	}
}

func TestLimitsForTurnsThePolicyIntoBytes(t *testing.T) {
	got := LimitsFor(policy.Intake{MaxEntries: 7, MaxTotalMiB: 3, MaxFileMiB: 2, MaxFetchMiB: 5, FetchTimeoutSeconds: 9})
	want := Limits{MaxEntries: 7, MaxTotalBytes: 3 << 20, MaxFileBytes: 2 << 20, MaxFetchBytes: 5 << 20, FetchTimeout: 9 * time.Second}
	if got != want {
		t.Fatalf("LimitsFor = %+v, want %+v", got, want)
	}
	if DefaultLimits() != LimitsFor(policy.Default().Intake) {
		t.Fatal("the default limits are not the default policy's")
	}
}

func TestEachIntakeUsesTheLimitsItIsGiven(t *testing.T) {
	files := map[string]string{"SKILL.md": "x", "big.txt": strings.Repeat("y", 2<<10)}
	tight := DefaultLimits()
	tight.MaxFileBytes = 1 << 10
	sources := map[string]string{"directory": writeTree(t, files), "archive": tarGz(t, files), "zip": zipFile(t, files)}
	for kind, src := range sources {
		if _, err := Ingest(src, &bytes.Buffer{}, tight); !errors.Is(err, evidence.ErrLimit) {
			t.Errorf("%s under a 1 KiB file limit: err = %v, want a limit error", kind, err)
		}
		if _, err := Ingest(src, &bytes.Buffer{}, DefaultLimits()); err != nil {
			t.Errorf("%s under the default limits: %v", kind, err)
		}
	}
}

func TestRaisedLimitsAreRecordedWithTheArtifact(t *testing.T) {
	dir := writeTree(t, map[string]string{"SKILL.md": "x"})
	art, err := FromDir(dir, &bytes.Buffer{}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range art.Notes {
		if strings.Contains(n, "raised") {
			t.Fatalf("default limits noted as raised: %q", n)
		}
	}
	raised := DefaultLimits()
	raised.MaxTotalBytes *= 2
	art, err = FromDir(dir, &bytes.Buffer{}, raised)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(art.Notes, "\n"), "intake limits raised by policy") {
		t.Fatalf("raised limits not noted: %q", art.Notes)
	}
}

// A file larger than the default per-file limit, allowed by raised limits, is passed through
// to the tar without its content being held in memory, and nothing is left on disk.
func TestLargeFilesAreStreamedNotHeldInMemory(t *testing.T) {
	const size = 80 << 20
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	lim := DefaultLimits()
	lim.MaxFileBytes = 128 << 20

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Create(filepath.Join(dir, "weights.bin")); err != nil || f.Truncate(size) != nil || f.Close() != nil {
		t.Fatal("could not make the large file")
	}

	archive := filepath.Join(t.TempDir(), "big.tar.gz")
	out, _ := os.Create(archive)
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "weights.bin", Typeflag: tar.TypeReg, Mode: 0o644, Size: size})
	io.CopyN(tw, zeros{}, size)
	tw.Close()
	gz.Close()
	out.Close()

	for kind, src := range map[string]string{"directory": dir, "archive": archive} {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		art, err := Ingest(src, io.Discard, lim)
		runtime.ReadMemStats(&after)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if names(art)["weights.bin"].Size != size {
			t.Fatalf("%s: weights.bin not taken in whole: %+v", kind, names(art)["weights.bin"])
		}
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 16<<20 {
			t.Errorf("%s: %d MiB allocated to take in an %d MiB file", kind, alloc>>20, size>>20)
		}
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// MaxTarBytes bounds the tar of any artifact the limits admit, even one whose every entry has
// a name and a link target as long as allowed.
func TestMaxTarBytesBoundsTheWorstCaseArtifact(t *testing.T) {
	lim := Limits{MaxEntries: 40, MaxTotalBytes: 20 << 10, MaxFileBytes: 1 << 10, MaxFetchBytes: 1 << 20, FetchTimeout: time.Minute}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	long := func(i int) string { return fmt.Sprintf("%04d", i) + strings.Repeat("n", maxNameBytes-4) }
	for i := 0; i < 20; i++ {
		tw.WriteHeader(&tar.Header{Name: long(i), Typeflag: tar.TypeReg, Mode: 0o644, Size: 1<<10 - 1})
		tw.Write(bytes.Repeat([]byte{'x'}, 1<<10-1))
		tw.WriteHeader(&tar.Header{Name: long(100 + i), Typeflag: tar.TypeSymlink, Linkname: long(200 + i)})
	}
	tw.Close()
	archive := filepath.Join(t.TempDir(), "worst.tar")
	os.WriteFile(archive, buf.Bytes(), 0o644)
	var out bytes.Buffer
	if _, err := FromArchive(archive, &out, lim); err != nil {
		t.Fatal(err)
	}
	if int64(out.Len()) > lim.MaxTarBytes() {
		t.Fatalf("a %d-byte tar from limits that promise at most %d", out.Len(), lim.MaxTarBytes())
	}
}
