package ingest

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osaljehani/detonix/internal/evidence"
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
	artA, err := FromDir(a, &ta)
	if err != nil {
		t.Fatal(err)
	}
	artB, _ := FromDir(b, &tb)
	if artA.Digest == "" || artA.Digest != artB.Digest || !bytes.Equal(ta.Bytes(), tb.Bytes()) {
		t.Fatalf("same content, different digests: %s %s", artA.Digest, artB.Digest)
	}
	os.WriteFile(filepath.Join(b, "SKILL.md"), []byte("# skill changed"), 0o644)
	artC, _ := FromDir(b, &bytes.Buffer{})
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
	art, err := FromDir(dir, &buf)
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
	art, err := FromDir(dir, &bytes.Buffer{})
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
	fromDir, _ := FromDir(writeTree(t, files), &bytes.Buffer{})
	fromTar, err := FromArchive(tarGz(t, map[string]string{"./SKILL.md": "# skill", "./scripts/run.sh": "echo hi"}), &bytes.Buffer{})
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
	_, err := FromArchive(tarGz(t, map[string]string{"../../etc/cron.d/x": "evil"}), &bytes.Buffer{})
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
	art, err := FromArchive(zipFile(t, map[string]string{"plugin/.claude-plugin/plugin.json": "{}"}), &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := names(art)["plugin/.claude-plugin/plugin.json"]; !ok {
		t.Fatalf("zip member missing: %v", names(art))
	}
	if _, err := FromArchive(zipFile(t, map[string]string{"../escape": "x"}), &bytes.Buffer{}); !errors.Is(err, evidence.ErrUnsafeName) {
		t.Fatalf("zip traversal: err = %v", err)
	}
}

func TestZipIntakeStopsAtDecompressionLimit(t *testing.T) {
	old := Limits
	Limits.MaxFileBytes, Limits.MaxTotalBytes = 1<<20, 2<<20
	defer func() { Limits = old }()
	bomb := zipFile(t, map[string]string{"bomb": strings.Repeat("0", 8<<20)})
	if _, err := FromArchive(bomb, &bytes.Buffer{}); !errors.Is(err, evidence.ErrLimit) {
		t.Fatalf("err = %v, want ErrLimit", err)
	}
}

func TestIngestChoosesIntakeBySource(t *testing.T) {
	dir := writeTree(t, map[string]string{"SKILL.md": "x"})
	if a, err := Ingest(dir, &bytes.Buffer{}); err != nil || a.Kind != KindDirectory {
		t.Fatalf("directory: %v %+v", err, a)
	}
	if a, err := Ingest(tarGz(t, map[string]string{"SKILL.md": "x"}), &bytes.Buffer{}); err != nil || a.Kind != KindArchive {
		t.Fatalf("archive: %v %+v", err, a)
	}
	if _, err := Ingest(filepath.Join(dir, "missing"), &bytes.Buffer{}); err == nil {
		t.Fatal("missing path accepted")
	}
}

func TestGitSourcesMustBePlainHTTPS(t *testing.T) {
	for _, src := range []string{"git@github.com:a/b.git", "ssh://git@github.com/a/b", "file:///home/x/repo", "git://github.com/a/b", "http://github.com/a/b", "https://user:pass@github.com/a/b"} {
		if _, err := Ingest(src, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "https") {
			t.Errorf("%s: err = %v; only credential-free https URLs may be fetched", src, err)
		}
	}
}
