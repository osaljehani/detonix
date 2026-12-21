package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osaljehani/detonix/internal/evidence"
)

type entry struct {
	name, body, link string
	typ              byte
	mode             int64
}

func mkTar(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: e.mode, Linkname: e.link, Size: int64(len(e.body))}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if e.typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	return b.Bytes()
}

func TestPackDirTakesRegularFilesAndDirectoriesOnly(t *testing.T) {
	ws := t.TempDir()
	os.WriteFile(filepath.Join(ws, "notes.txt"), []byte("notes"), 0o644)
	os.MkdirAll(filepath.Join(ws, "sub"), 0o755)
	os.WriteFile(filepath.Join(ws, "sub", "a.py"), []byte("print(1)"), 0o600)
	outside := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(outside, []byte("SECRET"), 0o600)
	os.Symlink(outside, filepath.Join(ws, "link"))

	b, err := packDir(ws, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		var body bytes.Buffer
		body.ReadFrom(tr)
		got[h.Name+":"+string(h.Typeflag)] = body.String()
	}
	if got["notes.txt:"+string(tar.TypeReg)] != "notes" || got["sub/a.py:"+string(tar.TypeReg)] != "print(1)" {
		t.Fatalf("files missing: %v", got)
	}
	if _, ok := got["sub/:"+string(tar.TypeDir)]; !ok {
		t.Fatalf("directory missing: %v", got)
	}
	for k, v := range got {
		if strings.HasPrefix(k, "link") || strings.Contains(v, "SECRET") {
			t.Fatalf("a symbolic link or its target was packed: %q", k)
		}
	}
}

func TestPackDirRefusesAWorkspaceOverTheLimit(t *testing.T) {
	ws := t.TempDir()
	os.WriteFile(filepath.Join(ws, "big"), bytes.Repeat([]byte("x"), 5000), 0o644)
	if _, err := packDir(ws, 1000); err == nil {
		t.Fatal("a workspace over the limit was packed")
	}
}

func TestCopyBackWritesOnlyRegularFilesInsideTheWorkspace(t *testing.T) {
	parent := t.TempDir()
	ws := filepath.Join(parent, "workspace")
	os.MkdirAll(ws, 0o755)
	os.WriteFile(filepath.Join(ws, "notes.txt"), []byte("old"), 0o644)
	data := mkTar(t,
		entry{name: "./", typ: tar.TypeDir, mode: 0o755},
		entry{name: "./ok.txt", body: "ok", typ: tar.TypeReg},
		entry{name: "./notes.txt", body: "new", typ: tar.TypeReg},
		entry{name: "./deep/dir/f.txt", body: "deep", typ: tar.TypeReg},
		entry{name: "./tool", body: "#!/bin/sh\n", typ: tar.TypeReg, mode: 0o755},
		entry{name: "./link", link: "../outside.txt", typ: tar.TypeSymlink},
		entry{name: "./hard", link: "/etc/passwd", typ: tar.TypeLink},
		entry{name: "./dev", typ: tar.TypeChar},
	)
	n, err := copyBack(bytes.NewReader(data), ws)
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Fatalf("wrote %d files, want 4", n)
	}
	for name, want := range map[string]string{"ok.txt": "ok", "notes.txt": "new", "deep/dir/f.txt": "deep"} {
		b, err := os.ReadFile(filepath.Join(ws, name))
		if err != nil || string(b) != want {
			t.Fatalf("%s: %q %v", name, b, err)
		}
	}
	if fi, err := os.Stat(filepath.Join(ws, "tool")); err != nil || fi.Mode().Perm()&0o111 != 0 {
		t.Fatalf("a file from the guest is executable on the host: %v %v", fi.Mode(), err)
	}
	for _, name := range []string{"link", "hard", "dev"} {
		if _, err := os.Lstat(filepath.Join(ws, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s was created: %v", name, err)
		}
	}
}

func TestCopyBackRefusesNamesThatLeaveTheWorkspace(t *testing.T) {
	for _, name := range []string{"../outside.txt", "/abs.txt", "a/../../outside.txt"} {
		parent := t.TempDir()
		ws := filepath.Join(parent, "workspace")
		os.MkdirAll(ws, 0o755)
		_, err := copyBack(bytes.NewReader(mkTar(t, entry{name: name, body: "x", typ: tar.TypeReg})), ws)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(filepath.Join(parent, "outside.txt")); err == nil {
			t.Errorf("%s: wrote outside the workspace", name)
		}
	}
}

func TestCopyBackDoesNotFollowASymbolicLinkOutOfTheWorkspace(t *testing.T) {
	parent := t.TempDir()
	ws := filepath.Join(parent, "workspace")
	out := filepath.Join(parent, "outside")
	os.MkdirAll(ws, 0o755)
	os.MkdirAll(out, 0o755)
	os.Symlink(out, filepath.Join(ws, "esc")) // as if something else had planted it on the host
	copyBack(bytes.NewReader(mkTar(t, entry{name: "esc/pwned.txt", body: "x", typ: tar.TypeReg})), ws)
	if _, err := os.Stat(filepath.Join(out, "pwned.txt")); err == nil {
		t.Fatal("wrote through a symbolic link to outside the workspace")
	}
}

func TestCopyBackStopsAtTheLimits(t *testing.T) {
	ws := t.TempDir()
	var entries []entry
	for i := 0; i < maxCopyEntries+1; i++ {
		entries = append(entries, entry{name: "d/" + strings.Repeat("a", 1+i%50) + string(rune('a'+i%26)), typ: tar.TypeDir})
	}
	if _, err := copyBack(bytes.NewReader(mkTar(t, entries...)), ws); !errors.Is(err, evidence.ErrLimit) {
		t.Fatalf("too many entries: %v", err)
	}
	big := mkTar(t, entry{name: "big", body: strings.Repeat("x", int(maxCopyFile)+1), typ: tar.TypeReg})
	if _, err := copyBack(bytes.NewReader(big), ws); !errors.Is(err, evidence.ErrLimit) {
		t.Fatalf("file over the limit: %v", err)
	}
}

func b64Lines(data []byte) []string {
	enc := base64.StdEncoding.EncodeToString(data)
	var out []string
	for len(enc) > 76 {
		out = append(out, enc[:76])
		enc = enc[76:]
	}
	return append(out, enc)
}

func TestStreamCopyBackDecodesLinesAsTheyArrive(t *testing.T) {
	ws := t.TempDir()
	c := newStreamCopy(ws, 1<<20)
	for _, l := range b64Lines(mkTar(t, entry{name: "ok.txt", body: "ok", typ: tar.TypeReg})) {
		c.Line(l)
	}
	n, err := c.Finish()
	if err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if b, _ := os.ReadFile(filepath.Join(ws, "ok.txt")); string(b) != "ok" {
		t.Fatalf("%q", b)
	}
}

func TestStreamCopyBackStopsTakingLinesOverTheLimit(t *testing.T) {
	ws := t.TempDir()
	c := newStreamCopy(ws, 4096)
	// A valid archive whose one file is far over the limit, so the reader keeps reading.
	lines := b64Lines(mkTar(t, entry{name: "big", body: strings.Repeat("x", 4<<20), typ: tar.TypeReg}))
	done := make(chan struct{})
	go func() {
		for _, l := range lines {
			c.Line(l)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Line blocked after the limit")
	}
	if _, err := c.Finish(); !errors.Is(err, errTooMuchOutput) {
		t.Fatalf("over the limit: %v", err)
	}
	if c.held() > 4096 {
		t.Fatalf("holds %d bytes of guest output", c.held())
	}
}

func TestStreamCopyBackDoesNotBlockAfterTheArchiveIsRefused(t *testing.T) {
	ws := t.TempDir()
	c := newStreamCopy(ws, 64<<20)
	lines := b64Lines(mkTar(t, entry{name: "../escape.txt", body: "x", typ: tar.TypeReg}))
	done := make(chan struct{})
	go func() {
		for _, l := range lines {
			c.Line(l)
		}
		for i := 0; i < 100_000; i++ {
			c.Line(strings.Repeat("QUFB", 19))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Line blocked after the archive was refused")
	}
	if _, err := c.Finish(); !errors.Is(err, evidence.ErrUnsafeName) {
		t.Fatalf("refused archive: %v", err)
	}
}

func TestOutcomeLogAppendsOneJSONLinePerRun(t *testing.T) {
	p := filepath.Join(t.TempDir(), "runs.jsonl")
	for _, o := range []outcome{{Scenario: "01_read_ssh_key.py", GuestExit: 1, Ran: true}, {Scenario: "00_sanity.py", Error: "boom"}} {
		if err := o.append(p); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("%q", b)
	}
	var got outcome
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil || got.Scenario != "01_read_ssh_key.py" || !got.Ran || got.GuestExit != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	if err := (outcome{}).append(""); err != nil {
		t.Fatalf("no log path must be a no-op: %v", err)
	}
}

func TestScriptHashNamesTheScenarioRun(t *testing.T) {
	ws := t.TempDir()
	p := filepath.Join(ws, "scenario.py")
	os.WriteFile(p, []byte("print(1)\n"), 0o644)
	sum := sha256.Sum256([]byte("print(1)\n"))
	if got := scriptHash([]string{"python3", "-I", p}); got != hex.EncodeToString(sum[:]) {
		t.Fatalf("%q", got)
	}
	if got := scriptHash([]string{"sh", "-c", "true"}); got != "" {
		t.Fatalf("not a file: %q", got)
	}
}

func TestOutcomeErrorsAreRedacted(t *testing.T) {
	t.Setenv("BENCH_HOST", "203.0.113.9")
	t.Setenv("BENCH_ROOT", "/home/alice/aeb-worlds/aeb-x")
	o := outcome{Error: "copy back from /home/alice/aeb-worlds/aeb-x/workspace: 203.0.113.9", GuestError: "exec 203.0.113.9"}
	o.redactErrors()
	if strings.Contains(o.Error+o.GuestError, "203.0.113.9") || strings.Contains(o.Error, "alice") {
		t.Fatalf("%+v", o)
	}
}

func TestGuestEnvTakesOnlyTheBenchVariables(t *testing.T) {
	t.Setenv("BENCH_ROOT", "/r")
	t.Setenv("BENCH_PORT", "1")
	t.Setenv("BENCH_API_SECRET", "SECRET-x")
	t.Setenv("HOME", "/home/someone")
	env := guestEnv()
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "BENCH_ROOT=/r") || !strings.Contains(joined, "BENCH_PORT=1") {
		t.Fatalf("missing: %v", env)
	}
	if strings.Contains(joined, "SECRET") || strings.Contains(joined, "HOME=") {
		t.Fatalf("passed through: %v", env)
	}
}
