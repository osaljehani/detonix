package main

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/osaljehani/detonix/internal/guestproto"
)

type entry struct {
	name, content, link string
	typ                 byte
	mode                int64
}

func mkTar(entries ...entry) *bytes.Reader {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: e.mode, Linkname: e.link, Size: int64(len(e.content))}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		tw.WriteHeader(h)
		io.WriteString(tw, e.content)
	}
	tw.Close()
	return bytes.NewReader(buf.Bytes())
}

func TestUnpackWritesFilesDirectoriesAndLinksUnderTheDestination(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "out")
	err := unpack(mkTar(
		entry{name: "skill/", typ: tar.TypeDir, mode: 0o755},
		entry{name: "skill/SKILL.md", content: "hello"},
		entry{name: "skill/run.sh", content: "#!/bin/sh\n", mode: 0o755},
		entry{name: "deep/a/b/c.txt", content: "implicit parents"},
		entry{name: "skill/link", typ: tar.TypeSymlink, link: "SKILL.md"},
	), dest, -1, -1)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "skill/SKILL.md")); string(b) != "hello" {
		t.Fatalf("content = %q", b)
	}
	if fi, _ := os.Stat(filepath.Join(dest, "skill/run.sh")); fi == nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode = %v", fi)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "deep/a/b/c.txt")); string(b) != "implicit parents" {
		t.Fatal("parents were not created")
	}
	if l, _ := os.Readlink(filepath.Join(dest, "skill/link")); l != "SKILL.md" {
		t.Fatalf("link = %q", l)
	}
}

func TestUnpackNeverWritesOutsideTheDestination(t *testing.T) {
	base := t.TempDir()
	dest := filepath.Join(base, "out")
	outside := filepath.Join(base, "outside")
	os.MkdirAll(outside, 0o755)
	cases := map[string][]entry{
		"dot dot":        {{name: "../outside/pwned", content: "x"}},
		"absolute":       {{name: "/" + strings.TrimPrefix(outside, "/") + "/pwned", content: "x"}},
		"through a link": {{name: "l", typ: tar.TypeSymlink, link: outside}, {name: "l/pwned", content: "x"}},
		"hard link out":  {{name: "h", typ: tar.TypeLink, link: "../outside/target"}},
		"device":         {{name: "dev", typ: tar.TypeChar}},
	}
	os.WriteFile(filepath.Join(outside, "target"), []byte("t"), 0o644)
	for name, entries := range cases {
		_ = unpack(mkTar(entries...), dest, -1, -1)
		if _, err := os.Stat(filepath.Join(outside, "pwned")); err == nil {
			t.Errorf("%s: wrote outside the destination", name)
			os.Remove(filepath.Join(outside, "pwned"))
		}
		if fi, err := os.Lstat(filepath.Join(dest, "dev")); err == nil && fi.Mode()&os.ModeDevice != 0 {
			t.Errorf("%s: created a device node", name)
		}
		if _, err := os.Lstat(filepath.Join(dest, "h")); err == nil {
			t.Errorf("%s: created a hard link", name)
		}
	}
}

type collector struct {
	mu   sync.Mutex
	msgs []guestproto.Message
}

func (c *collector) send(m guestproto.Message) error {
	c.mu.Lock()
	c.msgs = append(c.msgs, m)
	c.mu.Unlock()
	return nil
}

func (c *collector) lines(stream string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, m := range c.msgs {
		if m.Type == guestproto.TypeOutput && m.Stream == stream {
			out = append(out, m.Line)
		}
	}
	return out
}

func (c *collector) exit() guestproto.Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.msgs {
		if m.Type == guestproto.TypeExit {
			return m
		}
	}
	return guestproto.Message{}
}

func TestRunCommandStreamsLinesAndReportsTheExitCode(t *testing.T) {
	var c collector
	runCommand(guestproto.Message{ID: "x1", Argv: []string{"sh", "-c", "echo one; echo two; echo err >&2; printf 'no newline'; exit 3"}, Env: []string{"A=1"}, TimeoutSeconds: 10}, c.send)
	if got := strings.Join(c.lines("stdout"), "|"); got != "one|two|no newline" {
		t.Fatalf("stdout = %q", got)
	}
	if got := strings.Join(c.lines("stderr"), "|"); got != "err" {
		t.Fatalf("stderr = %q", got)
	}
	if e := c.exit(); e.ID != "x1" || e.Code != 3 || e.TimedOut {
		t.Fatalf("exit = %+v", e)
	}
}

func TestRunCommandPassesEnvironmentAndWorkingDirectory(t *testing.T) {
	var c collector
	dir := t.TempDir()
	// As root, a command for any user but root runs as dev, which cannot enter a test's
	// temporary directory. That switch is not what this test is about, so it asks for root,
	// which is a no-op when the tests do not run as root.
	runCommand(guestproto.Message{ID: "x", Argv: []string{"sh", "-c", "echo $DTX_T; pwd"}, Env: []string{"DTX_T=hello"}, Cwd: dir, User: "root", TimeoutSeconds: 10}, c.send)
	got := c.lines("stdout")
	if len(got) != 2 || got[0] != "hello" || got[1] != dir {
		t.Fatalf("stdout = %q, exit = %+v", got, c.exit())
	}
}

func TestRunCommandKillsTheWholeProcessGroupOnTimeout(t *testing.T) {
	var c collector
	marker := filepath.Join(t.TempDir(), "alive")
	start := time.Now()
	runCommand(guestproto.Message{ID: "x", Argv: []string{"sh", "-c", "(sleep 3; touch " + marker + ") & sleep 60"}, TimeoutSeconds: 1}, c.send)
	if time.Since(start) > 8*time.Second {
		t.Fatal("the timeout did not end the command")
	}
	if e := c.exit(); !e.TimedOut {
		t.Fatalf("exit = %+v", e)
	}
	time.Sleep(3500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a child of the timed-out command kept running")
	}
}

func TestRunCommandReportsAMissingProgram(t *testing.T) {
	var c collector
	runCommand(guestproto.Message{ID: "x", Argv: []string{"/no/such/program"}, TimeoutSeconds: 5}, c.send)
	if e := c.exit(); e.Code == 0 || e.Error == "" {
		t.Fatalf("exit = %+v", e)
	}
}

func TestVeryLongLinesAreSplitNotBuffered(t *testing.T) {
	var c collector
	runCommand(guestproto.Message{ID: "x", Argv: []string{"sh", "-c", "head -c 700000 /dev/zero | tr '\\0' a"}, TimeoutSeconds: 10}, c.send)
	total := 0
	for _, l := range c.lines("stdout") {
		if len(l) > maxLine {
			t.Fatalf("a line of %d bytes was sent", len(l))
		}
		total += len(l)
	}
	if total != 700000 {
		t.Fatalf("received %d bytes", total)
	}
}
