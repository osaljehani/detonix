package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osaljehani/detonix/internal/guestproto"
)

type member struct {
	name     string
	size     int64
	realsize string
	body     []byte
}

func readStream(t *testing.T, b []byte) ([]member, guestproto.ExtractSummary) {
	t.Helper()
	var out []member
	var sum guestproto.ExtractSummary
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(tr)
		out = append(out, member{h.Name, h.Size, h.PAXRecords["DETONIX.realsize"], body})
	}
	if len(out) == 0 || out[len(out)-1].name != guestproto.ExtractSummaryName {
		t.Fatalf("the stream does not end with the summary: %d members", len(out))
	}
	if err := json.Unmarshal(out[len(out)-1].body, &sum); err != nil {
		t.Fatal(err)
	}
	return out[:len(out)-1], sum
}

func put(t *testing.T, root, rel string, size int64) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("persist\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if size > 0 {
		if err := os.Truncate(p, size); err != nil { // sparse: costs no disk
			t.Fatal(err)
		}
	}
}

func index(ms []member, name string) int {
	for i, m := range ms {
		if m.name == name {
			return i
		}
	}
	return -1
}

func TestExtractSendsEverythingOnceAndEndsWithASummary(t *testing.T) {
	root := t.TempDir()
	put(t, root, "home/dev/.bashrc", 0)
	put(t, root, "home/dev/.claude/settings.json", 0)
	put(t, root, "home/dev/project/src/a.js", 0)
	var buf bytes.Buffer
	sum, err := extractTree(root, &buf, guestproto.DefaultExtractLimits)
	if err != nil {
		t.Fatal(err)
	}
	ms, got := readStream(t, buf.Bytes())
	if got != sum || sum.Truncated != 0 || sum.Skipped != 0 || sum.StoppedEarly || sum.Sent != len(ms) {
		t.Fatalf("summary = %+v for %d members", got, len(ms))
	}
	seen := map[string]int{}
	for _, m := range ms {
		seen[m.name]++
	}
	for _, want := range []string{"home/", "home/dev/", "home/dev/.bashrc", "home/dev/.claude/", "home/dev/.claude/settings.json", "home/dev/project/src/a.js"} {
		if seen[want] != 1 {
			t.Errorf("%s sent %d times", want, seen[want])
		}
	}
}

// A directory of large files that sorts before everything else in the home directory used to
// spend the host's whole allowance before .bashrc was reached.
func TestPersistenceFilesAreSentBeforeAFloodAndTheFloodIsReported(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 6; i++ {
		put(t, root, fmt.Sprintf("home/dev/!x/%03d", i), 1<<20)
	}
	put(t, root, "home/dev/.bashrc", 0)
	put(t, root, "home/dev/project/.git/hooks/pre-commit", 0)
	var buf bytes.Buffer
	sum, err := extractTree(root, &buf, guestproto.ExtractLimits{MaxBytes: 3 << 20, MaxEntries: 1000})
	if err != nil {
		t.Fatal(err)
	}
	ms, _ := readStream(t, buf.Bytes())
	rc, flood := index(ms, "home/dev/.bashrc"), index(ms, "home/dev/!x/000")
	if rc < 0 || flood < 0 || rc > flood || index(ms, "home/dev/project/.git/hooks/pre-commit") > flood {
		t.Fatalf(".bashrc at %d, flood at %d", rc, flood)
	}
	if string(ms[rc].body) != "persist\n" {
		t.Fatalf(".bashrc content = %q", ms[rc].body)
	}
	if sum.Truncated != 4 || sum.StoppedEarly {
		t.Fatalf("summary = %+v, want 4 files listed without content", sum)
	}
	var total int64
	for _, m := range ms {
		total += m.size
		if strings.HasPrefix(m.name, "home/dev/!x/0") && m.size == 0 && m.realsize != "1048576" {
			t.Errorf("%s was listed without its real size (%q)", m.name, m.realsize)
		}
	}
	if total > 3<<20 {
		t.Fatalf("%d bytes of content were sent; the budget is %d", total, 3<<20)
	}
}

func TestExtractStopsAtTheEntryBudgetAndSaysSo(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 50; i++ {
		put(t, root, fmt.Sprintf("home/dev/!x/%03d", i), 0)
	}
	put(t, root, "home/dev/.bashrc", 0)
	var buf bytes.Buffer
	sum, err := extractTree(root, &buf, guestproto.ExtractLimits{MaxBytes: 1 << 20, MaxEntries: 20})
	if err != nil {
		t.Fatal(err)
	}
	ms, _ := readStream(t, buf.Bytes())
	if !sum.StoppedEarly || len(ms) != 19 || index(ms, "home/dev/.bashrc") != 0 {
		t.Fatalf("summary %+v, %d members, .bashrc at %d", sum, len(ms), index(ms, "home/dev/.bashrc"))
	}
}

func TestUnreadableEntriesAreCounted(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	root := t.TempDir()
	put(t, root, "home/dev/secret/a", 0)
	put(t, root, "home/dev/b", 0)
	os.Chmod(filepath.Join(root, "home/dev/b"), 0)
	os.Chmod(filepath.Join(root, "home/dev/secret"), 0)
	defer os.Chmod(filepath.Join(root, "home/dev/secret"), 0o755)
	var buf bytes.Buffer
	sum, err := extractTree(root, &buf, guestproto.DefaultExtractLimits)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Skipped != 2 {
		t.Fatalf("summary = %+v, want the unreadable file and the unreadable directory counted", sum)
	}
}

func TestLimitsComeFromTheHostOrDefault(t *testing.T) {
	got := readLimits(strings.NewReader(`{"max_bytes":1234,"max_entries":56}`+"\n"), time.Second)
	if got.MaxBytes != 1234 || got.MaxEntries != 56 {
		t.Fatalf("limits = %+v", got)
	}
	pr, pw := io.Pipe() // a host that says nothing
	defer pw.Close()
	if got := readLimits(pr, 50*time.Millisecond); got != guestproto.DefaultExtractLimits {
		t.Fatalf("limits = %+v", got)
	}
	if got := readLimits(strings.NewReader("{\"max_bytes\":-5}\n"), time.Second); got != guestproto.DefaultExtractLimits {
		t.Fatalf("limits = %+v", got)
	}
}

func TestProbeArgumentIsTheHostsOrRandomNeverFixed(t *testing.T) {
	if got := probeArg(&guestproto.Job{Probe: "dtx-probe-0123456789abcdef"}); got != "dtx-probe-0123456789abcdef" {
		t.Fatalf("probe = %q", got)
	}
	a, b := probeArg(&guestproto.Job{}), probeArg(&guestproto.Job{Probe: "short"})
	if a == b || len(a) < 32 || strings.Contains(a, "sensor-ready") {
		t.Fatalf("probes without a host nonce: %q, %q", a, b)
	}
}

func TestRulesMustNameTheRecorderByItsProcessID(t *testing.T) {
	if !pinned([]byte("condition: (proc.pid=1 or proc.pid=412)\n"), 412) {
		t.Fatal("pinned rules refused")
	}
	for name, rules := range map[string]string{
		"placeholder left": "condition: (proc.pid=1 or proc.pid=__DTX_FALCO_PID__)\n",
		"another process":  "condition: (proc.pid=1 or proc.pid=4120)\n",
		"by path":          "condition: (proc.exepath in (/usr/bin/falco, /dtx-init))\n",
	} {
		if pinned([]byte(rules), 412) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The start command, run for real with a stand-in for falco: the rules must hold the id of
// the very process that then reads them.
func TestStartCommandWritesItsOwnProcessIDIntoTheRules(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "recording.yaml")
	os.WriteFile(rules, []byte("condition: (proc.pid=1 or proc.pid="+selfPID+")\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "falco"), []byte("#!/bin/sh\necho $$\n"), 0o755)
	cmd := exec.Command("/bin/sh", "-c", falcoStart, "falco", rules, "cfg")
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(rules)
	if strings.TrimSpace(string(out)) != fmt.Sprint(cmd.Process.Pid) || !pinned(b, cmd.Process.Pid) {
		t.Fatalf("stand-in ran as %s, started as %d, rules: %s", out, cmd.Process.Pid, b)
	}
}
