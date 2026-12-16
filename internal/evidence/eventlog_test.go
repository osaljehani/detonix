package evidence

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeEvents(t *testing.T, path string, n int) {
	t.Helper()
	l, err := CreateEventLog(path, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := l.Append(Event{Source: "sensor", Type: "exec", Time: time.Unix(1700000000+int64(i), 0).UTC(),
			Actor: map[string]any{"pid": i}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestEventLogAssignsSequenceAndChainsHashes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	writeEvents(t, path, 3)
	evs, err := ReadEventLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 3 {
		t.Fatalf("got %d events, want 3", len(evs))
	}
	for i, e := range evs {
		if e.Seq != int64(i+1) || e.ID == "" || e.RunID != "run-1" || e.Hash == "" {
			t.Errorf("event %d not stamped: %+v", i, e)
		}
		if i > 0 && e.Prev != evs[i-1].Hash {
			t.Errorf("event %d prev=%q, want hash of previous %q", i, e.Prev, evs[i-1].Hash)
		}
	}
}

func TestVerifyEventLogDetectsEditedRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	writeEvents(t, path, 3)
	b, _ := os.ReadFile(path)
	tampered := strings.Replace(string(b), `"pid":1`, `"pid":999`, 1)
	if tampered == string(b) {
		t.Fatal("test setup: nothing replaced")
	}
	os.WriteFile(path, []byte(tampered), 0o644)
	if _, err := ReadEventLog(path); err == nil {
		t.Fatal("edited record was accepted")
	}
}

func TestVerifyEventLogDetectsRemovedRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	writeEvents(t, path, 3)
	b, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(b), "\n")
	os.WriteFile(path, []byte(lines[0]+lines[2]), 0o644)
	if _, err := ReadEventLog(path); err == nil {
		t.Fatal("log with a removed record was accepted")
	}
}

func TestEventLogHeadIsHashOfLastRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	l, _ := CreateEventLog(path, "run-1")
	e, _ := l.Append(Event{Source: "lifecycle", Type: "start"})
	if l.Head() != e.Hash {
		t.Fatalf("head %q, want %q", l.Head(), e.Hash)
	}
	l.Close()
}

// Callers attach their own types to events. A record must verify after it has been written
// and read back, whatever Go type its data had in memory.
func TestTypedEventDataVerifiesAfterReadingBack(t *testing.T) {
	type hit struct {
		Kind     string `json:"kind"`
		CanaryID string `json:"canary_id"`
		Count    int    `json:"count"`
	}
	path := filepath.Join(t.TempDir(), "events.jsonl")
	l, err := CreateEventLog(path, "20261216-032712-k3f9")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(Event{Source: "gateway.http", Type: "http_request",
		Target: map[string]any{"zeta": 1, "alpha": int64(2)},
		Data:   map[string]any{"canaries": []hit{{Kind: "npm_token", CanaryID: "c1", Count: 2}}, "usage": &hit{Kind: "x"}, "n": int64(7)}}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	events, err := ReadEventLog(path)
	if err != nil {
		t.Fatalf("a record written by this package does not verify: %v", err)
	}
	if got := events[0].Data["canaries"].([]any)[0].(map[string]any)["canary_id"]; got != "c1" {
		t.Fatalf("data = %+v", events[0].Data)
	}
}

func TestScanEventLogVisitsRecordsInOrderOneAtATime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	writeEvents(t, path, 5)
	var seqs []int64
	n, _, err := ScanEventLog(path, func(e Event) error {
		seqs = append(seqs, e.Seq)
		return nil
	})
	if err != nil || n != 5 {
		t.Fatalf("n = %d, err = %v", n, err)
	}
	for i, s := range seqs {
		if s != int64(i+1) {
			t.Fatalf("sequence numbers %v", seqs)
		}
	}
}

func TestScanEventLogStopsAtTheCallersError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	writeEvents(t, path, 5)
	stop := errors.New("stop")
	calls := 0
	_, _, err := ScanEventLog(path, func(e Event) error {
		calls++
		if e.Seq == 2 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || calls != 2 {
		t.Fatalf("err = %v after %d calls", err, calls)
	}
}

func TestScanEventLogRejectsAnEditedRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	writeEvents(t, path, 3)
	b, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(b), `"pid":2`, `"pid":999`, 1)), 0o644)
	if _, _, err := ScanEventLog(path, func(Event) error { return nil }); err == nil {
		t.Fatal("edited record was accepted")
	}
}

// A chain that verifies can still be missing its last records. The hash of the last record read
// tells a reader that knows the writer's head whether the log ends where it was written.
func TestScanEventLogReturnsTheHashOfTheLastRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	l, _ := CreateEventLog(path, "run-1")
	for i := 0; i < 3; i++ {
		l.Append(Event{Source: "sensor", Type: "exec"})
	}
	head := l.Head()
	l.Close()
	if _, got, err := ScanEventLog(path, func(Event) error { return nil }); err != nil || got != head {
		t.Fatalf("head %q err %v, want %q", got, err, head)
	}
	b, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(b), "\n")
	os.WriteFile(path, []byte(lines[0]+lines[1]), 0o644)
	if n, got, err := ScanEventLog(path, func(Event) error { return nil }); err != nil || n != 2 || got == head {
		t.Fatalf("truncated log: n %d head %q err %v", n, got, err)
	}
}
