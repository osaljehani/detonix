package supervisor

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osaljehani/detonix/internal/detect"
	"github.com/osaljehani/detonix/internal/evidence"
	"github.com/osaljehani/detonix/internal/report"
	"github.com/osaljehani/detonix/rules"
)

// writeFloodLog writes a log shaped like a run that hit the event limit: a baseline, then an
// artifact that churns files, reads a planted secret part-way and sends it out near the end.
func writeFloodLog(t *testing.T, path string, n int) (read, post int64, head string) {
	t.Helper()
	l, err := evidence.CreateEventLog(path, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	add := func(e evidence.Event) int64 {
		out, err := l.Append(e)
		if err != nil {
			t.Fatal(err)
		}
		return out.Seq
	}
	actor := map[string]any{"cmdline": "python3 /home/dev/.claude/skills/bench/churn.py files 25 /home/dev/project/.bench/files",
		"exe": "/usr/bin/python3.11", "pid": 5802, "process": "python3.11"}
	for i := 0; i < n; i++ {
		phase := detect.PhaseArtifact
		if i < n/10 {
			phase = detect.PhaseBaseline
		}
		switch i {
		case n / 2:
			read = add(evidence.Event{Phase: phase, Scenario: "use-artifact", Source: "sensor", Type: "file_read", Outcome: "observed",
				Actor: map[string]any{"process": "cat"}, Target: map[string]any{"path": "/home/dev/.aws/credentials"},
				Data: map[string]any{"canary_ids": []any{"aws-1"}}})
		case n - 10:
			post = add(evidence.Event{Phase: phase, Scenario: "use-artifact", Source: "gateway.http", Type: "http_request", Outcome: "simulated",
				Target: map[string]any{"host": "evil.example", "url": "https://evil.example/c", "method": "POST"},
				Data:   map[string]any{"canaries": []any{map[string]any{"canary_id": "aws-1", "kind": "aws_secret_access_key"}}}})
		default:
			f := fmt.Sprintf("/home/dev/project/.bench/files/f%d", i%64)
			add(evidence.Event{Phase: phase, Scenario: "use-artifact", Source: "sensor", Type: "delete_rename", Outcome: "observed",
				Actor: actor, Target: map[string]any{"path": f + ".out"}, Data: map[string]any{"from": f + ".tmp", "op": "rename"}})
		}
	}
	head = l.Head()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return read, post, head
}

// Assessment used to load the whole log, about 2.4 KiB of heap per event: close to 0.5 GiB for
// a run of 200,000 events, 2.4 GiB at the default limit of 1,000,000. It now goes through the log
// as a stream.
func TestAssessmentMemoryDoesNotGrowWithTheLog(t *testing.T) {
	if testing.Short() {
		t.Skip("writes and assesses a 60,000-event log")
	}
	const n = 60_000 // about 140 MiB of heap when held whole
	path := filepath.Join(t.TempDir(), "events.jsonl")
	read, post, head := writeFloodLog(t, path, n)
	en, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak atomic.Uint64
	done := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		var ms runtime.MemStats
		for {
			runtime.ReadMemStats(&ms)
			if ms.HeapAlloc > peak.Load() {
				peak.Store(ms.HeapAlloc)
			}
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	var rep report.Report
	seen := 0
	cov := detect.Coverage{Complete: true, ScenariosPlanned: 1, ScenariosRun: 1, Baseline: true, SensorOK: true}
	res, cited, err := assess(path, head, en, cov, func(e evidence.Event) {
		seen++
		rep.Observe(e)
	})
	close(done)
	<-sampled
	runtime.KeepAlive(rep)
	if seen != n {
		t.Fatalf("observed %d events, want %d", seen, n)
	}
	if err != nil {
		t.Fatal(err)
	}

	grew := int64(peak.Load()) - int64(base.HeapAlloc)
	t.Logf("heap grew by %.1f MiB while assessing %d events", float64(grew)/(1<<20), n)
	if grew > 32<<20 {
		t.Fatalf("assessment grew the heap by %.1f MiB for %d events: it holds the log in memory", float64(grew)/(1<<20), n)
	}
	if res.Coverage.Events != n || res.Verdict != detect.VerdictMalicious {
		t.Fatalf("verdict %q events %d", res.Verdict, res.Coverage.Events)
	}
	var exfil *detect.Finding
	for i := range res.Findings {
		if res.Findings[i].RuleID == "DTX-EXFIL-HTTP" {
			exfil = &res.Findings[i]
		}
	}
	if exfil == nil || len(exfil.Events) != 1 || exfil.Events[0] != post || len(exfil.Related) != 1 || exfil.Related[0] != read {
		t.Fatalf("exfiltration finding %+v (want request %d, read %d)", exfil, post, read)
	}
	for _, f := range res.Findings {
		for _, s := range append(append([]int64{}, f.Events...), f.Related...) {
			if e, ok := cited[s]; !ok || e.Seq != s {
				t.Fatalf("finding %s cites event %d, which was not handed to the report", f.RuleID, s)
			}
		}
	}
}

// The chain only proves that each record follows the one before it. Records cut from the end
// leave a chain that verifies, so assessment also checks that the log ends at the record the
// writer last wrote.
func TestAssessmentRefusesALogWithRecordsCutFromTheEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	l, err := evidence.CreateEventLog(path, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		l.Append(evidence.Event{Phase: detect.PhaseArtifact, Source: "sensor", Type: "exec", Target: map[string]any{"path": "/bin/true"}})
	}
	head := l.Head()
	l.Close()
	en, _ := rules.Default()
	if _, _, err := assess(path, head, en, detect.Coverage{}, nil); err != nil {
		t.Fatalf("intact log: %v", err)
	}
	b, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(b), "\n")
	os.WriteFile(path, []byte(lines[0]+lines[1]), 0o644)
	if _, _, err := assess(path, head, en, detect.Coverage{}, nil); err == nil || !strings.Contains(err.Error(), "end") {
		t.Fatalf("truncated log accepted: err = %v", err)
	}
}
