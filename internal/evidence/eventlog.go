// Package evidence owns everything a run leaves behind: the bundle directory, the
// hash-chained event log, the integrity file, and the parser for tar streams that come from
// a guest. Only the host process writes here; nothing in this package trusts guest input.
package evidence

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// Event is one normalised observation. The field names follow the common event schema of the
// product specification (v0.3 §13); Seq, Prev and Hash make the log tamper-evident.
type Event struct {
	Seq      int64          `json:"seq"`
	ID       string         `json:"event_id"`
	RunID    string         `json:"session_id"`
	Phase    string         `json:"phase,omitempty"` // "baseline" or "artifact"
	Scenario string         `json:"scenario_id,omitempty"`
	Time     time.Time      `json:"timestamp"`
	Source   string         `json:"source"`
	Type     string         `json:"event_type"`
	Actor    map[string]any `json:"actor,omitempty"`
	Target   map[string]any `json:"target,omitempty"`
	Outcome  string         `json:"outcome,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
	Prev     string         `json:"prev"`
	Hash     string         `json:"hash"`
}

// Outcomes. They keep "the sample tried" apart from "it happened", as the specification requires.
const (
	OutcomeObserved  = "observed"  // seen happening inside the guest
	OutcomeSimulated = "simulated" // answered by the gateway with a synthetic response
	OutcomeBlocked   = "blocked"   // refused by policy
	OutcomeAllowed   = "allowed"   // crossed the boundary with permission (inference)
)

// digest is the hash of the record with its own Hash field empty.
func (e Event) digest() (string, error) {
	e.Hash = ""
	b, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// EventLog appends events to a JSONL file, chaining each record to the one before.
type EventLog struct {
	mu    sync.Mutex
	f     *os.File
	w     *bufio.Writer
	runID string
	seq   int64
	head  string
	bytes int64
}

// CreateEventLog starts a new log. It refuses to overwrite an existing one.
func CreateEventLog(path, runID string) (*EventLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return &EventLog{f: f, w: bufio.NewWriter(f), runID: runID}, nil
}

// Append stamps the event with its sequence number, identifiers and chain hashes, writes it,
// and returns the stamped copy.
// canonical turns a caller's map, whatever Go types it holds, into the generic form it will
// have when the record is read back. The hash is computed over that form, so a record
// verifies the same way in memory and from disk.
func canonical(m map[string]any) (map[string]any, error) {
	if len(m) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	if len(b) <= maxEventPartBytes {
		return out, nil
	}
	// Most of what a record holds was chosen by the guest. Cut long strings first; if the part
	// is still too large (very many keys or elements), keep only the fact that it was.
	clipStrings(out)
	if c, err := json.Marshal(out); err != nil || len(c) > maxEventPartBytes {
		return map[string]any{"truncated": true, "original_bytes": len(b)}, nil
	}
	out["truncated"] = true
	return out, nil
}

// Bounds on one record. Actor, Target and Data are each kept under maxEventPartBytes as
// written, so a record is far below the line length ScanEventLog accepts.
const (
	maxEventString    = 4096
	maxEventPartBytes = 64 << 10
)

func clipStrings(v any) any {
	switch x := v.(type) {
	case string:
		if len(x) > maxEventString {
			return strings.ToValidUTF8(x[:maxEventString], "") + "…"
		}
	case []any:
		for i := range x {
			x[i] = clipStrings(x[i])
		}
	case map[string]any:
		for k, val := range x {
			x[k] = clipStrings(val)
		}
	}
	return v
}

func (l *EventLog) Append(e Event) (Event, error) {
	var err error
	if e.Actor, err = canonical(e.Actor); err != nil {
		return Event{}, err
	}
	if e.Target, err = canonical(e.Target); err != nil {
		return Event{}, err
	}
	if e.Data, err = canonical(e.Data); err != nil {
		return Event{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	e.Seq = l.seq
	e.ID = fmt.Sprintf("evt-%06d", l.seq)
	e.RunID = l.runID
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	e.Prev = l.head
	h, err := e.digest()
	if err != nil {
		l.seq--
		return Event{}, err
	}
	e.Hash = h
	b, err := json.Marshal(e)
	if err != nil {
		l.seq--
		return Event{}, err
	}
	if _, err := l.w.Write(append(b, '\n')); err != nil {
		return Event{}, err
	}
	l.head = h
	l.bytes += int64(len(b)) + 1
	return e, nil
}

// Bytes is the size of the log as written so far.
func (l *EventLog) Bytes() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.bytes
}

// Head returns the hash of the most recent record, or "" for an empty log.
func (l *EventLog) Head() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.head
}

// Flush pushes buffered records to the file.
func (l *EventLog) Flush() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Flush()
}

// Close flushes and closes the log.
func (l *EventLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.w.Flush(); err != nil {
		l.f.Close()
		return err
	}
	return l.f.Close()
}

// ReadEventLog reads a whole log into memory and verifies its chain. It is for small logs
// and tests: a run at the event limit takes hundreds of MiB this way. Use ScanEventLog to go
// through a run's log.
func ReadEventLog(path string) ([]Event, error) {
	var out []Event
	if _, _, err := ScanEventLog(path, func(e Event) error {
		out = append(out, e)
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// ScanEventLog reads a log record by record and verifies its chain: sequence numbers are
// contiguous, each record's hash matches its content, and each record points at the one
// before it. It calls fn with each record once that record has been verified, holds only one
// record at a time, and stops at the first error, its own or fn's. It returns the number of
// records read and the hash of the last one. The chain cannot show that records are missing
// from the end; a reader that knows the writer's Head compares it with that hash.
func ScanEventLog(path string, fn func(Event) error) (n int64, head string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	prev := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var e Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return n, prev, fmt.Errorf("event log: record %d: %w", n+1, err)
		}
		if e.Seq != n+1 {
			return n, prev, fmt.Errorf("event log: record %d has sequence %d (a record was removed or reordered)", n+1, e.Seq)
		}
		if e.Prev != prev {
			return n, prev, fmt.Errorf("event log: record %d does not chain to the record before it", e.Seq)
		}
		want, err := e.digest()
		if err != nil {
			return n, prev, err
		}
		if e.Hash != want {
			return n, prev, fmt.Errorf("event log: record %d was modified (hash mismatch)", e.Seq)
		}
		prev = e.Hash
		n++
		if err := fn(e); err != nil {
			return n, prev, err
		}
	}
	return n, prev, sc.Err()
}

var errNotRegular = errors.New("not a regular file")
