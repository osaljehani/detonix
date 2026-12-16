// Package store is the index of runs: one SQLite file, opened by the CLI when it needs it.
// Evidence itself lives in bundle directories; the index only points at them.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver, no cgo
)

// Run statuses.
const (
	StatusRunning  = "running"
	StatusComplete = "complete"
	StatusFailed   = "failed"  // Detonix could not finish the run
	StatusAborted  = "aborted" // stopped by deadline, budget or the user
)

// ErrNotFound is returned when a run id is not in the index.
var ErrNotFound = errors.New("run not found")

// Run is one row of the index.
type Run struct {
	ID             string
	ParentRun      string
	CreatedAt      time.Time
	FinishedAt     time.Time
	Source         string
	ArtifactDigest string
	Model          string
	Status         string
	Verdict        string
	Findings       int
	Note           string
	BundleDir      string
}

// Store wraps the database handle.
type Store struct{ db *sql.DB }

const schema = `
CREATE TABLE IF NOT EXISTS runs (
	id              TEXT PRIMARY KEY,
	parent_run      TEXT NOT NULL DEFAULT '',
	created_at      INTEGER NOT NULL,
	finished_at     INTEGER NOT NULL DEFAULT 0,
	source          TEXT NOT NULL,
	artifact_digest TEXT NOT NULL,
	model           TEXT NOT NULL,
	status          TEXT NOT NULL,
	verdict         TEXT NOT NULL DEFAULT '',
	findings        INTEGER NOT NULL DEFAULT 0,
	note            TEXT NOT NULL DEFAULT '',
	bundle_dir      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS runs_created ON runs (created_at DESC);
CREATE INDEX IF NOT EXISTS runs_artifact ON runs (artifact_digest);
`

// Open opens or creates the index.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: %w", err)
	}
	return &Store{db: db}, nil
}

// Close releases the database.
func (s *Store) Close() error { return s.db.Close() }

// CreateRun adds a run. The id must be new.
func (s *Store) CreateRun(r Run) error {
	_, err := s.db.Exec(`INSERT INTO runs (id, parent_run, created_at, source, artifact_digest, model, status, bundle_dir)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.ParentRun, r.CreatedAt.UTC().UnixMilli(), r.Source, r.ArtifactDigest, r.Model, r.Status, r.BundleDir)
	if err != nil {
		return fmt.Errorf("store: create run %s: %w", r.ID, err)
	}
	return nil
}

// FinishRun records how a run ended.
func (s *Store) FinishRun(id, status, verdict string, findings int, note string) error {
	res, err := s.db.Exec(`UPDATE runs SET status = ?, verdict = ?, findings = ?, note = ?, finished_at = ? WHERE id = ?`,
		status, verdict, findings, note, time.Now().UTC().UnixMilli(), id)
	if err != nil {
		return fmt.Errorf("store: finish run %s: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return nil
}

const columns = `id, parent_run, created_at, finished_at, source, artifact_digest, model, status, verdict, findings, note, bundle_dir`

func scan(row interface{ Scan(...any) error }) (Run, error) {
	var r Run
	var created, finished int64
	err := row.Scan(&r.ID, &r.ParentRun, &created, &finished, &r.Source, &r.ArtifactDigest, &r.Model, &r.Status, &r.Verdict, &r.Findings, &r.Note, &r.BundleDir)
	if err != nil {
		return Run{}, err
	}
	r.CreatedAt = time.UnixMilli(created).UTC()
	if finished != 0 {
		r.FinishedAt = time.UnixMilli(finished).UTC()
	}
	return r, nil
}

// GetRun returns one run.
func (s *Store) GetRun(id string) (Run, error) {
	r, err := scan(s.db.QueryRow(`SELECT `+columns+` FROM runs WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Run{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return r, err
}

// ListRuns returns the most recent runs, newest first. A limit of 0 means no limit.
func (s *Store) ListRuns(limit int) ([]Run, error) {
	if limit <= 0 {
		limit = -1
	}
	rows, err := s.db.Query(`SELECT `+columns+` FROM runs ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
