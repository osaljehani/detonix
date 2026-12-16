package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "detonix.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func run(id string, at time.Time) Run {
	return Run{ID: id, CreatedAt: at, Source: "./skill", ArtifactDigest: "sha256:aa", Model: "m", Status: StatusRunning, BundleDir: "/b/" + id}
}

func TestCreateAndGetRun(t *testing.T) {
	s := open(t)
	at := time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)
	if err := s.CreateRun(run("20261216-030000-aaaa", at)); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetRun("20261216-030000-aaaa")
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != "./skill" || !got.CreatedAt.Equal(at) || got.Status != StatusRunning || got.BundleDir != "/b/20261216-030000-aaaa" {
		t.Fatalf("round trip lost data: %+v", got)
	}
}

func TestGetUnknownRunIsNotFound(t *testing.T) {
	if _, err := open(t).GetRun("20261216-030000-zzzz"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestCreateRunTwiceFails(t *testing.T) {
	s := open(t)
	r := run("20261216-030000-aaaa", time.Now())
	s.CreateRun(r)
	if err := s.CreateRun(r); err == nil {
		t.Fatal("duplicate run id accepted")
	}
}

func TestFinishRunRecordsOutcome(t *testing.T) {
	s := open(t)
	s.CreateRun(run("20261216-030000-aaaa", time.Now()))
	if err := s.FinishRun("20261216-030000-aaaa", StatusComplete, "Malicious", 3, "canary sent"); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetRun("20261216-030000-aaaa")
	if got.Status != StatusComplete || got.Verdict != "Malicious" || got.Findings != 3 || got.Note != "canary sent" || got.FinishedAt.IsZero() {
		t.Fatalf("outcome not stored: %+v", got)
	}
	if err := s.FinishRun("20261216-030000-zzzz", StatusFailed, "", 0, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("finishing unknown run: err = %v", err)
	}
}

func TestListRunsNewestFirst(t *testing.T) {
	s := open(t)
	base := time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)
	s.CreateRun(run("20261216-030000-aaaa", base))
	s.CreateRun(run("20261216-030200-cccc", base.Add(2*time.Minute)))
	s.CreateRun(run("20261216-030100-bbbb", base.Add(time.Minute)))
	rs, err := s.ListRuns(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 || rs[0].ID != "20261216-030200-cccc" || rs[1].ID != "20261216-030100-bbbb" {
		t.Fatalf("order or limit wrong: %+v", rs)
	}
}

func TestReopenKeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "detonix.db")
	s, _ := Open(path)
	s.CreateRun(run("20261216-030000-aaaa", time.Now()))
	s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, err := s2.GetRun("20261216-030000-aaaa"); err != nil {
		t.Fatalf("run lost after reopen: %v", err)
	}
}
