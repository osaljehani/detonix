package supervisor

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type fakeResources struct {
	names     []string
	destroyed []string
	failOn    string
}

func (f *fakeResources) List() ([]string, error) { return f.names, nil }
func (f *fakeResources) Destroy(name string) error {
	if name == f.failOn {
		return errors.New("boom")
	}
	f.destroyed = append(f.destroyed, name)
	return nil
}

const (
	deadRun = "20261216-030000-dead"
	liveRun = "20261216-030100-live"
)

// workdir creates a run's working directory, owned by the given pid.
func workdir(t *testing.T, root, id string, pid int) string {
	t.Helper()
	dir := filepath.Join(root, id)
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "scratch.ext4"), []byte("disk"), 0o644)
	if pid != 0 {
		if err := WriteOwner(dir, pid); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestSweepRemovesWorkDirOfDeadRunAndKeepsLiveOne(t *testing.T) {
	root := t.TempDir()
	dead := workdir(t, root, deadRun, 0) // crashed before it recorded an owner
	live := workdir(t, root, liveRun, os.Getpid())
	res := &fakeResources{}
	rep, err := GC{WorkRoot: root, Resources: res}.Sweep()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dead); !os.IsNotExist(err) {
		t.Error("work directory of a dead run was kept")
	}
	if _, err := os.Stat(live); err != nil {
		t.Error("work directory of a live run was removed")
	}
	if !slices.Equal(rep.WorkDirs, []string{deadRun}) {
		t.Errorf("report = %+v", rep)
	}
}

func TestSweepTreatsStaleOwnerAsDead(t *testing.T) {
	root := t.TempDir()
	dir := workdir(t, root, deadRun, os.Getpid())
	// Same pid, different start time: the pid was reused by an unrelated process.
	os.WriteFile(filepath.Join(dir, ownerFile), []byte("pid="+itoa(os.Getpid())+"\nstart=1\n"), 0o644)
	GC{WorkRoot: root, Resources: &fakeResources{}}.Sweep()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("run whose owner pid was reused was treated as alive")
	}
}

func TestSweepDestroysResourcesOfDeadRunsOnly(t *testing.T) {
	root := t.TempDir()
	workdir(t, root, liveRun, os.Getpid())
	res := &fakeResources{names: []string{"dtx-" + deadRun, "dtx-" + liveRun, "dtx-spike", "cni-1234", "dtx-../../etc"}}
	rep, err := GC{WorkRoot: root, Resources: res}.Sweep()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.destroyed, []string{"dtx-" + deadRun}) {
		t.Fatalf("destroyed %v; only the dead run's namespace may be touched", res.destroyed)
	}
	if !slices.Equal(rep.Resources, []string{"dtx-" + deadRun}) {
		t.Errorf("report = %+v", rep)
	}
}

func TestSweepContinuesAfterAFailureAndReportsIt(t *testing.T) {
	root := t.TempDir()
	other := "20261216-030200-gone"
	res := &fakeResources{names: []string{"dtx-" + deadRun, "dtx-" + other}, failOn: "dtx-" + deadRun}
	rep, err := GC{WorkRoot: root, Resources: res}.Sweep()
	if err == nil {
		t.Fatal("failure to destroy a resource was not reported")
	}
	if !slices.Equal(res.destroyed, []string{"dtx-" + other}) || !slices.Equal(rep.Resources, []string{"dtx-" + other}) {
		t.Fatalf("sweep stopped at the first failure: destroyed=%v report=%+v", res.destroyed, rep)
	}
}

func TestSweepIgnoresForeignEntriesInWorkRoot(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "not-a-run"), 0o755)
	os.WriteFile(filepath.Join(root, "notes.txt"), []byte("x"), 0o644)
	rep, err := GC{WorkRoot: root, Resources: &fakeResources{}}.Sweep()
	if err != nil || len(rep.WorkDirs) != 0 {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
	if _, err := os.Stat(filepath.Join(root, "not-a-run")); err != nil {
		t.Error("a directory that is not a run was removed")
	}
}

func TestSweepWithoutHelperStillCleansWorkDirs(t *testing.T) {
	root := t.TempDir()
	dead := workdir(t, root, deadRun, 0)
	rep, err := GC{WorkRoot: root}.Sweep()
	if err != nil || !slices.Equal(rep.WorkDirs, []string{deadRun}) {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
	if _, err := os.Stat(dead); !os.IsNotExist(err) {
		t.Error("dead work directory kept")
	}
}
