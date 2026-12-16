// Package supervisor owns the life of a run: it creates the resources, enforces the deadline
// and budgets, kills the VM without the guest's cooperation, and cleans up after crashes.
package supervisor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/osaljehani/detonix/internal/evidence"
)

// ResourcePrefix starts the name of every privileged resource Detonix creates: the network
// namespace, the jail and the cgroup of run X are all called dtx-X.
const ResourcePrefix = "dtx-"

const ownerFile = "owner"

// Resources is the privileged side of cleanup, implemented by the detonix-netd client.
type Resources interface {
	List() ([]string, error)   // names of existing dtx-* resources
	Destroy(name string) error // remove namespace, jail and cgroup of that name
}

// GC removes what crashed or killed runs left behind.
type GC struct {
	WorkRoot  string    // directory holding one working directory per run
	Resources Resources // nil when the helper is not installed
}

// Report lists what a sweep removed.
type Report struct {
	WorkDirs  []string // run ids whose working directory was removed
	Resources []string // privileged resources that were destroyed
}

// Empty reports whether the sweep found nothing to clean.
func (r Report) Empty() bool { return len(r.WorkDirs) == 0 && len(r.Resources) == 0 }

func itoa(n int) string { return strconv.Itoa(n) }

// startTime returns the kernel's start time of a process (field 22 of /proc/pid/stat), which
// together with the pid identifies a process even after the pid is reused.
func startTime(pid int) (string, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')') // the command name may contain spaces and parentheses
	if i < 0 {
		return "", false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return "", false
	}
	return f[19], true
}

// WriteOwner records which process owns a run's working directory.
func WriteOwner(dir string, pid int) error {
	st, ok := startTime(pid)
	if !ok {
		return fmt.Errorf("supervisor: process %d does not exist", pid)
	}
	return os.WriteFile(filepath.Join(dir, ownerFile), []byte(fmt.Sprintf("pid=%d\nstart=%s\n", pid, st)), 0o644)
}

// ownerAlive reports whether the process recorded as owner of dir is still running.
func ownerAlive(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, ownerFile))
	if err != nil {
		return false
	}
	var pid int
	var start string
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(l, "=")
		switch k {
		case "pid":
			pid, _ = strconv.Atoi(v)
		case "start":
			start = v
		}
	}
	if pid <= 0 {
		return false
	}
	now, ok := startTime(pid)
	return ok && now == start
}

// Sweep removes the working directory and privileged resources of every run whose owning
// process is gone. It only ever touches names of the exact form a run produces, keeps going
// after a failure, and returns all failures joined.
func (g GC) Sweep() (Report, error) {
	var rep Report
	var errs []error
	alive := map[string]bool{}

	entries, err := os.ReadDir(g.WorkRoot)
	if err != nil && !os.IsNotExist(err) {
		return rep, err
	}
	for _, e := range entries {
		id := e.Name()
		if !e.IsDir() || !evidence.ValidRunID(id) {
			continue
		}
		dir := filepath.Join(g.WorkRoot, id)
		if ownerAlive(dir) {
			alive[id] = true
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			errs = append(errs, fmt.Errorf("gc: remove %s: %w", dir, err))
			continue
		}
		rep.WorkDirs = append(rep.WorkDirs, id)
	}

	if g.Resources != nil {
		names, err := g.Resources.List()
		if err != nil {
			errs = append(errs, fmt.Errorf("gc: list resources: %w", err))
		}
		sort.Strings(names)
		for _, name := range names {
			id, ok := strings.CutPrefix(name, ResourcePrefix)
			if !ok || !evidence.ValidRunID(id) || alive[id] {
				continue
			}
			if err := g.Resources.Destroy(name); err != nil {
				errs = append(errs, fmt.Errorf("gc: destroy %s: %w", name, err))
				continue
			}
			rep.Resources = append(rep.Resources, name)
		}
	}
	sort.Strings(rep.WorkDirs)
	return rep, errors.Join(errs...)
}
