// Package cli implements the detonix command line. It runs unprivileged; anything that needs
// root goes through the detonix-netd helper.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"unicode/utf8"

	"github.com/osaljehani/detonix/internal/evidence"
	"github.com/osaljehani/detonix/internal/netd"
	"github.com/osaljehani/detonix/internal/store"
	"github.com/osaljehani/detonix/internal/supervisor"
)

// Version is set at build time with -ldflags.
var Version = "dev"

// Env is everything the CLI takes from its surroundings, so tests can supply their own.
type Env struct {
	Home      string // data directory; default ~/.local/share/detonix
	ConfigDir string // holds the credentials file; default ~/.config/detonix
	Stdout    io.Writer
	Stderr    io.Writer

	KVM      string              // default /dev/kvm
	Backend  supervisor.Backend  // nil: the detonix-netd helper
	Upstream string              // provider base URL; default https://api.anthropic.com
	Timeouts supervisor.Timeouts // zero: the supervisor's defaults
}

const usage = `Detonix runs untrusted agent skills, plugins and MCP servers in a disposable microVM
and reports what they did.

Usage:
  detonix setup                    check that the host has what a run needs
  detonix run <path-or-git-url>    detonate an artifact and report
  detonix rerun <id> [--replay]    repeat a run from its manifest
  detonix report <id>              show a run's verdict, findings and report
  detonix export <id> [-o file]    write a verified evidence bundle as a tar
  detonix ls                       list runs
  detonix gc                       remove resources left behind by dead runs
  detonix version

run and rerun exit with 0 when nothing malicious was observed, 3 on a Malicious or
Suspicious verdict, 4 when the run was inconclusive and 1 on an error.
`

type app struct {
	Env
	runsDir string
	workDir string
	dbPath  string
}

// Main runs one command and returns the process exit code.
func Main(args []string, env Env) int {
	if env.Stdout == nil {
		env.Stdout = os.Stdout
	}
	if env.Stderr == nil {
		env.Stderr = os.Stderr
	}
	// Much of what is printed (paths, process names, error text) was chosen by the software
	// under test. None of it may move the cursor or rewrite a line the analyst relies on.
	env.Stdout, env.Stderr = plainWriter{env.Stdout}, plainWriter{env.Stderr}
	if env.Home == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintln(env.Stderr, "detonix:", err)
			return 1
		}
		env.Home = filepath.Join(home, ".local", "share", "detonix")
	}
	if env.ConfigDir == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			fmt.Fprintln(env.Stderr, "detonix:", err)
			return 1
		}
		env.ConfigDir = filepath.Join(dir, "detonix")
	}
	if env.KVM == "" {
		env.KVM = "/dev/kvm"
	}
	if env.Upstream == "" {
		env.Upstream = defaultUpstream
	}
	a := &app{Env: env, runsDir: filepath.Join(env.Home, "runs"), workDir: filepath.Join(env.Home, "work"), dbPath: filepath.Join(env.Home, "detonix.db")}
	if len(args) == 0 {
		fmt.Fprint(env.Stderr, usage)
		return 2
	}
	cmds := map[string]func([]string) error{
		"setup":   a.setup,
		"run":     a.run,
		"rerun":   a.rerun,
		"report":  a.report,
		"ls":      a.ls,
		"gc":      a.gc,
		"export":  a.export,
		"version": func([]string) error { fmt.Fprintln(a.Stdout, "detonix", Version); return nil },
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprint(env.Stdout, usage)
		return 0
	}
	cmd, ok := cmds[args[0]]
	if !ok {
		fmt.Fprintf(env.Stderr, "detonix: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	if err := os.MkdirAll(env.Home, 0o700); err != nil {
		fmt.Fprintln(env.Stderr, "detonix:", err)
		return 1
	}
	// A crashed run must not leave the host dirty: every command cleans up first.
	if args[0] != "gc" && args[0] != "version" {
		if _, err := a.sweep(); err != nil {
			fmt.Fprintln(env.Stderr, "detonix: cleanup:", err)
		}
	}
	if err := cmd(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 2
		}
		if errors.Is(err, errNotReady) {
			return 1
		}
		var code exitCode
		if errors.As(err, &code) {
			return int(code)
		}
		fmt.Fprintln(env.Stderr, "detonix:", err)
		return 1
	}
	return 0
}

// backend is what creates networks and VMs: the root helper, unless a test supplied its own.
func (a *app) backend() supervisor.Backend {
	if a.Backend != nil {
		return a.Backend
	}
	return &netd.Client{Socket: netd.DefaultSocket}
}

func (a *app) sweep() (supervisor.Report, error) {
	gc := supervisor.GC{WorkRoot: a.workDir}
	// Privileged leftovers can only be listed through the helper; without it there are none
	// this user could have created.
	if a.Backend == nil {
		if _, err := os.Stat(netd.DefaultSocket); err == nil {
			gc.Resources = &netd.Client{Socket: netd.DefaultSocket}
		}
	}
	rep, err := gc.Sweep()
	a.markDead(rep.WorkDirs)
	return rep, err
}

// markDead records runs whose supervisor died as aborted, so they do not stay "running".
// swept are the runs whose working directory was just removed; a run that is listed as
// running but has no working directory at all died the same way.
func (a *app) markDead(swept []string) {
	if _, err := os.Stat(a.dbPath); err != nil {
		return
	}
	st, err := a.open()
	if err != nil {
		return
	}
	defer st.Close()
	runs, err := st.ListRuns(0)
	if err != nil {
		return
	}
	dead := map[string]bool{}
	for _, id := range swept {
		dead[id] = true
	}
	for _, r := range runs {
		if r.Status != "running" {
			continue
		}
		if _, err := os.Stat(filepath.Join(a.workDir, r.ID)); dead[r.ID] || os.IsNotExist(err) {
			_ = st.FinishRun(r.ID, "aborted", "", 0, "the supervisor stopped before the run finished; no assessment was made")
		}
	}
}

func (a *app) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("detonix "+name, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	return fs
}

func (a *app) open() (*store.Store, error) { return store.Open(a.dbPath) }

func (a *app) ls(args []string) error {
	fs := a.flags("ls")
	n := fs.Int("n", 30, "number of runs to show (0 for all)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := a.open()
	if err != nil {
		return err
	}
	defer s.Close()
	runs, err := s.ListRuns(*n)
	if err != nil {
		return err
	}
	if len(runs) == 0 {
		fmt.Fprintln(a.Stdout, "No runs yet. Start one with: detonix run <path-or-git-url>")
		return nil
	}
	w := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "RUN\tSTATUS\tVERDICT\tFINDINGS\tSOURCE")
	for _, r := range runs {
		verdict := r.Verdict
		if verdict == "" {
			verdict = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n", r.ID, r.Status, verdict, r.Findings, r.Source)
	}
	return w.Flush()
}

func (a *app) gc(args []string) error {
	if err := a.flags("gc").Parse(args); err != nil {
		return err
	}
	rep, err := a.sweep()
	for _, id := range rep.WorkDirs {
		fmt.Fprintf(a.Stdout, "removed working directory of run %s\n", id)
	}
	for _, name := range rep.Resources {
		fmt.Fprintf(a.Stdout, "destroyed %s\n", name)
	}
	if err == nil && rep.Empty() {
		fmt.Fprintln(a.Stdout, "Nothing to clean.")
	}
	return err
}

func (a *app) export(args []string) error {
	fs := a.flags("export")
	out := fs.String("o", "", "output file (default detonix-<id>.tar in the current directory)")
	id, rest := splitID(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if id == "" {
		return errors.New("usage: detonix export <id> [-o file]")
	}
	b, err := evidence.OpenBundle(a.runsDir, id)
	if err != nil {
		return err
	}
	path := *out
	if path == "" {
		path = "detonix-" + id + ".tar"
	}
	tmp := path + ".partial"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if err := evidence.Export(b.Dir, f); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Verified and exported run %s to %s\n", id, path)
	return nil
}

// splitID takes the first argument that is neither a flag nor the value of a flag as the run
// id (or source), so that both "export <id> -o f" and "export -o f <id>" work. valued names
// the flags that take a separate value, besides -o.
func splitID(args []string, valued ...string) (string, []string) {
	takesValue := func(s string) bool {
		if s == "-o" {
			return true
		}
		for _, v := range valued {
			if s == v {
				return true
			}
		}
		return false
	}
	for i, s := range args {
		if strings.HasPrefix(s, "-") || (i > 0 && takesValue(args[i-1])) {
			continue
		}
		rest := append(append([]string{}, args[:i]...), args[i+1:]...)
		return s, rest
	}
	return "", args
}

// plainWriter replaces terminal control characters with "?". Newline and tab pass.
type plainWriter struct{ w io.Writer }

func (p plainWriter) Write(b []byte) (int, error) {
	out := make([]byte, 0, len(b))
	for _, r := range string(b) {
		switch {
		case r == '\n' || r == '\t':
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			r = '?'
		case (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c:
			r = '?' // bidirectional controls reorder what a terminal shows
		}
		out = utf8.AppendRune(out, r)
	}
	if _, err := p.w.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}
