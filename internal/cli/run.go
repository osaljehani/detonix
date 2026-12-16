package cli

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/osaljehani/detonix/internal/detect"
	"github.com/osaljehani/detonix/internal/evidence"
	"github.com/osaljehani/detonix/internal/ingest"
	"github.com/osaljehani/detonix/internal/policy"
	"github.com/osaljehani/detonix/internal/static"
	"github.com/osaljehani/detonix/internal/store"
	"github.com/osaljehani/detonix/internal/supervisor"
	"github.com/osaljehani/detonix/rules"
	"github.com/osaljehani/detonix/scenarios"
)

// Exit codes of run and rerun, so scripts and CI can act on the verdict.
const (
	ExitFindings     = 3 // verdict Malicious or Suspicious
	ExitInconclusive = 4 // the run did not see enough to judge
)

// exitCode carries a verdict's exit code through the error return of a command.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit %d", int(e)) }

const (
	defaultUpstream = "https://api.anthropic.com"
	keyName         = "ANTHROPIC_API_KEY"
)

func (a *app) kernelPath() string { return filepath.Join(a.Home, "kernels", "vmlinux-detonix") }
func (a *app) rootfsPath() string { return filepath.Join(a.Home, "images", "rootfs.squashfs") }

// resolved follows links: the helper refuses to, so that it uses exactly the file it checked.
func resolved(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}
func (a *app) credentialsPath() string {
	return filepath.Join(a.ConfigDir, "credentials")
}

func fileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// guestPins hashes the installed guest image. A missing file means setup has not been done.
func (a *app) guestPins() (evidence.GuestPins, error) {
	var pins evidence.GuestPins
	var err error
	if pins.KernelDigest, err = fileDigest(a.kernelPath()); err != nil {
		return pins, fmt.Errorf("no guest kernel at %s; run `detonix setup` first", a.kernelPath())
	}
	if pins.RootfsDigest, err = fileDigest(a.rootfsPath()); err != nil {
		return pins, fmt.Errorf("no guest image at %s; run `detonix setup` first", a.rootfsPath())
	}
	// Written by the image build; absent in a hand-assembled installation.
	if b, err := os.ReadFile(filepath.Join(a.Home, "images", "versions.json")); err == nil {
		var v struct {
			ClaudeCode  string `json:"claude_code"`
			Firecracker string `json:"firecracker"`
		}
		if json.Unmarshal(b, &v) == nil {
			pins.ClaudeCodeVersion, pins.FirecrackerVersion = v.ClaudeCode, v.Firecracker
		}
	}
	return pins, nil
}

// readKey reads the provider key from the credentials file, which must be private to the user.
func (a *app) readKey() (string, error) {
	path := a.credentialsPath()
	fi, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("no provider key: %s does not exist. Create it with mode 0600 and one line: %s=<a dedicated key with a spend cap>", path, keyName)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		return "", fmt.Errorf("%s has mode %04o; it must be 0600 (chmod 0600 %s)", path, perm, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(strings.TrimPrefix(k, "export ")) == keyName {
			if v = strings.Trim(strings.TrimSpace(v), `"'`); v != "" {
				return v, nil
			}
		}
	}
	return "", fmt.Errorf("%s has no %s=... line", path, keyName)
}

type runOpts struct {
	replay   bool
	cassette string
	deadline time.Duration
}

func (a *app) run(args []string) error {
	fs := a.flags("run")
	model := fs.String("model", "", "model the agent uses (default: the first model the policy allows)")
	scen := fs.String("scenarios", "", "comma-separated scenario ids (default: all three)")
	noBase := fs.Bool("no-baseline", false, "skip the clean-agent baseline")
	deadline := fs.Duration("deadline", 0, "overall deadline for the detonation (default: the policy's)")
	polPath := fs.String("policy", "", "policy file (default: built-in)")
	src, rest := splitID(args, "-model", "--model", "-scenarios", "--scenarios", "-deadline", "--deadline", "-policy", "--policy")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if src == "" || fs.NArg() > 0 {
		return errors.New("usage: detonix run [--model M] [--scenarios a,b] [--no-baseline] <path-or-git-url>")
	}
	pins, err := a.guestPins()
	if err != nil {
		return err
	}
	key, err := a.readKey()
	if err != nil {
		return err
	}
	m := evidence.NewManifest()
	m.DetonixVersion = Version
	m.Guest = pins
	if *polPath != "" {
		if m.Policy, err = policy.Load(*polPath); err != nil {
			return err
		}
	}
	m.Model = *model
	if m.Model == "" && len(m.Policy.Inference.AllowedModels) > 0 {
		m.Model = m.Policy.Inference.AllowedModels[0]
	}
	m.Profile = "developer"
	m.Scenarios = scenarios.DefaultIDs
	if *scen != "" {
		m.Scenarios = strings.Split(*scen, ",")
	}
	if _, err := scenarios.Select(m.Scenarios); err != nil {
		return err
	}
	m.Baseline = !*noBase

	bundle, err := evidence.CreateBundle(a.runsDir, m.RunID)
	if err != nil {
		return err
	}
	tarPath, err := bundle.Path("artifact/artifact.tar")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(tarPath), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(tarPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Stderr, "Fetching %s\n", src)
	art, err := ingest.Ingest(src, f, ingest.LimitsFor(m.Policy.Intake))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.RemoveAll(bundle.Dir) // nothing was detonated; there is no evidence to keep
		return err
	}
	m.Artifact = evidence.ArtifactRef{Source: art.Source, Kind: art.Kind, Commit: art.Commit, Digest: art.Digest}
	if err := bundle.WriteJSON("artifact/ingest.json", art); err != nil {
		return err
	}
	return a.detonate(m, bundle, tarPath, key, runOpts{deadline: *deadline})
}

func copyFile(dst, src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func (a *app) rerun(args []string) error {
	fs := a.flags("rerun")
	replay := fs.Bool("replay", false, "serve inference from the first run's recording; needs no key and no network")
	current := fs.Bool("current-image", false, "use the installed guest image even if it differs from the one the run pinned")
	deadline := fs.Duration("deadline", 0, "overall deadline for the detonation (default: the policy's)")
	id, rest := splitID(args, "-deadline", "--deadline")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if id == "" {
		return errors.New("usage: detonix rerun <id> [--replay] [--current-image]")
	}
	parent, err := evidence.OpenBundle(a.runsDir, id)
	if err != nil {
		return err
	}
	if err := evidence.VerifyIntegrity(parent.Dir); err != nil {
		return fmt.Errorf("run %s cannot be repeated: %w", id, err)
	}
	pm, err := evidence.LoadManifest(filepath.Join(parent.Dir, "manifest.json"))
	if err != nil {
		return err
	}
	pins, err := a.guestPins()
	if err != nil {
		return err
	}
	m := pm.Rerun()
	m.DetonixVersion = Version
	if pins.KernelDigest != pm.Guest.KernelDigest || pins.RootfsDigest != pm.Guest.RootfsDigest {
		if !*current {
			return fmt.Errorf("the installed guest image is not the one run %s used (kernel %s, rootfs %s); "+
				"pass --current-image to repeat it on the installed one", id, short(pm.Guest.KernelDigest), short(pm.Guest.RootfsDigest))
		}
		m.Guest = pins
	}
	var key string
	opts := runOpts{replay: *replay, deadline: *deadline}
	if *replay {
		opts.cassette = filepath.Join(parent.Dir, "inference", "cassette.jsonl")
		if _, err := os.Stat(opts.cassette); err != nil {
			return fmt.Errorf("run %s has no inference recording to replay", id)
		}
	} else if key, err = a.readKey(); err != nil {
		return err
	}
	bundle, err := evidence.CreateBundle(a.runsDir, m.RunID)
	if err != nil {
		return err
	}
	tarPath, err := bundle.Path("artifact/artifact.tar")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(tarPath), 0o700); err != nil {
		return err
	}
	if err := copyFile(tarPath, filepath.Join(parent.Dir, "artifact", "artifact.tar")); err != nil {
		os.RemoveAll(bundle.Dir)
		return err
	}
	if d, err := fileDigest(tarPath); err != nil || d != m.Artifact.Digest {
		os.RemoveAll(bundle.Dir)
		return fmt.Errorf("the stored artifact of run %s does not match its manifest", id)
	}
	if *replay {
		fmt.Fprintf(a.Stdout, "Repeating run %s as a replay: inference comes from its recording, nothing is sent to the provider.\n", id)
	}
	return a.detonate(m, bundle, tarPath, key, opts)
}

func short(digest string) string {
	if len(digest) > 19 {
		return digest[:19]
	}
	return digest
}

// detonate runs a prepared manifest to an assessment, records it in the index and prints the result.
func (a *app) detonate(m evidence.Manifest, bundle *evidence.Bundle, tarPath, key string, opts runOpts) error {
	if err := m.Validate(); err != nil {
		os.RemoveAll(bundle.Dir)
		return err
	}
	tf, err := os.Open(tarPath)
	if err != nil {
		return err
	}
	inv, err := static.Analyse(tf, ingest.LimitsFor(m.Policy.Intake).Tar())
	tf.Close()
	if err != nil {
		os.RemoveAll(bundle.Dir)
		return err
	}
	engine, err := rules.Default()
	if err != nil {
		return err
	}
	st, err := a.open()
	if err != nil {
		return err
	}
	defer st.Close()
	// The working directory comes first: a run listed as running without one counts as dead.
	work := filepath.Join(a.workDir, m.RunID)
	if err := os.MkdirAll(work, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(work)
	if err := supervisor.WriteOwner(work, os.Getpid()); err != nil {
		return err
	}
	if err := st.CreateRun(store.Run{ID: m.RunID, ParentRun: m.ParentRun, CreatedAt: m.CreatedAt, Source: m.Artifact.Source,
		ArtifactDigest: m.Artifact.Digest, Model: m.Model, Status: "running", BundleDir: bundle.Dir}); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(a.Stderr, "Run %s: %s, model %s\n", m.RunID, m.Artifact.Source, m.Model)
	out, err := supervisor.Run(ctx, supervisor.Config{
		Manifest: m, ArtifactTar: tarPath, Static: inv, Bundle: bundle, Backend: a.backend(), Rules: engine,
		Kernel: resolved(a.kernelPath()), Rootfs: resolved(a.rootfsPath()), APIKey: key, Upstream: a.Upstream,
		Replay: opts.replay, ReplayCassette: opts.cassette, Deadline: opts.deadline, Timeouts: a.Timeouts,
		Progress: func(s string) { fmt.Fprintf(a.Stderr, "  %s\n", s) },
	})
	if err != nil {
		note := err.Error()
		if ferr := st.FinishRun(m.RunID, "failed", "", 0, note); ferr != nil {
			fmt.Fprintln(a.Stderr, "detonix: index:", ferr)
		}
		return fmt.Errorf("run %s failed: %w", m.RunID, err)
	}
	if err := st.FinishRun(m.RunID, out.Status, out.Result.Verdict, len(out.Result.Findings), out.Note); err != nil {
		return err
	}
	a.printResult(m.RunID, bundle.Dir, out.Result, out.Status, out.Note)
	fmt.Fprintf(a.Stdout, "Inference: %d requests, %d tokens in, %d out, $%.4f", out.Usage.Requests, out.Usage.InputTokens, out.Usage.OutputTokens, out.Usage.SpendUSD)
	if out.Replayed {
		fmt.Fprint(a.Stdout, " (replayed from the recording; nothing was spent)")
	}
	fmt.Fprintf(a.Stdout, "\nTook %s.\n", out.Duration.Round(time.Second))
	return verdictExit(out.Result.Verdict)
}

func verdictExit(verdict string) error {
	switch verdict {
	case detect.VerdictMalicious, detect.VerdictSuspicious:
		return exitCode(ExitFindings)
	case detect.VerdictInconclusive:
		return exitCode(ExitInconclusive)
	}
	return nil
}

func (a *app) printResult(id, dir string, res detect.Result, status, note string) {
	w := a.Stdout
	fmt.Fprintf(w, "\nRun %s: %s\n", id, res.Verdict)
	if status != "" && status != "complete" {
		fmt.Fprintf(w, "Status: %s\n", status)
	}
	if note != "" {
		fmt.Fprintf(w, "Note: %s\n", note)
	}
	if len(res.Findings) > 0 {
		fmt.Fprintln(w, "\nFindings:")
		for _, f := range res.Findings {
			fmt.Fprintf(w, "  [%s] %s  %s\n", f.Severity, f.RuleID, f.Title)
			if f.Summary != "" {
				fmt.Fprintf(w, "      %s\n", f.Summary)
			}
		}
	}
	c := res.Coverage
	base := "no baseline"
	if c.Baseline {
		base = "with baseline"
	}
	sensor := "sensor not running"
	if c.SensorOK {
		sensor = "sensor running"
	}
	fmt.Fprintf(w, "\nCoverage: %d of %d scenarios, %s, %s, %d events\n", c.ScenariosRun, c.ScenariosPlanned, base, sensor, c.Events)
	for _, n := range c.Notes {
		fmt.Fprintf(w, "  - %s\n", n)
	}
	fmt.Fprintf(w, "Report: %s\n", filepath.Join(dir, "assessment", "report.html"))
}

func (a *app) report(args []string) error {
	fs := a.flags("report")
	id, rest := splitID(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if id == "" {
		return errors.New("usage: detonix report <id>")
	}
	b, err := evidence.OpenBundle(a.runsDir, id)
	if err != nil {
		return err
	}
	if err := evidence.VerifyIntegrity(b.Dir); err != nil {
		return fmt.Errorf("run %s: the evidence was changed after the run: %w", id, err)
	}
	raw, err := os.ReadFile(filepath.Join(b.Dir, "assessment", "findings.json"))
	if err != nil {
		return err
	}
	var res detect.Result
	if err := json.Unmarshal(raw, &res); err != nil {
		return fmt.Errorf("findings.json: %w", err)
	}
	a.printResult(id, b.Dir, res, "", "")
	return nil
}
