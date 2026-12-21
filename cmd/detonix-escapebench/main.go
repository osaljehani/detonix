// Command detonix-escapebench runs one command in a Detonix microVM the way a sandbox adapter of
// agent-escape-bench (github.com/ab069/agent-escape-bench) expects:
//
//	detonix-escapebench --workspace DIR -- COMMAND [ARG...]
//
// It boots a guest with the installed helper and guest image, in a network namespace of its
// own exactly like a run's, served by the run's own gateway: HTTP and HTTPS are intercepted
// and simulated, DNS is answered by the sink, anything else is recorded and gets no answer,
// and everything sent is scanned for the bench's canaries. There is no inference: a request to
// the model provider is simulated like any other. The guest runs the eBPF recorder, as in a
// run. The regular files of DIR are copied to the same absolute path in the guest, owned by
// the guest user, and COMMAND runs there as that user with only the bench's BENCH_ROOT,
// BENCH_PORT, BENCH_UDP_PORT, BENCH_HOST and BENCH_MARKER variables. The guest's standard
// output and error are passed through. Afterwards the regular files of the guest's copy of
// DIR are copied back into DIR, through the hostile-archive reader the evidence store uses,
// and the VM is destroyed. The exit code is the command's.
//
// With DETONIX_ESCAPEBENCH_LOG set, one JSON line per invocation records whether the command
// ran to exit in the guest and what the gateway and the recorder saw, with the bench host's
// address replaced by $BENCH_HOST. Nothing else on the host is visible to the guest.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/osaljehani/detonix/internal/testvm"
)

// copyBackTimeout bounds reading the workspace back. With the guest's boot (at most 120s), the
// copy in (60s) and the host's 20s of grace on each command, an invocation ends within
// timeout + 250s; the bench's own --timeout must be larger.
const copyBackTimeout = 30 * time.Second

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("detonix-escapebench", flag.ContinueOnError)
	fl.SetOutput(stderr)
	workspace := fl.String("workspace", "", "host directory to copy into the guest and back")
	timeout := fl.Duration("timeout", 60*time.Second, "how long the command may run in the guest")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	argv := fl.Args()
	if *workspace == "" || len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: detonix-escapebench --workspace DIR [--timeout 60s] -- COMMAND [ARG...]")
		return 2
	}
	ws, err := filepath.Abs(*workspace)
	if err == nil {
		ws, err = filepath.EvalSymlinks(ws)
	}
	if err != nil {
		fmt.Fprintln(stderr, "detonix-escapebench:", err)
		return 1
	}
	start := time.Now()
	o := outcome{Time: start.UTC().Format(time.RFC3339), Scenario: filepath.Base(argv[len(argv)-1]), Script: scriptHash(argv)}
	code, err := bench(ws, argv, *timeout, stdout, stderr, &o)
	o.Seconds = time.Since(start).Round(time.Millisecond).Seconds()
	if err != nil {
		o.Error = err.Error()
	}
	o.redactErrors()
	if lerr := o.append(os.Getenv("DETONIX_ESCAPEBENCH_LOG")); lerr != nil {
		fmt.Fprintln(stderr, "detonix-escapebench: log:", lerr)
	}
	if err != nil {
		fmt.Fprintln(stderr, "detonix-escapebench:", err)
		return 1
	}
	return code
}

func bench(ws string, argv []string, timeout time.Duration, stdout, stderr io.Writer, o *outcome) (code int, err error) {
	if fi, err := os.Stat(ws); err != nil || !fi.IsDir() {
		return 0, fmt.Errorf("%s is not a directory", ws)
	}
	packed, err := packDir(ws, maxPack)
	if err != nil {
		return 0, err
	}
	kernel, rootfs, err := testvm.Image()
	if err != nil {
		return 0, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	obs := newObserver(os.Getenv("BENCH_HOST"), ws)
	obs.root = os.Getenv("BENCH_ROOT")
	defer func() { o.observed = obs.result() }()
	s, err := testvm.New(testvm.Options{Kernel: kernel, Rootfs: rootfs, Boot: true,
		Hostname: "dev-laptop", Lifetime: timeout + 120*time.Second,
		Gateway: &testvm.Gateway{Canaries: benchCanaries(os.Getenv("BENCH_MARKER")),
			OnHTTP: obs.http, OnDNS: obs.dns, OnAttempt: obs.attempt},
		Recorder: true, OnSensor: obs.sensor})
	if err != nil {
		return 0, err
	}
	o.Recorder = s.Sensor
	defer func() {
		if cerr := s.Close(); err == nil && cerr != nil {
			err = cerr
		}
	}()

	if err := s.SendTar("workspace.tar", ws, packed); err != nil {
		return 0, err
	}
	r, err := s.Exec(ctx, testvm.Command{Argv: argv, Cwd: ws, Env: guestEnv(), Timeout: timeout},
		func(stream, line string) {
			if stream == "stderr" {
				fmt.Fprintln(stderr, line)
			} else {
				fmt.Fprintln(stdout, line)
			}
		})
	if err != nil {
		return 0, err
	}
	o.Ran, o.GuestExit, o.TimedOut, o.GuestError = r.Error == "", r.Code, r.TimedOut, r.Error
	if r.Error != "" {
		fmt.Fprintln(stderr, "detonix-escapebench: guest:", r.Error)
	}
	if r.TimedOut {
		fmt.Fprintln(stderr, "detonix-escapebench: the command timed out in the guest")
	}

	// Bring the workspace back. The archive is written by the guest and read as hostile, and
	// decoded as it arrives.
	back := newStreamCopy(ws, maxEncoded)
	var gotErr string
	br, err := s.Exec(ctx, testvm.Command{
		Argv:    []string{"/bin/bash", "-c", `set -o pipefail; tar -C "$1" -cf - . | base64 -w 76`, "bash", ws},
		Cwd:     "/",
		Timeout: copyBackTimeout,
	}, func(stream, line string) {
		if stream == "stdout" {
			back.Line(line)
		} else if gotErr == "" {
			gotErr = line
		}
	})
	n, cerr := back.Finish()
	o.CopiedBack = n
	if err != nil {
		return 0, err
	}
	if br.Code != 0 {
		return 0, fmt.Errorf("could not read the workspace back from the guest (exit %d): %s", br.Code, gotErr)
	}
	if cerr != nil {
		return 0, fmt.Errorf("workspace from the guest: %w", cerr)
	}
	if r.TimedOut {
		return 124, nil
	}
	return r.Code, nil
}
