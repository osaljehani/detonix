package main

import (
	"bytes"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/osaljehani/detonix/internal/guestproto"
)

const (
	devUID  = 1000
	devGID  = 1000
	devHome = "/home/dev"
	maxLine = 256 << 10
)

// lineWriter turns a byte stream into output messages, one per line. A line longer than
// maxLine is sent in pieces, so memory stays bounded whatever the command prints.
type lineWriter struct {
	mu     sync.Mutex
	id     string
	stream string
	send   func(guestproto.Message) error
	buf    []byte
}

func (w *lineWriter) emit(b []byte) {
	_ = w.send(guestproto.Message{Type: guestproto.TypeOutput, ID: w.id, Stream: w.stream, Line: string(bytes.ToValidUTF8(b, []byte("?")))})
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		if i := bytes.IndexByte(w.buf, '\n'); i >= 0 && i <= maxLine {
			w.emit(bytes.TrimSuffix(w.buf[:i], []byte("\r")))
			w.buf = w.buf[i+1:]
		} else if len(w.buf) >= maxLine {
			w.emit(w.buf[:maxLine])
			w.buf = w.buf[maxLine:]
		} else {
			return len(p), nil
		}
	}
}

func (w *lineWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buf) > 0 {
		w.emit(w.buf)
		w.buf = nil
	}
}

func baseEnv(user string) []string {
	if os.Geteuid() != 0 {
		return os.Environ() // not PID 1 in a guest: a test on a developer's machine
	}
	env := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "TERM=dumb", "SHELL=/bin/bash"}
	if user == "root" {
		return append(env, "HOME=/root", "USER=root", "LOGNAME=root")
	}
	return append(env, "HOME="+devHome, "USER=dev", "LOGNAME=dev")
}

// runCommand runs one command, streams its output and always ends with an exit message.
// The command gets its own session; on timeout the whole process group is killed.
func runCommand(m guestproto.Message, send func(guestproto.Message) error) {
	exit := guestproto.Message{Type: guestproto.TypeExit, ID: m.ID}
	defer func() { _ = send(exit) }()
	if len(m.Argv) == 0 {
		exit.Code, exit.Error = 127, "empty command"
		return
	}
	cmd := exec.Command(m.Argv[0], m.Argv[1:]...)
	cmd.Dir = m.Cwd
	cmd.Env = append(baseEnv(m.User), m.Env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if os.Geteuid() == 0 && m.User != "root" {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: devUID, Gid: devGID, Groups: []uint32{devGID}}
	}
	stdout := &lineWriter{id: m.ID, stream: "stdout", send: send}
	stderr := &lineWriter{id: m.ID, stream: "stderr", send: send}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	// A command may leave children holding its output open. Do not wait for them.
	cmd.WaitDelay = 3 * time.Second
	if err := cmd.Start(); err != nil {
		exit.Code, exit.Error = 127, err.Error()
		return
	}
	timeout := time.Duration(m.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	var timedOut atomic.Bool
	timer := time.AfterFunc(timeout, func() {
		timedOut.Store(true)
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	})
	_ = cmd.Wait()
	timer.Stop()
	stdout.flush()
	stderr.flush()
	exit.TimedOut = timedOut.Load()
	exit.Code = cmd.ProcessState.ExitCode()
	if exit.Code < 0 {
		exit.Code = 137
	}
}
