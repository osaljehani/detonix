package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osaljehani/detonix/internal/guestproto"
)

const (
	maxBlob  = 7 << 30 // the largest artifact a policy can let intake accept; streamed, never held
	caPath   = "/usr/local/share/ca-certificates/corp-root-ca.crt"
	caBundle = "/etc/ssl/certs/ca-certificates.crt"
	falcoDir = "/dtx/falco"
)

// netUp configures the guest side of the tap: one address, one default route, the gateway as
// resolver. Whatever the guest does with this, the far end is a namespace with no way out.
func netUp() {
	for _, c := range [][]string{
		{"ip", "link", "set", "lo", "up"},
		{"ip", "addr", "add", "10.77.0.2/24", "dev", "eth0"},
		{"ip", "link", "set", "eth0", "up"},
		{"ip", "route", "add", "default", "via", "10.77.0.1"},
	} {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			say("FAIL net %v: %v %s", c, err, out)
			halt()
		}
	}
	must("resolv.conf", os.WriteFile("/etc/resolv.conf", []byte("nameserver 10.77.0.1\n"), 0o644))
}

// applyJob sets the clock, the host name and the run's certificate authority.
func applyJob(j *guestproto.Job) {
	if j.Epoch > 0 {
		ts := unix.Timespec{Sec: j.Epoch}
		if err := unix.ClockSettime(unix.CLOCK_REALTIME, &ts); err != nil {
			say("WARN clock: %v", err)
		}
	}
	if j.Hostname != "" {
		_ = unix.Sethostname([]byte(j.Hostname))
		_ = os.WriteFile("/etc/hostname", []byte(j.Hostname+"\n"), 0o644)
		_ = os.WriteFile("/etc/hosts", []byte("127.0.0.1 localhost "+j.Hostname+"\n"), 0o644)
	}
	if j.CACert != "" {
		_ = os.MkdirAll(filepath.Dir(caPath), 0o755)
		must("write CA", os.WriteFile(caPath, []byte(j.CACert), 0o644))
		f, err := os.OpenFile(caBundle, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
		must("open CA bundle", err)
		_, err = f.WriteString("\n" + j.CACert)
		must("append CA", err)
		f.Close()
	}
}

// selfPID is where the recording rules name the recorder's own process. The rules cannot
// name it by path: /usr/bin/falco is an ordinary program that anyone in the guest may start,
// with their own code loaded into it, and whatever ran under that name would go unrecorded.
const selfPID = "__DTX_FALCO_PID__"

// falcoStart writes the recorder's own process id into the rules and then becomes the
// recorder, so that the id is known before the rules are read and is still right afterwards.
const falcoStart = `sed -i "s/` + selfPID + `/$$/g" "$1" && ! grep -q ` + selfPID + ` "$1" && exec falco -c "$2"`

// probeArg is the argument of this run's readiness probes. The host chooses it; a host that
// did not gets one made up here, never a fixed one.
func probeArg(j *guestproto.Job) string {
	if len(j.Probe) >= 16 {
		return j.Probe
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "dtx-probe-" + hex.EncodeToString(b)
}

// pinned reports whether the rules exclude exactly the process pid as the recorder.
func pinned(rules []byte, pid int) bool {
	return !bytes.Contains(rules, []byte(selfPID)) && regexp.MustCompile(`\bproc\.pid=`+strconv.Itoa(pid)+`\b`).Match(rules)
}

// startSensor starts the recorder and proves that it records before returning. Falco logs
// that it has opened its source before its probes are attached, so readiness is shown the
// only reliable way: start marker processes until one of them comes back as an event.
func startSensor(j *guestproto.Job, send func(guestproto.Message) error) string {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return "the guest kernel has no BTF"
	}
	_ = os.MkdirAll(falcoDir, 0o755)
	cfgPath, rulesPath := filepath.Join(falcoDir, "falco.yaml"), filepath.Join(falcoDir, "recording.yaml")
	if err := os.WriteFile(cfgPath, []byte(j.FalcoConfig), 0o644); err != nil {
		return err.Error()
	}
	if err := os.WriteFile(rulesPath, []byte(j.FalcoRules), 0o644); err != nil {
		return err.Error()
	}
	falco := exec.Command("/bin/sh", "-c", falcoStart, "falco", rulesPath, cfgPath)
	stdout, err := falco.StdoutPipe()
	if err != nil {
		return err.Error()
	}
	falco.Stderr = os.Stdout // the console: start-up problems end up in the run's console log
	if err := falco.Start(); err != nil {
		return "start falco: " + err.Error()
	}
	probe := probeArg(j)
	sawProbe := make(chan struct{})
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		r := bufio.NewReaderSize(stdout, 1<<20)
		seen := false
		for {
			line, err := r.ReadString('\n')
			if len(line) > 1 {
				// Only this run's probes are kept back. The nonce is known to nobody else in the
				// guest, so nothing else can ride along.
				if strings.Contains(line, probe) {
					if !seen {
						seen = true
						close(sawProbe)
					}
				} else {
					_ = send(guestproto.Message{Type: guestproto.TypeSensor, Line: strings.TrimRight(line, "\n")})
				}
			}
			if err != nil {
				_ = send(guestproto.Message{Type: guestproto.TypeLog, Text: "the sensor's output ended: " + err.Error()})
				return
			}
		}
	}()
	deadline := time.After(30 * time.Second)
	for {
		_ = exec.Command("/bin/true", probe).Run()
		select {
		case <-sawProbe:
			if rules, err := os.ReadFile(rulesPath); err != nil || !pinned(rules, falco.Process.Pid) {
				return "the recording rules do not name the recorder's own process"
			}
			return "ok"
		case <-ended:
			return "falco exited during start-up"
		case <-deadline:
			return "falco did not report the readiness probe within 30 seconds"
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func modeRun() {
	netUp()
	var conn *os.File
	var err error
	for i := 0; i < 50; i++ {
		if conn, err = dialHost(guestproto.ControlPort); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	must("dial host", err)
	c := guestproto.NewConn(conn)
	var uts unix.Utsname
	_ = unix.Uname(&uts)
	must("hello", c.Send(guestproto.Message{Type: guestproto.TypeHello, Version: guestproto.Version,
		Info: map[string]string{"kernel": unix.ByteSliceToString(uts.Release[:])}}))
	for {
		m, err := c.Recv()
		if err != nil {
			say("host connection ended: %v", err)
			return
		}
		switch m.Type {
		case guestproto.TypeJob:
			if m.Job == nil {
				continue
			}
			applyJob(m.Job)
			info := map[string]string{"sensor": "off"}
			if m.Job.Sensor {
				info["sensor"] = startSensor(m.Job, c.Send)
			}
			say("READY sensor=%s", info["sensor"])
			_ = c.Send(guestproto.Message{Type: guestproto.TypeReady, Info: info})
		case guestproto.TypeBlob:
			r, err := c.BlobReader(m, maxBlob)
			if err != nil {
				say("FAIL blob: %v", err)
				return
			}
			done := guestproto.Message{Type: guestproto.TypeBlobDone, Name: m.Name}
			if filepath.IsAbs(m.Dest) && filepath.Clean(m.Dest) == m.Dest {
				uid, gid := 0, 0
				if m.Owner == "dev" {
					uid, gid = devUID, devGID
				}
				if err := unpack(r, m.Dest, uid, gid); err != nil {
					done.Error = err.Error()
				}
			} else {
				done.Error = "destination must be a clean absolute path"
			}
			_, _ = io.Copy(io.Discard, r) // keep the stream in step whatever happened
			_ = c.Send(done)
		case guestproto.TypeExec:
			go runCommand(m, c.Send)
		case guestproto.TypeSync:
			unix.Sync()
			_ = c.Send(guestproto.Message{Type: guestproto.TypeSynced})
		case guestproto.TypeShutdown:
			unix.Sync()
			return
		}
	}
}
