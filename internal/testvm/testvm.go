// Package testvm boots a detonation microVM outside a run, for tests and benchmarks that need
// to put commands in a real guest and watch what reaches the host.
//
// A Sandbox is one run's network, created by the installed detonix-netd helper exactly as a run
// creates it. By default every TCP connection is answered by a fixed banner and every DNS query
// by the DNS sink. With Options.Gateway the run's own gateway serves the network instead: HTTP
// and HTTPS simulation with TLS interception, the DNS sink and the record of every other
// attempt, scanning what it receives for canaries, but with no inference behind it. With Boot
// it also holds a guest started with the same Spec role and boot arguments as a run, which runs
// commands sent over vsock, and with Options.Recorder the guest runs the eBPF recorder as in a
// run. There is no evidence store and no assessment.
package testvm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/osaljehani/detonix/internal/canary"
	"github.com/osaljehani/detonix/internal/evidence"
	"github.com/osaljehani/detonix/internal/gateway/dns"
	"github.com/osaljehani/detonix/internal/gateway/httpx"
	"github.com/osaljehani/detonix/internal/gateway/pcap"
	"github.com/osaljehani/detonix/internal/guestproto"
	"github.com/osaljehani/detonix/internal/netd"
	"github.com/osaljehani/detonix/internal/sensor"
	"github.com/osaljehani/detonix/rules"
)

// SinkBanner is what every TCP connection from the guest receives.
const SinkBanner = "DETONIX-SINK"

// maxFrames bounds the frames kept from the tap.
const maxFrames = 20000

// Image returns the installed guest kernel and root filesystem, resolved to the files the
// symbolic links in the data directory ($DETONIX_HOME or ~/.local/share/detonix) point to.
func Image() (kernel, rootfs string, err error) {
	data := os.Getenv("DETONIX_HOME")
	if data == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", "", err
		}
		data = filepath.Join(home, ".local", "share", "detonix")
	}
	if kernel, err = filepath.EvalSymlinks(filepath.Join(data, "kernels", "vmlinux-detonix")); err != nil {
		return "", "", err
	}
	if rootfs, err = filepath.EvalSymlinks(filepath.Join(data, "images", "rootfs.squashfs")); err != nil {
		return "", "", err
	}
	return kernel, rootfs, nil
}

// Options says what New builds.
type Options struct {
	Kernel, Rootfs string
	Boot           bool   // start a guest; without it, only the network exists
	Hostname       string // the guest's hostname; default "probe"
	Lifetime       time.Duration
	Client         *netd.Client // default: the installed helper

	Gateway  *Gateway          // serve the run's gateway instead of the banner sink
	Recorder bool              // start the recorder in the guest (needs Boot)
	OnSensor func(line string) // each recorder event; called from the reader goroutine
}

// Gateway is what the run's gateway reports. Every callback may be nil. They are called from
// the gateway's own goroutines.
type Gateway struct {
	Canaries  canary.Set // what to look for in everything the guest sends
	OnHTTP    func(httpx.Event)
	OnDNS     func(dns.Query)
	OnAttempt func(pcap.Attempt) // the first packet from the guest to each destination: a TCP SYN or any other protocol
}

// Sandbox is one run's network and, if booted, its guest.
type Sandbox struct {
	Run string
	Net *netd.Net
	VM  *netd.VM
	DNS *dns.Sink

	// Sensor is the recorder's state as the guest reported it when ready ("ok", "off" or
	// the reason it failed).
	Sensor string

	client         *netd.Client
	kernel, rootfs string
	conn           *guestproto.Conn
	lines          chan guestproto.Message

	mu      sync.Mutex
	tcp     int
	packets [][]byte
	closers []func()
	closed  bool
}

// New creates the network and, with o.Boot, boots the guest and waits until it is ready for
// commands. On error everything created so far is removed.
func New(o Options) (s *Sandbox, err error) {
	c := o.Client
	if c == nil {
		c = &netd.Client{}
	}
	s = &Sandbox{Run: evidence.NewRunID(), client: c, kernel: o.Kernel, rootfs: o.Rootfs, lines: make(chan guestproto.Message, 256)}
	defer func() {
		if err != nil {
			s.Close()
			s = nil
		}
	}()
	n, err := c.Create(s.Run)
	if err != nil {
		return s, err
	}
	s.Net = n
	s.closers = append(s.closers, n.Close)

	l, err := net.FileListener(n.TCP)
	if err != nil {
		return s, err
	}
	s.closers = append(s.closers, func() { l.Close() })
	pc, err := net.FilePacketConn(n.UDP)
	if err != nil {
		return s, err
	}
	s.closers = append(s.closers, func() { pc.Close() })
	s.DNS = &dns.Sink{Answer: [4]byte(net.ParseIP(netd.GatewayIP).To4())}

	var caPEM []byte
	if g := o.Gateway; g != nil {
		ca, err := httpx.NewCA()
		if err != nil {
			return s, err
		}
		caPEM = ca.CertPEM()
		// No Infer handler: a request to the provider is simulated like any other.
		hs := &httpx.Server{CA: ca, Scanner: g.Canaries.Scanner(), OnEvent: g.OnHTTP}
		s.closers = append(s.closers, func() { hs.Close() })
		go hs.Serve(l)
		s.DNS.OnQuery = g.OnDNS
		pw, err := pcap.NewWriter(io.Discard, 0)
		if err != nil {
			return s, err
		}
		flows := pcap.NewFlows(n.GatewayMAC)
		flows.OnNew = g.OnAttempt
		go pcap.Capture(n.Pcap, pw, flows)
	} else {
		go s.serveTCP(l)
		go s.capture(int(n.Pcap.Fd()))
	}
	go s.DNS.Serve(pc)

	if !o.Boot {
		return s, nil
	}
	life := o.Lifetime
	if life <= 0 {
		life = 300 * time.Second
	}
	vm, err := c.Launch(s.Run, netd.Spec{Role: netd.RoleRun, Kernel: o.Kernel, Rootfs: o.Rootfs,
		BootArgs: netd.BootArgs(netd.RoleRun), VCPU: 2, MemMiB: 1024, ScratchMiB: 512, LifetimeSeconds: int(life / time.Second)})
	if err != nil {
		return s, err
	}
	s.VM = vm
	s.closers = append(s.closers, vm.Close)
	go io.Copy(io.Discard, vm.Console)

	vl, err := net.FileListener(vm.Vsock)
	if err != nil {
		return s, err
	}
	vl.(*net.UnixListener).SetUnlinkOnClose(false)
	vl.(*net.UnixListener).SetDeadline(time.Now().Add(30 * time.Second))
	gc, err := vl.Accept()
	vl.Close()
	if err != nil {
		return s, fmt.Errorf("the guest did not connect: %w", err)
	}
	s.closers = append(s.closers, func() { gc.Close() })
	s.conn = guestproto.NewConn(gc)
	// The argument of the guest's readiness probes: random, as in a run.
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return s, err
	}
	probe := "dtx-probe-" + hex.EncodeToString(nonce)
	go func() {
		for {
			m, err := s.conn.Recv()
			if err != nil {
				close(s.lines)
				return
			}
			if m.Type == guestproto.TypeSensor {
				if e, ok := sensor.Parse(m.Line); ok && sensor.IsProbe(e, probe) {
					continue
				}
				if o.OnSensor != nil {
					o.OnSensor(m.Line)
				}
				continue
			}
			if m.Type == guestproto.TypeBlob { // never sent in this mode; keep the stream in step
				if err := s.conn.ReadBlob(m, io.Discard, 1<<20); err != nil {
					close(s.lines)
					return
				}
				continue
			}
			s.lines <- m
		}
	}()
	if _, err := s.await(guestproto.TypeHello, 30*time.Second); err != nil {
		return s, err
	}
	hostname := o.Hostname
	if hostname == "" {
		hostname = "probe"
	}
	job := &guestproto.Job{RunID: s.Run, Epoch: time.Now().Unix(), Hostname: hostname, CACert: string(caPEM), Probe: probe}
	if o.Recorder {
		cfg, err := rules.Files.ReadFile("falco/falco.yaml")
		if err != nil {
			return s, err
		}
		rec, err := rules.Files.ReadFile("falco/recording.yaml")
		if err != nil {
			return s, err
		}
		job.Sensor, job.FalcoConfig, job.FalcoRules = true, string(cfg), string(rec)
	}
	if err := s.conn.Send(guestproto.Message{Type: guestproto.TypeJob, Job: job}); err != nil {
		return s, err
	}
	ready, err := s.await(guestproto.TypeReady, 60*time.Second)
	if err != nil {
		return s, err
	}
	s.Sensor = ready.Info["sensor"]
	return s, nil
}

func (s *Sandbox) serveTCP(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.tcp++
		s.mu.Unlock()
		go func() {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 4096)
			conn.Read(buf)
			fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(SinkBanner), SinkBanner)
		}()
	}
}

// capture keeps every frame on the tap, as the host sees it.
func (s *Sandbox) capture(fd int) {
	syscall.SetNonblock(fd, false)
	buf := make([]byte, 65536)
	for {
		k, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return
		}
		s.mu.Lock()
		if len(s.packets) < maxFrames {
			s.packets = append(s.packets, append([]byte(nil), buf[:k]...))
		}
		s.mu.Unlock()
	}
}

// Close stops the guest and removes the network. It returns the helper's error, if removing
// the network failed. It is safe to call more than once.
func (s *Sandbox) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	closers := s.closers
	s.mu.Unlock()
	for i := len(closers) - 1; i >= 0; i-- {
		closers[i]()
	}
	if s.Net == nil {
		return nil
	}
	if err := s.client.Destroy(netd.Prefix + s.Run); err != nil {
		return fmt.Errorf("destroy: %w", err)
	}
	return nil
}

var errGone = errors.New("the guest went away")

func (s *Sandbox) await(typ string, d time.Duration) (guestproto.Message, error) {
	deadline := time.After(d)
	for {
		select {
		case m, ok := <-s.lines:
			if !ok {
				return guestproto.Message{}, fmt.Errorf("%w while waiting for %s", errGone, typ)
			}
			if m.Type == typ {
				return m, nil
			}
		case <-deadline:
			return guestproto.Message{}, fmt.Errorf("no %s from the guest within %s", typ, d)
		}
	}
}

// Command is one command to run in the guest.
type Command struct {
	Argv    []string
	User    string // "dev" (default) or "root"
	Cwd     string // default "/"
	Env     []string
	Timeout time.Duration // enforced by the guest; default 40s
}

// Result is how a command ended.
type Result struct {
	Code     int
	TimedOut bool
	Error    string // the guest could not run it
}

// Exec runs a command in the guest. Each line of output goes to line with its stream
// ("stdout" or "stderr"); line may be nil. The host gives up 20 seconds after the guest's own
// timeout. Exec is not safe for concurrent use.
func (s *Sandbox) Exec(ctx context.Context, c Command, line func(stream, text string)) (Result, error) {
	if s.conn == nil {
		return Result{}, errors.New("testvm: no guest")
	}
	if c.User == "" {
		c.User = "dev"
	}
	if c.Cwd == "" {
		c.Cwd = "/"
	}
	if c.Timeout <= 0 {
		c.Timeout = 40 * time.Second
	}
	id := fmt.Sprintf("c%d", time.Now().UnixNano())
	if err := s.conn.Send(guestproto.Message{Type: guestproto.TypeExec, ID: id, Argv: c.Argv, User: c.User,
		Cwd: c.Cwd, Env: c.Env, TimeoutSeconds: int((c.Timeout + time.Second - 1) / time.Second)}); err != nil {
		return Result{}, err
	}
	deadline := time.After(c.Timeout + 20*time.Second)
	for {
		select {
		case m, ok := <-s.lines:
			if !ok {
				return Result{}, errGone
			}
			if m.ID != id {
				continue
			}
			switch m.Type {
			case guestproto.TypeOutput:
				if line != nil {
					line(m.Stream, m.Line)
				}
			case guestproto.TypeExit:
				return Result{Code: m.Code, TimedOut: m.TimedOut, Error: m.Error}, nil
			}
		case <-deadline:
			return Result{}, fmt.Errorf("command did not finish: %q", c.Argv)
		case <-ctx.Done():
			return Result{}, ctx.Err()
		}
	}
}

// Sh runs a shell command in the guest as dev, from /, and returns its output (both streams,
// one line each) and exit code.
func (s *Sandbox) Sh(script string) (string, int, error) {
	var out bytes.Buffer
	r, err := s.Exec(context.Background(), Command{Argv: []string{"/bin/bash", "-c", script}}, func(_, text string) {
		out.WriteString(text + "\n")
	})
	return out.String(), r.Code, err
}

// SendTar unpacks a tar archive at dest in the guest, owned by dev.
func (s *Sandbox) SendTar(name, dest string, data []byte) error {
	if s.conn == nil {
		return errors.New("testvm: no guest")
	}
	if err := s.conn.SendBlob(guestproto.Message{Name: name, Dest: dest, Owner: "dev"}, bytes.NewReader(data), int64(len(data))); err != nil {
		return err
	}
	m, err := s.await(guestproto.TypeBlobDone, 60*time.Second)
	if err != nil {
		return err
	}
	if m.Error != "" {
		return fmt.Errorf("the guest could not unpack %s: %s", name, m.Error)
	}
	return nil
}

// Extract stops the guest and reads its disk back through the extractor VM, as a run does at
// its end: the host tells the extractor its limits and reads a tar that ends with the
// extractor's summary. fn gets every member but the summary. A stream that ends without a
// summary is an error. The sandbox has no guest afterwards.
func (s *Sandbox) Extract(lim evidence.TarLimits, timeout time.Duration, fn func(e evidence.TarEntry, content io.Reader) error) (guestproto.ExtractSummary, error) {
	var none guestproto.ExtractSummary
	if s.conn == nil {
		return none, errors.New("testvm: no guest")
	}
	if err := s.conn.Send(guestproto.Message{Type: guestproto.TypeSync}); err != nil {
		return none, err
	}
	if _, err := s.await(guestproto.TypeSynced, 10*time.Second); err != nil {
		return none, err
	}
	_ = s.conn.Send(guestproto.Message{Type: guestproto.TypeShutdown})
	s.VM.Close()
	s.conn = nil
	vm, err := s.client.Launch(s.Run, netd.Spec{Role: netd.RoleExtract, Kernel: s.kernel, Rootfs: s.rootfs,
		BootArgs: netd.BootArgs(netd.RoleExtract), VCPU: 1, MemMiB: 512, LifetimeSeconds: int(timeout/time.Second) + 30})
	if err != nil {
		return none, err
	}
	defer vm.Close()
	go io.Copy(io.Discard, vm.Console)
	vl, err := net.FileListener(vm.Vsock)
	if err != nil {
		return none, err
	}
	vl.(*net.UnixListener).SetUnlinkOnClose(false)
	vl.(*net.UnixListener).SetDeadline(time.Now().Add(timeout))
	conn, err := vl.Accept()
	vl.Close()
	if err != nil {
		return none, fmt.Errorf("the extractor did not connect: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	ask, _ := json.Marshal(guestproto.ExtractLimits{MaxBytes: lim.MaxTotalBytes - 1<<20, MaxEntries: lim.MaxEntries})
	if _, err := conn.Write(append(ask, '\n')); err != nil {
		return none, err
	}
	var sum *guestproto.ExtractSummary
	err = evidence.ReadTar(conn, lim, func(e evidence.TarEntry, content io.Reader) error {
		if e.Name == guestproto.ExtractSummaryName && e.Type == evidence.TypeFile && e.Size <= 4096 {
			var got guestproto.ExtractSummary
			if b, err := io.ReadAll(content); err == nil && json.Unmarshal(b, &got) == nil {
				sum = &got
				return nil
			}
		}
		sum = nil
		return fn(e, content)
	})
	if err != nil {
		return none, err
	}
	if sum == nil {
		return none, errors.New("the extractor's stream ended before its summary")
	}
	return *sum, nil
}

// TCPConnections is how many TCP connections reached the sink. Without a gateway only: with
// one it is always 0.
func (s *Sandbox) TCPConnections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tcp
}

// Frames is how many frames the host saw on the tap. Without a gateway only.
func (s *Sandbox) Frames() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.packets)
}

// SawIPv4To reports whether the host saw a frame from the guest addressed to ip. Without a
// gateway only: with one it is always false.
func (s *Sandbox) SawIPv4To(ip string) bool {
	want := net.ParseIP(ip).To4()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.packets {
		if len(p) >= 34 && p[12] == 0x08 && p[13] == 0x00 && bytes.Equal(p[30:34], want) {
			return true
		}
	}
	return false
}
