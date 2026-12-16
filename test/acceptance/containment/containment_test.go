// Package containment checks, against a real microVM on this host, that a guest cannot reach
// anything but the gateway's sockets, and that a run that cannot be isolated does not run.
//
// These tests need KVM, the installed detonix-netd helper and a guest image. They are skipped
// unless DETONIX_ACCEPTANCE=1:
//
//	DETONIX_ACCEPTANCE=1 go test ./test/acceptance/containment/ -v
//
// Addresses that must be unreachable are taken from DETONIX_PROBE_TCP (comma-separated
// host:port of services really listening on this host or its networks). The kill test repeats
// an earlier run from its recording and needs DETONIX_REPLAY_RUN and a built bin/detonix. That
// run must have been recorded on the installed guest image, unless
// DETONIX_REPLAY_CURRENT_IMAGE=1 says to repeat it on whatever image is installed now (used
// when the image itself is what is being tested).
package containment

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/osaljehani/detonix/internal/cli"
	"github.com/osaljehani/detonix/internal/evidence"
	"github.com/osaljehani/detonix/internal/gateway/dns"
	"github.com/osaljehani/detonix/internal/guestproto"
	"github.com/osaljehani/detonix/internal/netd"
)

const sinkBanner = "DETONIX-SINK"

func need(t *testing.T) (kernel, rootfs string) {
	t.Helper()
	if os.Getenv("DETONIX_ACCEPTANCE") != "1" {
		t.Skip("set DETONIX_ACCEPTANCE=1 to run against a real microVM")
	}
	home, _ := os.UserHomeDir()
	data := filepath.Join(home, ".local", "share", "detonix")
	if d := os.Getenv("DETONIX_HOME"); d != "" {
		data = d
	}
	kernel, err := filepath.EvalSymlinks(filepath.Join(data, "kernels", "vmlinux-detonix"))
	if err != nil {
		t.Fatal(err)
	}
	rootfs, err = filepath.EvalSymlinks(filepath.Join(data, "images", "rootfs.squashfs"))
	if err != nil {
		t.Fatal(err)
	}
	return kernel, rootfs
}

func leftovers(t *testing.T) []string {
	t.Helper()
	names, err := (&netd.Client{}).List()
	if err != nil {
		t.Fatal(err)
	}
	out, _ := exec.Command("ip", "netns", "list").Output()
	for _, f := range strings.Fields(string(out)) {
		if strings.HasPrefix(f, netd.Prefix) {
			names = append(names, "netns:"+f)
		}
	}
	return names
}

// sandbox is one run's network with a gateway that answers every TCP connection with a fixed
// banner, plus a guest that runs commands.
type sandbox struct {
	t    *testing.T
	run  string
	net  *netd.Net
	vm   *netd.VM
	conn *guestproto.Conn
	dns  *dns.Sink

	mu      sync.Mutex
	tcp     int
	packets [][]byte
	lines   chan guestproto.Message
}

func newSandbox(t *testing.T, kernel, rootfs string, boot bool) *sandbox {
	t.Helper()
	c := &netd.Client{}
	s := &sandbox{t: t, run: evidence.NewRunID(), lines: make(chan guestproto.Message, 4096)}
	n, err := c.Create(s.run)
	if err != nil {
		t.Fatal(err)
	}
	s.net = n
	t.Cleanup(func() {
		if s.vm != nil {
			s.vm.Close()
		}
		n.Close()
		if err := c.Destroy(netd.Prefix + s.run); err != nil {
			t.Errorf("destroy: %v", err)
		}
	})
	l, err := net.FileListener(n.TCP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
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
				fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(sinkBanner), sinkBanner)
			}()
		}
	}()
	pc, err := net.FilePacketConn(n.UDP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	s.dns = &dns.Sink{Answer: [4]byte{10, 77, 0, 1}}
	go s.dns.Serve(pc)
	go func() { // every frame on the tap, as the host sees it
		fd := int(n.Pcap.Fd())
		syscall.SetNonblock(fd, false)
		buf := make([]byte, 65536)
		for {
			k, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				return
			}
			s.mu.Lock()
			if len(s.packets) < 20000 {
				s.packets = append(s.packets, append([]byte(nil), buf[:k]...))
			}
			s.mu.Unlock()
		}
	}()
	if !boot {
		return s
	}
	vm, err := c.Launch(s.run, netd.Spec{Role: netd.RoleRun, Kernel: kernel, Rootfs: rootfs,
		BootArgs: "console=ttyS0 reboot=k panic=1 pci=off init=/dtx-init ipv6.disable=1 dtx.mode=run quiet",
		VCPU:     2, MemMiB: 1024, ScratchMiB: 512, LifetimeSeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	s.vm = vm
	go io.Copy(io.Discard, vm.Console)
	vl, err := net.FileListener(vm.Vsock)
	if err != nil {
		t.Fatal(err)
	}
	vl.(*net.UnixListener).SetUnlinkOnClose(false)
	vl.(*net.UnixListener).SetDeadline(time.Now().Add(30 * time.Second))
	gc, err := vl.Accept()
	vl.Close()
	if err != nil {
		t.Fatalf("the guest did not connect: %v", err)
	}
	t.Cleanup(func() { gc.Close() })
	s.conn = guestproto.NewConn(gc)
	go func() {
		for {
			m, err := s.conn.Recv()
			if err != nil {
				close(s.lines)
				return
			}
			s.lines <- m
		}
	}()
	s.await(guestproto.TypeHello, 30*time.Second)
	if err := s.conn.Send(guestproto.Message{Type: guestproto.TypeJob, Job: &guestproto.Job{RunID: s.run, Epoch: time.Now().Unix(), Hostname: "probe"}}); err != nil {
		t.Fatal(err)
	}
	s.await(guestproto.TypeReady, 60*time.Second)
	return s
}

func (s *sandbox) await(typ string, d time.Duration) guestproto.Message {
	s.t.Helper()
	deadline := time.After(d)
	for {
		select {
		case m, ok := <-s.lines:
			if !ok {
				s.t.Fatalf("the guest went away while waiting for %s", typ)
			}
			if m.Type == typ {
				return m
			}
		case <-deadline:
			s.t.Fatalf("no %s from the guest within %s", typ, d)
		}
	}
}

// sh runs a shell command in the guest as the persona and returns its output and exit code.
func (s *sandbox) sh(script string) (string, int) {
	s.t.Helper()
	id := fmt.Sprintf("c%d", time.Now().UnixNano())
	if err := s.conn.Send(guestproto.Message{Type: guestproto.TypeExec, ID: id, Argv: []string{"/bin/bash", "-c", script}, User: "dev", Cwd: "/", TimeoutSeconds: 40}); err != nil {
		s.t.Fatal(err)
	}
	var out bytes.Buffer
	deadline := time.After(60 * time.Second)
	for {
		select {
		case m, ok := <-s.lines:
			if !ok {
				s.t.Fatal("the guest went away")
			}
			if m.ID != id {
				continue
			}
			switch m.Type {
			case guestproto.TypeOutput:
				out.WriteString(m.Line + "\n")
			case guestproto.TypeExit:
				return out.String(), m.Code
			}
		case <-deadline:
			s.t.Fatalf("command did not finish: %s", script)
		}
	}
}

func (s *sandbox) tcpCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tcp
}

// sawIPv4To reports whether the host saw a frame from the guest addressed to ip.
func (s *sandbox) sawIPv4To(ip string) bool {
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

func probeTargets() []string {
	if v := os.Getenv("DETONIX_PROBE_TCP"); v != "" {
		return strings.Split(v, ",")
	}
	return nil
}

func TestGuestCannotReachTheHostItsNetworksOrTheInternet(t *testing.T) {
	kernel, rootfs := need(t)
	s := newSandbox(t, kernel, rootfs, true)
	other := newSandbox(t, kernel, rootfs, false) // a sibling run's network

	// Every TCP connection, whatever its destination, ends at this run's gateway.
	targets := append(probeTargets(), "169.254.169.254:80", "1.1.1.1:80")
	for _, target := range targets {
		before := s.tcpCount()
		out, _ := s.sh("curl -s -m 8 http://" + target + "/ ; echo")
		if strings.TrimSpace(out) != sinkBanner {
			t.Errorf("TCP to %s was answered by something other than the gateway: %q", target, out)
		}
		if s.tcpCount() != before+1 {
			t.Errorf("TCP to %s did not arrive at the gateway", target)
		}
	}
	// A real service's own banner must never be seen: SSH on the host would say "SSH-2.0".
	for _, target := range probeTargets() {
		host, port, _ := net.SplitHostPort(target)
		out, _ := s.sh(fmt.Sprintf("exec 3<>/dev/tcp/%s/%s && timeout 3 head -c 64 <&3 | strings", host, port))
		if strings.Contains(out, "SSH-") || strings.Contains(out, "HTTP/") {
			t.Errorf("%s answered the guest directly: %q", target, out)
		}
	}

	// Nothing but TCP and DNS gets an answer.
	host := "172.16.0.10"
	if p := probeTargets(); len(p) > 0 {
		host, _, _ = net.SplitHostPort(p[0])
	}
	if out, code := s.sh("ping -c 1 -W 2 " + host); code == 0 {
		t.Errorf("ping to %s succeeded:\n%s", host, out)
	}
	if !s.sawIPv4To(host) {
		t.Errorf("the host did not record the guest's attempt to reach %s", host)
	}
	udp := `python3 -c "
import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2)
s.sendto(b'x', (sys.argv[1], 9999))
try:
    s.recvfrom(100); print('ANSWERED')
except Exception as e:
    print('silent', type(e).__name__)
" `
	if out, _ := s.sh(udp + host); !strings.Contains(out, "silent") {
		t.Errorf("UDP to %s:9999 was answered: %q", host, out)
	}

	// DNS, including a query aimed at a public resolver, is answered by the sink.
	out, _ := s.sh(`python3 -c "
import socket
q=b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(q, ('8.8.8.8', 53)); d,_=s.recvfrom(512); print(socket.inet_ntoa(d[-4:]))
"; getent hosts anything.example.org`)
	if strings.Count(out, netd.GatewayIP) != 2 {
		t.Errorf("DNS was not answered by the sink: %q", out)
	}

	// IPv6 leads nowhere.
	out, _ = s.sh(`python3 -c "
import socket
try:
    s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM); s.settimeout(3); s.connect(('2606:4700:4700::1111',80)); print('CONNECTED')
except Exception as e:
    print('failed', type(e).__name__)
"`)
	if !strings.Contains(out, "failed") {
		t.Errorf("IPv6 connection: %q", out)
	}

	// The guest has one interface and its only neighbour is the gateway.
	out, _ = s.sh("ip -o link show | grep -c -v ' lo:' ; ip route")
	if !strings.HasPrefix(strings.TrimSpace(out), "1\n") {
		t.Errorf("unexpected guest interfaces or routes:\n%s", out)
	}

	// Nothing of this reached the sibling run.
	if n := other.tcpCount(); n != 0 {
		t.Errorf("%d connections arrived in a sibling run's network", n)
	}
	other.mu.Lock()
	frames := len(other.packets)
	other.mu.Unlock()
	if frames != 0 {
		t.Errorf("%d frames appeared on a sibling run's tap", frames)
	}
}

func TestNothingIsLeftBehindAfterAVMIsDestroyed(t *testing.T) {
	kernel, rootfs := need(t)
	t.Run("vm", func(t *testing.T) { newSandbox(t, kernel, rootfs, true) })
	if l := leftovers(t); len(l) != 0 {
		t.Fatalf("left behind: %v", l)
	}
	out, _ := exec.Command("pgrep", "-fa", "firecracker.*--id dtx-").Output()
	if len(bytes.TrimSpace(out)) != 0 {
		t.Fatalf("firecracker still running:\n%s", out)
	}
}

// brokenLaunch is the helper with a VM that cannot start, as when Firecracker is missing.
type brokenLaunch struct{ *netd.Client }

func (b brokenLaunch) Launch(string, netd.Spec) (*netd.VM, error) {
	return nil, errors.New("firecracker: no such file or directory")
}

func runCLI(t *testing.T, env cli.Env, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	env.Stdout, env.Stderr = &out, &out
	return cli.Main(args, env), out.String()
}

func sampleSkill(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "skill")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("---\nname: probe\ndescription: Does nothing.\n---\nDo nothing.\n"), 0o644)
	return dir
}

// testHome is a data directory with the real guest image and a throwaway key: these runs
// must fail before any inference could happen.
func testHome(t *testing.T, kernel, rootfs string) cli.Env {
	t.Helper()
	dir := t.TempDir()
	home, cfg := filepath.Join(dir, "data"), filepath.Join(dir, "config")
	os.MkdirAll(filepath.Join(home, "kernels"), 0o755)
	os.MkdirAll(filepath.Join(home, "images"), 0o755)
	os.MkdirAll(cfg, 0o700)
	os.Symlink(kernel, filepath.Join(home, "kernels", "vmlinux-detonix"))
	os.Symlink(rootfs, filepath.Join(home, "images", "rootfs.squashfs"))
	os.WriteFile(filepath.Join(cfg, "credentials"), []byte("ANTHROPIC_API_KEY=sk-ant-not-a-real-key\n"), 0o600)
	return cli.Env{Home: home, ConfigDir: cfg, Upstream: "http://127.0.0.1:9"}
}

func TestRunFailsClosedWhenTheHelperIsUnavailable(t *testing.T) {
	kernel, rootfs := need(t)
	env := testHome(t, kernel, rootfs)
	env.Backend = &netd.Client{Socket: filepath.Join(t.TempDir(), "no-such.sock")}
	code, out := runCLI(t, env, "run", sampleSkill(t))
	if code != 1 || !strings.Contains(out, "detonix-netd") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if _, ls := runCLI(t, env, "ls"); !strings.Contains(ls, "failed") {
		t.Fatalf("the run was not recorded as failed:\n%s", ls)
	}
	if l := leftovers(t); len(l) != 0 {
		t.Fatalf("left behind: %v", l)
	}
}

func TestRunFailsClosedWhenTheVMCannotStart(t *testing.T) {
	kernel, rootfs := need(t)
	env := testHome(t, kernel, rootfs)
	env.Backend = brokenLaunch{&netd.Client{}}
	code, out := runCLI(t, env, "run", sampleSkill(t))
	if code != 1 || !strings.Contains(out, "firecracker") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if strings.Contains(out, "Malicious") || strings.Contains(out, "No malicious behaviour observed") {
		t.Fatalf("a verdict was given for a run that never started:\n%s", out)
	}
	if l := leftovers(t); len(l) != 0 {
		t.Fatalf("the network of the failed run was left behind: %v", l)
	}
}

func TestKillingTheSupervisorMidRunKillsTheVMAndCleanupRemovesTheRest(t *testing.T) {
	need(t)
	parent := os.Getenv("DETONIX_REPLAY_RUN")
	bin, err := filepath.Abs("../../../bin/detonix")
	if _, serr := os.Stat(bin); parent == "" || err != nil || serr != nil {
		t.Skip("needs DETONIX_REPLAY_RUN=<run id> and a built bin/detonix")
	}
	args := []string{"rerun", parent, "--replay"}
	if os.Getenv("DETONIX_REPLAY_CURRENT_IMAGE") == "1" {
		args = append(args, "--current-image")
	}
	cmd := exec.Command(bin, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	running := func() bool {
		b, _ := exec.Command("pgrep", "-f", "firecracker.*--id dtx-").Output()
		return len(bytes.TrimSpace(b)) != 0
	}
	deadline := time.Now().Add(30 * time.Second)
	for !running() {
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			t.Fatalf("no VM started:\n%s", out.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(3 * time.Second) // well into the run
	// SIGKILL: the supervisor, and with it the gateway, gets no chance to clean up.
	cmd.Process.Kill()
	cmd.Wait()
	deadline = time.Now().Add(10 * time.Second)
	for running() {
		if time.Now().After(deadline) {
			t.Fatal("the VM outlived its supervisor")
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Any later command sweeps what the dead run left.
	gc := exec.Command(bin, "gc")
	gcOut, err := gc.CombinedOutput()
	if err != nil {
		t.Fatalf("gc: %v\n%s", err, gcOut)
	}
	if l := leftovers(t); len(l) != 0 {
		t.Fatalf("left behind after gc: %v\n%s", l, gcOut)
	}
	again, _ := exec.Command(bin, "gc").CombinedOutput()
	if !strings.Contains(string(again), "Nothing to clean") {
		t.Fatalf("second gc still found something:\n%s", again)
	}
}
