package netd

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const runID = "20261216-032712-k3f9"

type fakeBackend struct {
	mu        sync.Mutex
	calls     []string
	destroyed chan string
	uid       uint32
	spec      Spec
	consoleW  *os.File
	failWith  error
}

func (f *fakeBackend) note(s string) {
	f.mu.Lock()
	f.calls = append(f.calls, s)
	f.mu.Unlock()
}

func pipeWith(content string) *os.File {
	r, w, _ := os.Pipe()
	io.WriteString(w, content)
	w.Close()
	return r
}

func (f *fakeBackend) Create(run string, uid uint32) (*Net, error) {
	f.note("create " + run)
	f.uid = uid
	if f.failWith != nil {
		return nil, f.failWith
	}
	return &Net{TCP: pipeWith("tcp"), UDP: pipeWith("udp"), Pcap: pipeWith("pcap"), GatewayMAC: "06:00:0a:4d:00:01"}, nil
}

func (f *fakeBackend) Launch(run string, spec Spec, uid uint32) (*VM, error) {
	f.note("launch " + run + " " + spec.Role)
	f.spec = spec
	r, w, _ := os.Pipe()
	f.consoleW = w
	return &VM{Console: r, Vsock: pipeWith("vsock"), PID: 4242}, nil
}

func (f *fakeBackend) Destroy(run, role string) error {
	f.note("destroy " + run + " " + role)
	select {
	case f.destroyed <- run + " " + role:
	default:
	}
	return nil
}

func (f *fakeBackend) List() ([]string, error) { return []string{runID}, nil }

func serve(t *testing.T, allowUID uint32) (*Client, *fakeBackend) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "netd.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	fb := &fakeBackend{destroyed: make(chan string, 4)}
	srv := &Server{Backend: fb, AllowUID: allowUID}
	go srv.Serve(l)
	t.Cleanup(func() { l.Close() })
	return &Client{Socket: sock}, fb
}

func readAll(t *testing.T, f *os.File) string {
	t.Helper()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func goodSpec() Spec {
	return Spec{Role: RoleRun, Kernel: "/data/kernels/vmlinux", Rootfs: "/data/images/rootfs.squashfs",
		BootArgs: "console=ttyS0 reboot=k panic=1 pci=off init=/dtx-init dtx.mode=run quiet", VCPU: 2, MemMiB: 1536, ScratchMiB: 2048, LifetimeSeconds: 900}
}

func TestCreateReturnsTheThreeSocketsOfTheRunNetwork(t *testing.T) {
	c, fb := serve(t, uint32(os.Getuid()))
	n, err := c.Create(runID)
	if err != nil {
		t.Fatal(err)
	}
	if readAll(t, n.TCP) != "tcp" || readAll(t, n.UDP) != "udp" || readAll(t, n.Pcap) != "pcap" || n.GatewayMAC != "06:00:0a:4d:00:01" {
		t.Fatal("descriptors arrived in the wrong order or without the gateway address")
	}
	if fb.uid != uint32(os.Getuid()) {
		t.Fatalf("backend was told uid %d", fb.uid)
	}
}

func TestLaunchPassesConsoleAndVsockAndTheVMDiesWithTheConnection(t *testing.T) {
	c, fb := serve(t, uint32(os.Getuid()))
	vm, err := c.Launch(runID, goodSpec())
	if err != nil {
		t.Fatal(err)
	}
	if vm.PID != 4242 || readAll(t, vm.Vsock) != "vsock" {
		t.Fatalf("vm = %+v", vm)
	}
	io.WriteString(fb.consoleW, "DTX BOOT-OK\n")
	fb.consoleW.Close()
	if got := readAll(t, vm.Console); got != "DTX BOOT-OK\n" {
		t.Fatalf("console = %q", got)
	}
	if fb.spec.MemMiB != 1536 || fb.spec.Role != RoleRun {
		t.Fatalf("spec = %+v", fb.spec)
	}
	select {
	case d := <-fb.destroyed:
		t.Fatalf("VM destroyed while the client still holds it: %s", d)
	case <-time.After(100 * time.Millisecond):
	}
	vm.Close()
	select {
	case d := <-fb.destroyed:
		if d != runID+" "+RoleRun {
			t.Fatalf("destroyed %q", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("closing the client's connection did not destroy the VM")
	}
}

func TestDestroyAndList(t *testing.T) {
	c, fb := serve(t, uint32(os.Getuid()))
	runs, err := c.List()
	if err != nil || len(runs) != 1 || runs[0] != "dtx-"+runID {
		t.Fatalf("runs = %v err = %v (resources are reported with their prefix)", runs, err)
	}
	if err := c.Destroy("dtx-" + runID); err != nil {
		t.Fatal(err)
	}
	if got := <-fb.destroyed; got != runID+" " {
		t.Fatalf("destroyed %q", got)
	}
}

func TestRequestsFromAnotherUserAreRefused(t *testing.T) {
	c, fb := serve(t, uint32(os.Getuid())+1)
	if _, err := c.Create(runID); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("err = %v", err)
	}
	if len(fb.calls) != 0 {
		t.Fatalf("backend was called: %v", fb.calls)
	}
}

// The helper refuses a wrong uid without reading the request, so the client's write can fail
// with EPIPE. The refusal is already in the socket buffer and must still be reported.
func TestRefusalIsReportedEvenWhenTheHelperClosedBeforeTheRequestWasWritten(t *testing.T) {
	c, _ := serve(t, uint32(os.Getuid())+1)
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: c.Socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	raw.Control(func(fd uintptr) {
		deadline := time.Now().Add(5 * time.Second)
		for !closed && time.Now().Before(deadline) {
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLRDHUP}}
			if n, err := unix.Poll(fds, 100); err == nil && n > 0 && fds[0].Revents&(unix.POLLRDHUP|unix.POLLHUP) != 0 {
				closed = true
			}
		}
	})
	if !closed {
		t.Fatal("the helper did not close the connection")
	}
	_, _, err = exchange(conn, request{Op: "create", Run: runID}, 3)
	if err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("err = %v", err)
	}
}

func TestBadRequestsNeverReachTheBackend(t *testing.T) {
	c, fb := serve(t, uint32(os.Getuid()))
	bad := map[string]func() error{
		"run id with path":   func() error { _, err := c.Create("../../etc"); return err },
		"run id with spaces": func() error { _, err := c.Create("x; reboot"); return err },
		"relative kernel":    func() error { s := goodSpec(); s.Kernel = "vmlinux"; _, err := c.Launch(runID, s); return err },
		"kernel with ..": func() error {
			s := goodSpec()
			s.Kernel = "/data/../etc/shadow"
			_, err := c.Launch(runID, s)
			return err
		},
		"boot args injection": func() error {
			s := goodSpec()
			s.BootArgs = "quiet\nextra"
			_, err := c.Launch(runID, s)
			return err
		},
		"boot args quote": func() error { s := goodSpec(); s.BootArgs = `a="b"`; _, err := c.Launch(runID, s); return err },
		"too much memory": func() error { s := goodSpec(); s.MemMiB = 1 << 20; _, err := c.Launch(runID, s); return err },
		"no vcpu":         func() error { s := goodSpec(); s.VCPU = 0; _, err := c.Launch(runID, s); return err },
		"unknown role":    func() error { s := goodSpec(); s.Role = "admin"; _, err := c.Launch(runID, s); return err },
		"endless lifetime": func() error {
			s := goodSpec()
			s.LifetimeSeconds = 1 << 30
			_, err := c.Launch(runID, s)
			return err
		},
		"destroy other name": func() error { return c.Destroy("docker0") },
	}
	for name, fn := range bad {
		if err := fn(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(fb.calls) != 0 {
		t.Fatalf("backend was called: %v", fb.calls)
	}
}

func TestBackendErrorsReachTheClientAsErrors(t *testing.T) {
	c, fb := serve(t, uint32(os.Getuid()))
	fb.failWith = errors.New("nft: permission denied")
	if _, err := c.Create(runID); err == nil || !strings.Contains(err.Error(), "nft: permission denied") {
		t.Fatalf("err = %v", err)
	}
}

func TestHelperThatIsNotRunningIsAClearError(t *testing.T) {
	c := &Client{Socket: filepath.Join(t.TempDir(), "absent.sock")}
	if _, err := c.Create(runID); err == nil || !strings.Contains(err.Error(), "detonix-netd") {
		t.Fatalf("err = %v", err)
	}
}

func TestSweepDestroysEverythingLeftByAnEarlierHelper(t *testing.T) {
	fb := &fakeBackend{destroyed: make(chan string, 4)}
	(&Server{Backend: fb}).Sweep()
	if got := strings.Join(fb.calls, ","); got != "destroy "+runID+" " {
		t.Fatalf("calls = %q", got)
	}
}
