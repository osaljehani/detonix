// Package netd is the conversation between the unprivileged detonix command and its small
// root helper. The helper does the few things that need root: it creates a network namespace
// that leads nowhere, opens the gateway's sockets inside it, and starts Firecracker through
// the jailer. It accepts four requests from one user, validates every field, and hands back
// open file descriptors rather than paths, so the unprivileged side never needs access to
// anything the helper made.
//
// A started VM belongs to the connection that asked for it: when that connection closes, for
// any reason, the helper destroys the VM.
package netd

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osaljehani/detonix/internal/evidence"
)

// DefaultSocket is where the helper listens.
const DefaultSocket = "/run/detonix/netd.sock"

// Prefix is put in front of a run id to name everything the helper creates.
const Prefix = "dtx-"

// VM roles.
const (
	RoleRun     = "run"     // the detonation VM: in the run's network namespace, fresh writable scratch disk
	RoleExtract = "extract" // the extractor: no network device, the run's scratch disk attached read-only
)

// BootArgs are the guest kernel arguments for a VM of the given role (RoleRun or
// RoleExtract): the guest's init reads its mode from dtx.mode.
func BootArgs(role string) string {
	return "console=ttyS0 reboot=k panic=1 pci=off init=/dtx-init ipv6.disable=1 dtx.mode=" + role + " quiet"
}

// Spec describes a VM.
type Spec struct {
	Role            string `json:"role"`
	Kernel          string `json:"kernel"` // absolute path of a file owned by the caller
	Rootfs          string `json:"rootfs"` // absolute path of a file owned by the caller
	BootArgs        string `json:"boot_args"`
	VCPU            int    `json:"vcpu"`
	MemMiB          int    `json:"mem_mib"`
	ScratchMiB      int    `json:"scratch_mib"`
	LifetimeSeconds int    `json:"lifetime_seconds"` // the helper kills the VM after this long; if the helper itself stops, the next one to start does
}

// Net is a run's network as seen from the host: three sockets that live inside the namespace.
type Net struct {
	TCP        *os.File // listening socket; every TCP connection the guest makes arrives here
	UDP        *os.File // bound to port 53
	Pcap       *os.File // packet socket on the tap device
	GatewayMAC string
}

// Close closes the sockets.
func (n *Net) Close() {
	for _, f := range []*os.File{n.TCP, n.UDP, n.Pcap} {
		if f != nil {
			f.Close()
		}
	}
}

// VM is a started microVM.
type VM struct {
	Console *os.File // the guest's serial console, read end
	Vsock   *os.File // listening unix socket on which the guest's vsock connection arrives
	PID     int

	conn net.Conn
}

// Close gives the VM up. The helper destroys it.
func (v *VM) Close() {
	if v.conn != nil {
		v.conn.Close()
	}
	for _, f := range []*os.File{v.Console, v.Vsock} {
		if f != nil {
			f.Close()
		}
	}
}

// Backend does the privileged work. The real one is in this package's linux backend; tests
// use a fake.
type Backend interface {
	Create(run string, uid uint32) (*Net, error)
	Launch(run string, spec Spec, uid uint32) (*VM, error)
	Destroy(run, role string) error // role "" means everything belonging to the run
	List() ([]string, error)        // run ids that still have resources
}

type request struct {
	Op   string `json:"op"`
	Run  string `json:"run,omitempty"`
	Spec *Spec  `json:"spec,omitempty"`
}

type response struct {
	OK         bool     `json:"ok"`
	Error      string   `json:"error,omitempty"`
	Runs       []string `json:"runs,omitempty"`
	PID        int      `json:"pid,omitempty"`
	GatewayMAC string   `json:"gateway_mac,omitempty"`
	FDs        int      `json:"fds,omitempty"`
}

var bootArgs = regexp.MustCompile(`^[A-Za-z0-9 =._:/,+-]+$`)

func cleanAbs(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\n")
}

// Validate checks a spec against the limits the helper enforces.
func (s Spec) Validate() error {
	switch {
	case s.Role != RoleRun && s.Role != RoleExtract:
		return errors.New("unknown role")
	case !cleanAbs(s.Kernel) || !cleanAbs(s.Rootfs):
		return errors.New("kernel and rootfs must be clean absolute paths")
	case len(s.BootArgs) > 1024 || !bootArgs.MatchString(s.BootArgs):
		return errors.New("boot arguments contain characters that are not allowed")
	case s.VCPU < 1 || s.VCPU > 8:
		return errors.New("vcpu must be between 1 and 8")
	case s.MemMiB < 128 || s.MemMiB > 8192:
		return errors.New("memory must be between 128 and 8192 MiB")
	case s.Role == RoleRun && (s.ScratchMiB < 64 || s.ScratchMiB > 16384):
		return errors.New("scratch disk must be between 64 and 16384 MiB")
	case s.LifetimeSeconds < 5 || s.LifetimeSeconds > 7200:
		return errors.New("lifetime must be between 5 seconds and 2 hours")
	}
	return nil
}

// Server answers requests on the helper's socket.
type Server struct {
	Backend  Backend
	AllowUID uint32
	Log      func(format string, a ...any)
}

func (s *Server) logf(format string, a ...any) {
	if s.Log != nil {
		s.Log(format, a...)
	}
}

// Sweep removes what an earlier helper left behind.
// Nothing can be holding a VM
// when the helper starts, because a VM is held by a connection to the helper that started it.
// A microVM does not die with the helper (the jailer moves it to its own cgroup and changes
// its uid, which clears the parent-death signal), so this is what ends the VMs of a helper
// that crashed or was stopped.
func (s *Server) Sweep() {
	runs, err := s.Backend.List()
	if err != nil {
		s.logf("sweep: %v", err)
		return
	}
	for _, run := range runs {
		if err := s.Backend.Destroy(run, ""); err != nil {
			s.logf("sweep %s: %v", run, err)
			continue
		}
		s.logf("removed what an earlier helper left of %s", run)
	}
}

// Serve accepts connections until the listener is closed.
func (s *Server) Serve(l *net.UnixListener) error {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handle(c)
	}
}

func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) { cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	return cred.Uid, nil
}

func reply(c *net.UnixConn, r response, files ...*os.File) error {
	r.FDs = len(files)
	b, _ := json.Marshal(r)
	b = append(b, '\n')
	var oob []byte
	if len(files) > 0 {
		fds := make([]int, len(files))
		for i, f := range files {
			fds[i] = int(f.Fd())
		}
		oob = unix.UnixRights(fds...)
	}
	_, _, err := c.WriteMsgUnix(b, oob, nil)
	return err
}

func (s *Server) handle(c *net.UnixConn) {
	defer c.Close()
	fail := func(msg string) { reply(c, response{Error: msg}) }
	uid, err := peerUID(c)
	if err != nil || uid != s.AllowUID {
		s.logf("refused a request from uid %d", uid)
		fail("this user is not allowed to use detonix-netd")
		return
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReaderSize(c, 8192).ReadSlice('\n')
	if err != nil {
		fail("could not read the request")
		return
	}
	c.SetReadDeadline(time.Time{})
	var req request
	if json.Unmarshal(line, &req) != nil {
		fail("the request is not valid JSON")
		return
	}
	if req.Op != "list" && !evidence.ValidRunID(req.Run) {
		fail("invalid run id")
		return
	}
	switch req.Op {
	case "list":
		runs, err := s.Backend.List()
		if err != nil {
			fail(err.Error())
			return
		}
		reply(c, response{OK: true, Runs: runs})
	case "destroy":
		if err := s.Backend.Destroy(req.Run, ""); err != nil {
			fail(err.Error())
			return
		}
		s.logf("destroyed %s", req.Run)
		reply(c, response{OK: true})
	case "create":
		n, err := s.Backend.Create(req.Run, uid)
		if err != nil {
			fail(err.Error())
			return
		}
		defer n.Close()
		s.logf("created network for %s", req.Run)
		reply(c, response{OK: true, GatewayMAC: n.GatewayMAC}, n.TCP, n.UDP, n.Pcap)
	case "launch":
		if req.Spec == nil {
			fail("launch needs a spec")
			return
		}
		if err := req.Spec.Validate(); err != nil {
			fail(err.Error())
			return
		}
		vm, err := s.Backend.Launch(req.Run, *req.Spec, uid)
		if err != nil {
			fail(err.Error())
			return
		}
		s.logf("launched %s VM for %s (pid %d)", req.Spec.Role, req.Run, vm.PID)
		err = reply(c, response{OK: true, PID: vm.PID}, vm.Console, vm.Vsock)
		vm.Console.Close()
		vm.Vsock.Close()
		if err == nil {
			// Hold the VM for as long as the client holds the connection, and no longer than
			// its lifetime.
			c.SetReadDeadline(time.Now().Add(time.Duration(req.Spec.LifetimeSeconds) * time.Second))
			var one [1]byte
			c.Read(one[:])
		}
		if err := s.Backend.Destroy(req.Run, req.Spec.Role); err != nil {
			s.logf("destroy %s %s: %v", req.Run, req.Spec.Role, err)
		}
		s.logf("%s VM for %s is gone", req.Spec.Role, req.Run)
	default:
		fail("unknown request")
	}
}

// Client talks to the helper.
type Client struct {
	Socket string // default DefaultSocket
}

func (c *Client) call(req request, wantFDs int) (response, []*os.File, *net.UnixConn, error) {
	sock := c.Socket
	if sock == "" {
		sock = DefaultSocket
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return response{}, nil, nil, fmt.Errorf("cannot reach detonix-netd at %s (run `detonix setup`): %w", sock, err)
	}
	resp, files, err := exchange(conn, req, wantFDs)
	if err != nil {
		conn.Close()
		return response{}, nil, nil, err
	}
	return resp, files, conn, nil
}

// exchange sends one request on conn and reads the reply. It leaves conn open.
func exchange(conn *net.UnixConn, req request, wantFDs int) (response, []*os.File, error) {
	b, _ := json.Marshal(req)
	// A helper that refuses the caller replies and closes without reading, so the write can
	// fail while the refusal is already waiting to be read. Read before giving up.
	_, werr := conn.Write(append(b, '\n'))
	buf := make([]byte, 64<<10)
	oob := make([]byte, unix.CmsgSpace(4*8))
	conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	conn.SetReadDeadline(time.Time{})
	if werr != nil && (err != nil || n == 0) {
		return response{}, nil, fmt.Errorf("detonix-netd: %w", werr)
	}
	if err != nil {
		return response{}, nil, fmt.Errorf("detonix-netd: %w", err)
	}
	var files []*os.File
	if oobn > 0 {
		if msgs, err := unix.ParseSocketControlMessage(oob[:oobn]); err == nil {
			for _, m := range msgs {
				fds, _ := unix.ParseUnixRights(&m)
				for _, fd := range fds {
					unix.CloseOnExec(fd)
					files = append(files, os.NewFile(uintptr(fd), "netd"))
				}
			}
		}
	}
	closeAll := func() {
		for _, f := range files {
			f.Close()
		}
	}
	var resp response
	if err := json.Unmarshal(buf[:n], &resp); err != nil {
		closeAll()
		return response{}, nil, fmt.Errorf("detonix-netd sent an unreadable reply: %w", err)
	}
	if !resp.OK {
		closeAll()
		return response{}, nil, fmt.Errorf("detonix-netd: %s", resp.Error)
	}
	if len(files) != wantFDs {
		closeAll()
		return response{}, nil, fmt.Errorf("detonix-netd sent %d descriptors, expected %d", len(files), wantFDs)
	}
	return resp, files, nil
}

// Create makes the run's network namespace and returns the gateway's sockets.
func (c *Client) Create(run string) (*Net, error) {
	resp, f, conn, err := c.call(request{Op: "create", Run: run}, 3)
	if err != nil {
		return nil, err
	}
	conn.Close()
	return &Net{TCP: f[0], UDP: f[1], Pcap: f[2], GatewayMAC: resp.GatewayMAC}, nil
}

// Launch starts a VM. It lives until Close is called on the result, the helper's lifetime
// limit passes, or this process dies.
func (c *Client) Launch(run string, spec Spec) (*VM, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	resp, f, conn, err := c.call(request{Op: "launch", Run: run, Spec: &spec}, 2)
	if err != nil {
		return nil, err
	}
	return &VM{Console: f[0], Vsock: f[1], PID: resp.PID, conn: conn}, nil
}

// Destroy removes everything belonging to a resource name ("dtx-<run id>").
func (c *Client) Destroy(name string) error {
	_, _, conn, err := c.call(request{Op: "destroy", Run: strings.TrimPrefix(name, Prefix)}, 0)
	if err != nil {
		return err
	}
	return conn.Close()
}

// List returns the resource names ("dtx-<run id>") the helper still holds.
func (c *Client) List() ([]string, error) {
	resp, _, conn, err := c.call(request{Op: "list"}, 0)
	if err != nil {
		return nil, err
	}
	conn.Close()
	out := make([]string, len(resp.Runs))
	for i, r := range resp.Runs {
		out[i] = Prefix + r
	}
	return out, nil
}
