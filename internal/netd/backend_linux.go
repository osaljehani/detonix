package netd

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osaljehani/detonix/internal/evidence"
	"github.com/osaljehani/detonix/internal/guestproto"
)

// Linux is the real backend. It must run as root. Everything it creates is named
// dtx-<run id>, and it never touches anything with another name.
type Linux struct {
	Cfg Config

	mu    sync.Mutex
	procs map[string]*exec.Cmd // jail id → running jailer/firecracker
}

func sh(stdin string, args ...string) error {
	c := exec.Command(args[0], args[1:]...)
	if stdin != "" {
		c.Stdin = strings.NewReader(stdin)
	}
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// inNS runs fn with the calling thread inside a named network namespace.
func inNS(name string, fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return err
	}
	defer orig.Close()
	target, err := os.Open("/run/netns/" + name)
	if err != nil {
		return err
	}
	defer target.Close()
	if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
		return fmt.Errorf("setns %s: %w", name, err)
	}
	ferr := fn()
	if err := unix.Setns(int(orig.Fd()), unix.CLONE_NEWNET); err != nil {
		// A helper thread stuck in a run's namespace would open later sockets in the wrong
		// place. There is no safe way to continue.
		panic("cannot return to the host network namespace: " + err.Error())
	}
	return ferr
}

func packetSocket(ifname string) (*os.File, string, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, "", err
	}
	proto := uint16(unix.ETH_P_ALL<<8 | unix.ETH_P_ALL>>8) // network byte order
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, int(proto))
	if err != nil {
		return nil, "", err
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: ifi.Index}); err != nil {
		unix.Close(fd)
		return nil, "", err
	}
	return os.NewFile(uintptr(fd), "packet"), ifi.HardwareAddr.String(), nil
}

// Create builds the run's namespace and opens the gateway's sockets inside it.
func (b *Linux) Create(run string, uid uint32) (*Net, error) {
	ns := Prefix + run
	if _, err := os.Stat("/run/netns/" + ns); err == nil {
		return nil, fmt.Errorf("namespace %s already exists", ns)
	}
	fail := func(err error) (*Net, error) {
		_ = sh("", "ip", "netns", "del", ns)
		return nil, err
	}
	for _, c := range NetworkCommands(ns, b.Cfg.VMUID) {
		if err := sh("", c...); err != nil {
			return fail(err)
		}
	}
	if err := sh(Ruleset, "ip", "netns", "exec", ns, "nft", "-f", "-"); err != nil {
		return fail(err)
	}
	n := &Net{}
	err := inNS(ns, func() error {
		tl, err := net.Listen("tcp4", net.JoinHostPort(GatewayIP, strconv.Itoa(HTTPPort)))
		if err != nil {
			return err
		}
		defer tl.Close()
		if n.TCP, err = tl.(*net.TCPListener).File(); err != nil {
			return err
		}
		uc, err := net.ListenPacket("udp4", net.JoinHostPort(GatewayIP, strconv.Itoa(DNSPort)))
		if err != nil {
			return err
		}
		defer uc.Close()
		if n.UDP, err = uc.(*net.UDPConn).File(); err != nil {
			return err
		}
		n.Pcap, n.GatewayMAC, err = packetSocket(TapName)
		return err
	})
	if err != nil {
		n.Close()
		return fail(err)
	}
	return n, nil
}

// place puts a file the caller owns into a jail as name. The file is opened without
// following links and checked through the open descriptor, so what is linked or copied is
// exactly the file that was checked.
func place(src string, callerUID uint32, dir, name string) error {
	// Opening some things has an effect of its own: a watchdog device starts counting down, a
	// FIFO releases whoever waits at its other end. O_PATH only takes hold of what the path
	// names; it is opened for reading, below, once it is known to be the caller's own file.
	fd, err := unix.Open(src, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%s: %w", src, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return fmt.Errorf("%s is not a regular file", src)
	case st.Uid != callerUID:
		return fmt.Errorf("%s does not belong to the calling user", src)
	}
	dst := filepath.Join(dir, name)
	if st.Mode&0o004 != 0 {
		if err := unix.Linkat(fd, "", unix.AT_FDCWD, dst, unix.AT_EMPTY_PATH); err == nil {
			return nil
		}
	}
	// The descriptor's own name in /proc leads to the file that was checked, whatever src
	// names by now. O_NONBLOCK: a lease the caller holds on the file must not hold the helper.
	f, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("%s: %w", src, err)
	}
	defer f.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o444)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, f)
	return err
}

func vsockPort(role string) int {
	if role == RoleExtract {
		return guestproto.ExtractPort
	}
	return guestproto.ControlPort
}

// Launch prepares a jail and starts Firecracker in it through the jailer.
func (b *Linux) Launch(run string, spec Spec, uid uint32) (vm *VM, err error) {
	id := JailID(run, spec.Role)
	root := JailRoot(b.Cfg, id)
	jail := filepath.Dir(root)
	if spec.Role == RoleRun {
		if _, err := os.Stat("/run/netns/" + id); err != nil {
			return nil, fmt.Errorf("the network for %s has not been created", run)
		}
	}
	if _, err := os.Stat(jail); err == nil {
		return nil, fmt.Errorf("jail %s already exists", id)
	}
	defer func() {
		if err != nil {
			os.RemoveAll(jail)
		}
	}()
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	if err := place(spec.Kernel, uid, root, "vmlinux"); err != nil {
		return nil, err
	}
	if err := place(spec.Rootfs, uid, root, "rootfs.squashfs"); err != nil {
		return nil, err
	}
	scratch := filepath.Join(root, "scratch.ext4")
	if spec.Role == RoleRun {
		f, err := os.OpenFile(scratch, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		err = f.Truncate(int64(spec.ScratchMiB) << 20)
		f.Close()
		if err != nil {
			return nil, err
		}
		// No journal: the extractor mounts this disk read-only and must not need to replay one.
		if err := sh("", "mkfs.ext4", "-q", "-F", "-m", "0", "-O", "^has_journal", scratch); err != nil {
			return nil, err
		}
	} else {
		// The extractor reads the disk the run wrote. The run's VM must be gone first.
		b.kill(JailID(run, RoleRun))
		src := filepath.Join(JailRoot(b.Cfg, JailID(run, RoleRun)), "scratch.ext4")
		if err := os.Link(src, scratch); err != nil {
			return nil, fmt.Errorf("the run's scratch disk is not available: %w", err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "vm.json"), VMConfig(spec), 0o444); err != nil {
		return nil, err
	}
	sock := filepath.Join(root, fmt.Sprintf("v.sock_%d", vsockPort(spec.Role)))
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(false)
	defer l.Close()
	vsock, err := l.File()
	if err != nil {
		return nil, err
	}
	for _, p := range []string{root, scratch, sock} {
		if err := os.Lchown(p, int(b.Cfg.VMUID), int(b.Cfg.VMGID)); err != nil {
			vsock.Close()
			return nil, err
		}
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		vsock.Close()
		return nil, err
	}
	cmd := exec.Command(b.Cfg.Jailer, JailerArgs(b.Cfg, id, spec)...)
	cmd.Stdout, cmd.Stderr = pw, pw
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL}
	err = cmd.Start()
	pw.Close()
	if err != nil {
		pr.Close()
		vsock.Close()
		return nil, fmt.Errorf("start jailer: %w", err)
	}
	b.mu.Lock()
	if b.procs == nil {
		b.procs = map[string]*exec.Cmd{}
	}
	b.procs[id] = cmd
	b.mu.Unlock()
	go func() {
		cmd.Wait()
		b.mu.Lock()
		if b.procs[id] == cmd {
			delete(b.procs, id)
		}
		b.mu.Unlock()
	}()
	return &VM{Console: pr, Vsock: vsock, PID: cmd.Process.Pid}, nil
}

// kill stops a jail's processes: the one this helper started, and anything left in its cgroup.
func (b *Linux) kill(id string) {
	b.mu.Lock()
	cmd := b.procs[id]
	b.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		cmd.Process.Kill()
	}
	cg := filepath.Join("/sys/fs/cgroup/detonix", id)
	_ = os.WriteFile(filepath.Join(cg, "cgroup.kill"), []byte("1"), 0)
	for i := 0; i < 50; i++ {
		b.mu.Lock()
		_, alive := b.procs[id]
		b.mu.Unlock()
		if !alive {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = os.Remove(cg)
}

func (b *Linux) removeJail(id string) error {
	b.kill(id)
	return os.RemoveAll(filepath.Dir(JailRoot(b.Cfg, id)))
}

// Destroy stops and removes. With a role it ends that VM: the extractor's jail is removed,
// while a run's jail is kept so that its disk can still be extracted. With no role it removes
// everything the run has: both jails, the cgroups and the namespace.
func (b *Linux) Destroy(run, role string) error {
	if !evidence.ValidRunID(run) {
		return errors.New("invalid run id")
	}
	switch role {
	case RoleRun:
		b.kill(JailID(run, RoleRun))
		return nil
	case RoleExtract:
		return b.removeJail(JailID(run, RoleExtract))
	}
	var errs []error
	errs = append(errs, b.removeJail(JailID(run, RoleExtract)), b.removeJail(JailID(run, RoleRun)))
	ns := Prefix + run
	if _, err := os.Stat("/run/netns/" + ns); err == nil {
		errs = append(errs, sh("", "ip", "netns", "del", ns))
	}
	return errors.Join(errs...)
}

// List returns the run ids that still have a namespace or a jail.
func (b *Linux) List() ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		id := strings.TrimSuffix(strings.TrimPrefix(name, Prefix), "-x")
		if strings.HasPrefix(name, Prefix) && evidence.ValidRunID(id) && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, dir := range []string{"/run/netns", filepath.Dir(filepath.Dir(JailRoot(b.Cfg, "x"))), "/sys/fs/cgroup/detonix"} {
		entries, err := os.ReadDir(dir)
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		for _, e := range entries {
			add(e.Name())
		}
	}
	return out, nil
}
