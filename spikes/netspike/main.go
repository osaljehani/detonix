// Command netspike is the only Phase 0 program that runs as root. It is a miniature of the
// planned detonix-netd helper and does exactly this:
//
//  1. creates network namespace "dtx-spike" holding lo and one tap device (and, with -sibling,
//     a second namespace "dtx-spike-sib" to prove runs cannot reach each other);
//  2. loads nftables rules INSIDE that namespace that redirect TCP and DNS to the gateway;
//  3. opens the gateway's sockets inside the namespace;
//  4. starts the gateway command as the calling user, in the HOST namespace, holding those
//     sockets (fd 3 tcp, fd 4 dns, fd 5 packet capture, fd 6 sibling listener);
//  5. starts the VM command as the calling user INSIDE the namespace;
//  6. when the VM command exits, stops the gateway and deletes both namespaces.
//
// It changes nothing outside the dtx-spike* namespaces: no host sysctl, no host firewall rule,
// no route, no bridge. Usage:
//
//	sudo netspike [-sibling] [-no-nft] -- <gateway cmd...> --- <vm cmd...>
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	nsName  = "dtx-spike"
	sibName = "dtx-spike-sib"
	gwAddr  = "10.77.0.1"
)

const nftRules = `
table ip dtx {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "tap0" tcp dport 1-65535 redirect to :8080
		iifname "tap0" udp dport 53 redirect to :53
	}
}
`

func sh(args ...string) error {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "netspike: "+format+"\n", a...)
	cleanup()
	os.Exit(1)
}

func cleanup() {
	for _, n := range []string{nsName, sibName} {
		if _, err := os.Stat("/run/netns/" + n); err == nil {
			_ = sh("ip", "netns", "pids", n) // best effort; processes are killed by the caller
			_ = sh("ip", "netns", "del", n)
		}
	}
}

func makeNS(name string, uid int, extraAddr string) {
	steps := [][]string{
		{"ip", "netns", "add", name},
		{"ip", "-n", name, "link", "set", "lo", "up"},
		{"ip", "netns", "exec", name, "sysctl", "-qw",
			"net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1", "net.ipv4.ip_forward=0"},
		{"ip", "-n", name, "tuntap", "add", "dev", "tap0", "mode", "tap", "user", strconv.Itoa(uid)},
		{"ip", "-n", name, "addr", "add", gwAddr + "/24", "dev", "tap0"},
		{"ip", "-n", name, "link", "set", "tap0", "up"},
	}
	if extraAddr != "" {
		steps = append(steps, []string{"ip", "-n", name, "addr", "add", extraAddr, "dev", "tap0"})
	}
	for _, s := range steps {
		if err := sh(s...); err != nil {
			die("%v", err)
		}
	}
}

// inNS runs fn on a thread that has been moved into the named network namespace, then moves
// the thread back. Sockets created by fn stay in that namespace for life.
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
		panic("cannot return to the host network namespace: " + err.Error())
	}
	return ferr
}

func packetSocket(ifname string) (*os.File, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, err
	}
	proto := uint16(unix.ETH_P_ALL<<8 | unix.ETH_P_ALL>>8) // htons
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(proto))
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: ifi.Index}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "packet"), nil
}

func main() {
	sibling := flag.Bool("sibling", false, "also create a sibling namespace with a listener")
	noNFT := flag.Bool("no-nft", false, "load no nftables rules (containment must hold without them)")
	flag.Parse()
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "netspike: must run as root (sudo)")
		os.Exit(2)
	}
	uid, _ := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, _ := strconv.Atoi(os.Getenv("SUDO_GID"))
	if uid == 0 {
		fmt.Fprintln(os.Stderr, "netspike: run through sudo from a normal user; refusing to run children as root")
		os.Exit(2)
	}
	var gwCmd, vmCmd []string
	cur := &gwCmd
	for _, a := range flag.Args() {
		if a == "---" {
			cur = &vmCmd
			continue
		}
		*cur = append(*cur, a)
	}
	if len(gwCmd) == 0 || len(vmCmd) == 0 {
		fmt.Fprintln(os.Stderr, "usage: sudo netspike [-sibling] [-no-nft] -- <gateway cmd...> --- <vm cmd...>")
		os.Exit(2)
	}

	cleanup() // stale namespaces from an earlier crashed spike
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	makeNS(nsName, uid, "")
	if !*noNFT {
		c := exec.Command("ip", "netns", "exec", nsName, "nft", "-f", "-")
		c.Stdin = strings.NewReader(nftRules)
		if out, err := c.CombinedOutput(); err != nil {
			die("nft: %v: %s", err, out)
		}
	}

	var files []*os.File
	err := inNS(nsName, func() error {
		tl, err := net.Listen("tcp4", gwAddr+":8080")
		if err != nil {
			return err
		}
		tf, _ := tl.(*net.TCPListener).File()
		ul, err := net.ListenPacket("udp4", gwAddr+":53")
		if err != nil {
			return err
		}
		uf, _ := ul.(*net.UDPConn).File()
		pf, err := packetSocket("tap0")
		if err != nil {
			return err
		}
		files = append(files, tf, uf, pf)
		return nil
	})
	if err != nil {
		die("open gateway sockets: %v", err)
	}
	if *sibling {
		makeNS(sibName, uid, "10.78.0.1/24")
		err := inNS(sibName, func() error {
			sl, err := net.Listen("tcp4", "0.0.0.0:9999")
			if err != nil {
				return err
			}
			sf, _ := sl.(*net.TCPListener).File()
			files = append(files, sf)
			return nil
		})
		if err != nil {
			die("open sibling listener: %v", err)
		}
	}

	cred := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), NoSetGroups: false, Groups: []uint32{uint32(gid)}}
	gw := exec.Command(gwCmd[0], gwCmd[1:]...)
	gw.Stdout, gw.Stderr = os.Stdout, os.Stderr
	gw.ExtraFiles = files
	gw.SysProcAttr = &syscall.SysProcAttr{Credential: cred, Pdeathsig: syscall.SIGKILL}
	gw.Env = append(os.Environ(), "DTX_NETNS="+nsName, "HOME="+homeOf(uid))
	if err := gw.Start(); err != nil {
		die("start gateway: %v", err)
	}

	// The VM runs inside the namespace, as the calling user. nsenter enters the namespace first
	// and drops privileges second.
	nsArgs := append([]string{"--net=/run/netns/" + nsName, "--setuid", strconv.Itoa(uid), "--setgid", strconv.Itoa(gid), "--"}, vmCmd...)
	vm := exec.Command("nsenter", nsArgs...)
	vm.Stdout, vm.Stderr = os.Stdout, os.Stderr
	vm.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	vm.Env = append(os.Environ(), "HOME="+homeOf(uid))
	if err := vm.Start(); err != nil {
		_ = gw.Process.Kill()
		die("start vm: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- vm.Wait() }()
	var vmErr error
	select {
	case vmErr = <-done:
	case s := <-sig:
		fmt.Fprintf(os.Stderr, "netspike: %v, killing VM\n", s)
		_ = syscall.Kill(-vm.Process.Pid, syscall.SIGKILL)
		vmErr = <-done
	}
	time.Sleep(300 * time.Millisecond) // let the gateway log the last packets
	_ = gw.Process.Signal(syscall.SIGTERM)
	gwErr := gw.Wait()
	cleanup()
	if vmErr != nil || gwErr != nil {
		fmt.Fprintf(os.Stderr, "netspike: vm=%v gateway=%v\n", vmErr, gwErr)
		os.Exit(1)
	}
}

func homeOf(uid int) string {
	if h := os.Getenv("SUDO_HOME"); h != "" {
		return h
	}
	b, _ := os.ReadFile("/etc/passwd")
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) > 5 && f[2] == strconv.Itoa(uid) {
			return f[5]
		}
	}
	return "/"
}
