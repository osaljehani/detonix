package netd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Addresses inside every run's namespace. They are the same for every run because no two
// namespaces can see each other.
const (
	GatewayIP   = "10.77.0.1"
	GuestIP     = "10.77.0.2"
	GatewayCIDR = GatewayIP + "/24"
	GuestMAC    = "06:00:0a:4d:00:02"
	TapName     = "tap0"
	HTTPPort    = 8080 // every TCP connection is redirected here
	DNSPort     = 53
	GuestCID    = 3
)

// Ruleset is loaded inside the run's namespace. It sends every TCP connection and every DNS
// query from the guest to the gateway's sockets, whatever address the guest asked for.
// Containment does not depend on it: the namespace has one interface and no route, so without
// these rules the guest's traffic simply goes nowhere. The input chain leaves the guest only the
// gateway's two ports (the redirect has already happened when it is reached), so that nothing
// else in the namespace answers it, the kernel included. What it drops is still in the packet
// capture, which takes frames from the tap before any of this. The forward chain is there for
// the day someone adds an interface by mistake.
const Ruleset = `
table ip dtx {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "tap0" tcp dport 1-65535 redirect to :8080
		iifname "tap0" udp dport 53 redirect to :53
	}
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		iifname "tap0" tcp dport 8080 accept
		iifname "tap0" udp dport 53 accept
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}
table ip6 dtx {
	chain input {
		type filter hook input priority filter; policy drop;
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}
`

// NetworkCommands is the sequence that builds a run's namespace: loopback and one tap device
// owned by the VM's uid. Nothing connects it to any other namespace.
func NetworkCommands(ns string, tapUID uint32) [][]string {
	return [][]string{
		{"ip", "netns", "add", ns},
		{"ip", "-n", ns, "link", "set", "lo", "up"},
		{"ip", "netns", "exec", ns, "sysctl", "-qw",
			"net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1", "net.ipv4.ip_forward=0"},
		{"ip", "-n", ns, "tuntap", "add", "dev", TapName, "mode", "tap", "user", strconv.FormatUint(uint64(tapUID), 10)},
		{"ip", "-n", ns, "addr", "add", GatewayCIDR, "dev", TapName},
		{"ip", "-n", ns, "link", "set", TapName, "up"},
	}
}

// VMConfig is the Firecracker configuration file. Paths are relative to the jail's root.
func VMConfig(s Spec) []byte {
	type drive struct {
		ID       string `json:"drive_id"`
		Path     string `json:"path_on_host"`
		Root     bool   `json:"is_root_device"`
		ReadOnly bool   `json:"is_read_only"`
	}
	type nic struct {
		ID  string `json:"iface_id"`
		Tap string `json:"host_dev_name"`
		MAC string `json:"guest_mac"`
	}
	var c struct {
		Boot struct {
			Kernel string `json:"kernel_image_path"`
			Args   string `json:"boot_args"`
		} `json:"boot-source"`
		Drives  []drive `json:"drives"`
		Machine struct {
			VCPU int  `json:"vcpu_count"`
			Mem  int  `json:"mem_size_mib"`
			SMT  bool `json:"smt"`
		} `json:"machine-config"`
		Net   []nic `json:"network-interfaces,omitempty"`
		Vsock struct {
			CID  uint32 `json:"guest_cid"`
			Path string `json:"uds_path"`
		} `json:"vsock"`
	}
	c.Boot.Kernel, c.Boot.Args = "vmlinux", s.BootArgs
	c.Drives = []drive{
		{ID: "rootfs", Path: "rootfs.squashfs", Root: true, ReadOnly: true},
		{ID: "scratch", Path: "scratch.ext4", ReadOnly: s.Role == RoleExtract},
	}
	c.Machine.VCPU, c.Machine.Mem = s.VCPU, s.MemMiB
	if s.Role == RoleRun {
		c.Net = []nic{{ID: "eth0", Tap: TapName, MAC: GuestMAC}}
	}
	c.Vsock.CID, c.Vsock.Path = GuestCID, "v.sock"
	b, _ := json.MarshalIndent(c, "", "  ")
	return b
}

// Config is the helper's own configuration, read from a root-owned file.
type Config struct {
	AllowUID    uint32 `json:"allow_uid"`   // the one user whose requests are served
	VMUID       uint32 `json:"vm_uid"`      // unprivileged account Firecracker runs as
	VMGID       uint32 `json:"vm_gid"`      //
	Firecracker string `json:"firecracker"` // root-owned binaries
	Jailer      string `json:"jailer"`      //
	JailBase    string `json:"jail_base"`   // root-owned directory for jails
	Socket      string `json:"socket"`      // used when not started by systemd socket activation
}

// DefaultConfigPath is where the helper looks for its configuration.
const DefaultConfigPath = "/etc/detonix/netd.json"

// Validate refuses configurations that would undo the point of the helper.
func (c Config) Validate() error {
	switch {
	case c.AllowUID == 0:
		return errors.New("allow_uid must be an ordinary user")
	case c.VMUID == 0 || c.VMGID == 0:
		return errors.New("the VM must not run as root")
	case c.VMUID == c.AllowUID:
		return errors.New("the VM must not run as the user it is protecting")
	case !cleanAbs(c.Firecracker) || !cleanAbs(c.Jailer) || !cleanAbs(c.JailBase):
		return errors.New("firecracker, jailer and jail_base must be clean absolute paths")
	}
	for _, p := range []string{"/home/", "/tmp/", "/var/tmp/", "/run/user/", "/dev/shm/"} {
		if strings.HasPrefix(c.JailBase+"/", p) {
			return fmt.Errorf("jail_base must not be under %s: users can write there", p)
		}
	}
	return nil
}

// LoadConfig reads and validates the helper's configuration.
func LoadConfig(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.Validate()
}

// memoryOverheadMiB is what the VMM itself may use on top of guest memory.
const memoryOverheadMiB = 256

// JailID names a VM's jail and cgroup.
func JailID(run, role string) string {
	if role == RoleExtract {
		return Prefix + run + "-x"
	}
	return Prefix + run
}

// JailRoot is the directory that becomes the VM process's root.
func JailRoot(c Config, id string) string {
	return filepath.Join(c.JailBase, filepath.Base(c.Firecracker), id, "root")
}

// JailerArgs builds the jailer command line: chroot, unprivileged uid, cgroup limits and,
// for a run, the namespace with no way out. Firecracker applies its own seccomp filter.
func JailerArgs(c Config, id string, s Spec) []string {
	u := func(n uint32) string { return strconv.FormatUint(uint64(n), 10) }
	args := []string{
		"--id", id,
		"--exec-file", c.Firecracker,
		"--uid", u(c.VMUID), "--gid", u(c.VMGID),
		"--chroot-base-dir", c.JailBase,
		"--cgroup-version", "2",
		"--parent-cgroup", "detonix",
		"--cgroup", "memory.max=" + strconv.FormatInt(int64(s.MemMiB+memoryOverheadMiB)<<20, 10),
		"--cgroup", "memory.swap.max=0",
		"--cgroup", "pids.max=128",
		"--cgroup", fmt.Sprintf("cpu.max=%d 100000", s.VCPU*100000),
		"--resource-limit", "no-file=256",
	}
	if s.Role == RoleRun {
		args = append(args, "--netns", "/run/netns/"+id)
	}
	return append(args, "--", "--no-api", "--config-file", "vm.json", "--level", "Warning")
}
