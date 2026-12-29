package netd

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestNetworkPlanBuildsANamespaceWithNoWayOut(t *testing.T) {
	cmds := NetworkCommands("dtx-"+runID, 964)
	flat := []string{}
	for _, c := range cmds {
		flat = append(flat, strings.Join(c, " "))
	}
	all := strings.Join(flat, "\n")
	for _, want := range []string{
		"ip netns add dtx-" + runID,
		"ip -n dtx-" + runID + " link set lo up",
		"net.ipv6.conf.all.disable_ipv6=1",
		"net.ipv4.ip_forward=0",
		"tuntap add dev tap0 mode tap user 964",
		"addr add 10.77.0.1/24 dev tap0",
		"link set tap0 up",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("plan lacks %q", want)
		}
	}
	for _, never := range []string{"veth", "bridge", "route add", "masquerade", "forward=1"} {
		if strings.Contains(all, never) {
			t.Errorf("plan contains %q: the namespace must have no path to anywhere", never)
		}
	}
	if !strings.HasPrefix(flat[0], "ip netns add") {
		t.Error("the namespace is not created first")
	}
}

func TestRulesetRedirectsEverythingToTheGatewayAndForwardsNothing(t *testing.T) {
	for _, want := range []string{`iifname "tap0" tcp dport 1-65535 redirect to :8080`, `iifname "tap0" udp dport 53 redirect to :53`,
		"hook forward", "policy drop"} {
		if !strings.Contains(Ruleset, want) {
			t.Errorf("ruleset lacks %q", want)
		}
	}
}

func TestRulesetLetsTheGuestReachOnlyTheGatewaysTwoPorts(t *testing.T) {
	ip4, _, ok := strings.Cut(Ruleset, "table ip6 dtx")
	if !ok {
		t.Fatal("no ip6 table")
	}
	_, input, ok := strings.Cut(ip4, "chain input {")
	if !ok {
		t.Fatal("the IPv4 table has no input chain")
	}
	input, _, _ = strings.Cut(input, "}")
	if !strings.Contains(input, "hook input priority filter; policy drop;") {
		t.Errorf("the input chain does not drop by default: %s", input)
	}
	var accepts []string
	for _, l := range strings.Split(input, "\n") {
		if l = strings.TrimSpace(l); strings.HasSuffix(l, "accept") {
			accepts = append(accepts, l)
		}
	}
	want := []string{`iifname "lo" accept`, `iifname "tap0" tcp dport 8080 accept`, `iifname "tap0" udp dport 53 accept`}
	if !slices.Equal(accepts, want) {
		t.Errorf("accepts %q, want %q", accepts, want)
	}
}

func TestVMConfigForARun(t *testing.T) {
	var c map[string]any
	if err := json.Unmarshal(VMConfig(goodSpec()), &c); err != nil {
		t.Fatal(err)
	}
	boot := c["boot-source"].(map[string]any)
	if boot["kernel_image_path"] != "vmlinux" || boot["boot_args"] != goodSpec().BootArgs {
		t.Fatalf("boot = %v", boot)
	}
	drives := c["drives"].([]any)
	root, scratch := drives[0].(map[string]any), drives[1].(map[string]any)
	if root["is_root_device"] != true || root["is_read_only"] != true || root["path_on_host"] != "rootfs.squashfs" {
		t.Fatalf("root drive = %v", root)
	}
	if scratch["is_read_only"] != false || scratch["path_on_host"] != "scratch.ext4" {
		t.Fatalf("scratch drive = %v", scratch)
	}
	m := c["machine-config"].(map[string]any)
	if m["vcpu_count"].(float64) != 2 || m["mem_size_mib"].(float64) != 1536 || m["smt"] != false {
		t.Fatalf("machine = %v", m)
	}
	nics := c["network-interfaces"].([]any)
	if len(nics) != 1 || nics[0].(map[string]any)["host_dev_name"] != "tap0" || nics[0].(map[string]any)["guest_mac"] != GuestMAC {
		t.Fatalf("nics = %v", nics)
	}
	if v := c["vsock"].(map[string]any); v["uds_path"] != "v.sock" || v["guest_cid"].(float64) != 3 {
		t.Fatalf("vsock = %v", v)
	}
}

func TestExtractorHasNoNetworkAndCannotWriteTheDiskItInspects(t *testing.T) {
	s := goodSpec()
	s.Role = RoleExtract
	var c map[string]any
	json.Unmarshal(VMConfig(s), &c)
	if _, ok := c["network-interfaces"]; ok {
		t.Fatal("the extractor has a network device")
	}
	scratch := c["drives"].([]any)[1].(map[string]any)
	if scratch["is_read_only"] != true {
		t.Fatal("the extractor can write to the disk it inspects")
	}
}

func TestJailerArguments(t *testing.T) {
	cfg := Config{Firecracker: "/usr/local/lib/detonix/firecracker", Jailer: "/usr/local/lib/detonix/jailer", JailBase: "/var/lib/detonix/jail", VMUID: 964, VMGID: 964}
	args := JailerArgs(cfg, "dtx-"+runID, goodSpec())
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--id dtx-" + runID, "--exec-file /usr/local/lib/detonix/firecracker", "--uid 964", "--gid 964",
		"--chroot-base-dir /var/lib/detonix/jail", "--cgroup-version 2", "--parent-cgroup detonix",
		"--netns /run/netns/dtx-" + runID, "--cgroup pids.max=", "--cgroup memory.max=1879048192", "--cgroup memory.swap.max=0", "--cgroup cpu.max=200000 100000",
		"--resource-limit no-file=",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("jailer arguments lack %q:\n%s", want, joined)
		}
	}
	i := slices.Index(args, "--")
	if i < 0 || !slices.Equal(args[i+1:], []string{"--no-api", "--config-file", "vm.json", "--level", "Warning"}) {
		t.Fatalf("firecracker arguments = %v", args[i+1:])
	}
	if slices.Contains(args, "--daemonize") {
		t.Error("the jailer must stay attached so that the helper owns the process")
	}
	x := goodSpec()
	x.Role = RoleExtract
	if strings.Contains(strings.Join(JailerArgs(cfg, "dtx-"+runID+"-x", x), " "), "--netns") {
		t.Error("the extractor was put in the run's network namespace")
	}
}

func TestConfigValidation(t *testing.T) {
	good := Config{AllowUID: 1000, Firecracker: "/usr/local/lib/detonix/firecracker", Jailer: "/usr/local/lib/detonix/jailer", JailBase: "/var/lib/detonix/jail", VMUID: 964, VMGID: 964}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"vm runs as root":         func(c *Config) { c.VMUID = 0 },
		"vm runs as the user":     func(c *Config) { c.VMUID = 1000 },
		"root may not be allowed": func(c *Config) { c.AllowUID = 0 },
		"relative binary":         func(c *Config) { c.Jailer = "jailer" },
		"jail in a home":          func(c *Config) { c.JailBase = "/home/someone/jail" },
	} {
		c := good
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
