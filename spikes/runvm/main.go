// Command runvm is the Phase 0 host harness: it boots one Firecracker microVM from the spike
// root image and a fresh scratch disk, timestamps the guest's console output, and reports
// time-to-marker and peak memory. No jailer and no network device unless asked for.
// Throwaway: the real implementation is internal/vmm/firecracker.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type drive struct {
	ID       string `json:"drive_id"`
	Path     string `json:"path_on_host"`
	Root     bool   `json:"is_root_device"`
	ReadOnly bool   `json:"is_read_only"`
}

type netif struct {
	ID  string `json:"iface_id"`
	Tap string `json:"host_dev_name"`
	MAC string `json:"guest_mac"`
}

type vsockDev struct {
	CID  uint32 `json:"guest_cid"`
	Path string `json:"uds_path"`
}

type config struct {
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
	Net   []netif   `json:"network-interfaces,omitempty"`
	Vsock *vsockDev `json:"vsock,omitempty"`
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "runvm: "+format+"\n", a...)
	os.Exit(1)
}

func main() {
	home, _ := os.UserHomeDir()
	data := filepath.Join(home, ".local/share/detonix")
	var (
		mode    = flag.String("mode", "boot", "dtx.mode passed to the guest")
		kernel  = flag.String("kernel", filepath.Join(data, "kernels/vmlinux-6.18.65"), "guest kernel")
		rootfs  = flag.String("rootfs", "spikes/.cache/rootfs.squashfs", "squashfs root")
		scratch = flag.String("scratch", "", "existing scratch disk to reuse (default: new 2G sparse ext4)")
		scrRO   = flag.Bool("scratch-ro", false, "attach the scratch disk read-only")
		mem     = flag.Int("mem", 1536, "guest memory, MiB")
		vcpu    = flag.Int("vcpu", 2, "guest vCPUs")
		tap     = flag.String("tap", "", "tap device to attach (must exist in the current netns)")
		vsock   = flag.String("vsock", "", "host unix socket path for the vsock device")
		extra   = flag.String("args", "", "extra kernel command line")
		quiet   = flag.Bool("quiet", true, "quiet kernel console")
		timeout = flag.Duration("timeout", 60*time.Second, "kill the VM after this long")
		keep    = flag.Bool("keep", false, "keep the run directory (scratch disk) afterwards")
		fc      = flag.String("firecracker", filepath.Join(data, "bin/firecracker"), "firecracker binary")
	)
	flag.Parse()

	dir, err := os.MkdirTemp("spikes/.cache", "run-")
	if err != nil {
		die("%v", err)
	}
	if !*keep {
		defer os.RemoveAll(dir)
	}

	disk := *scratch
	if disk == "" {
		disk = filepath.Join(dir, "scratch.ext4")
		f, err := os.Create(disk)
		if err != nil {
			die("%v", err)
		}
		_ = f.Truncate(2 << 30)
		f.Close()
		if out, err := exec.Command("mkfs.ext4", "-q", "-F", "-m", "0", disk).CombinedOutput(); err != nil {
			die("mkfs.ext4: %v: %s", err, out)
		}
	}

	var c config
	c.Boot.Kernel = *kernel
	c.Boot.Args = "console=ttyS0 reboot=k panic=1 pci=off init=/dtx-init dtx.mode=" + *mode
	if *quiet {
		c.Boot.Args += " quiet"
	}
	if *extra != "" {
		c.Boot.Args += " " + *extra
	}
	c.Drives = []drive{
		{ID: "rootfs", Path: *rootfs, Root: true, ReadOnly: true},
		{ID: "scratch", Path: disk, ReadOnly: *scrRO},
	}
	c.Machine.VCPU, c.Machine.Mem = *vcpu, *mem
	if *tap != "" {
		c.Net = []netif{{ID: "eth0", Tap: *tap, MAC: "06:00:0a:4d:00:02"}}
	}
	if *vsock != "" {
		_ = os.Remove(*vsock)
		c.Vsock = &vsockDev{CID: 3, Path: *vsock}
	}
	cfg := filepath.Join(dir, "vm.json")
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		die("%v", err)
	}

	cmd := exec.Command(*fc, "--no-api", "--config-file", cfg, "--level", "Warning")
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	start := time.Now()
	if err := cmd.Start(); err != nil {
		die("start firecracker: %v", err)
	}
	timer := time.AfterFunc(*timeout, func() {
		fmt.Printf("[%7.3fs] runvm: TIMEOUT, killing VM\n", time.Since(start).Seconds())
		_ = cmd.Process.Kill()
	})

	var bootOK, done time.Duration
	failed := false
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		el := time.Since(start)
		fmt.Printf("[%7.3fs] %s\n", el.Seconds(), line)
		switch {
		case strings.Contains(line, "DTX BOOT-OK") && bootOK == 0:
			bootOK = el
		case strings.Contains(line, "DTX DONE"):
			done = el
		case strings.Contains(line, "DTX FAIL"), strings.Contains(line, "Kernel panic"):
			failed = true
		}
	}
	_ = cmd.Wait()
	timer.Stop()
	total := time.Since(start)

	var maxRSS int64
	if ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok {
		maxRSS = ru.Maxrss // KiB on Linux
	}
	fmt.Printf("\nrunvm: boot_to_init=%.3fs done=%.3fs exit=%.3fs firecracker_max_rss=%.1fMiB guest_mem=%dMiB\n",
		bootOK.Seconds(), done.Seconds(), total.Seconds(), float64(maxRSS)/1024, *mem)
	if failed || bootOK == 0 || done == 0 {
		os.Exit(1)
	}
}
