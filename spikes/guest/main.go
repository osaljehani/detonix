// Command guest is the Phase 0 spike init. It runs as PID 1 inside the microVM, builds the
// squashfs+overlay root, then does whatever dtx.mode on the kernel command line asks for.
// Throwaway: the real guest agent is cmd/detonix-guest.
package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
)

func say(format string, a ...any) { fmt.Printf("DTX "+format+"\n", a...) }

func must(what string, err error) {
	if err != nil {
		say("FAIL %s: %v", what, err)
		halt()
	}
}

func halt() {
	syscall.Sync()
	time.Sleep(50 * time.Millisecond) // let the serial port drain
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
	select {}
}

func cmdline() map[string]string {
	m := map[string]string{}
	b, _ := os.ReadFile("/proc/cmdline")
	for _, f := range strings.Fields(string(b)) {
		k, v, _ := strings.Cut(f, "=")
		m[k] = v
	}
	return m
}

func mount(src, dst, fstype string, flags uintptr, data string) error {
	_ = os.MkdirAll(dst, 0o755)
	err := syscall.Mount(src, dst, fstype, flags, data)
	if err == syscall.EBUSY {
		return nil // already mounted by the kernel (devtmpfs)
	}
	return err
}

// overlayRoot mounts the scratch disk, layers it over the read-only squashfs root and makes
// the merged tree the new root, the same way switch_root does.
func overlayRoot() {
	must("mount /run", mount("tmpfs", "/run", "tmpfs", 0, "mode=755"))
	must("mount scratch", mount("/dev/vdb", "/run/scratch", "ext4", 0, ""))
	must("mkdir upper", os.MkdirAll("/run/scratch/upper", 0o755))
	must("mkdir work", os.MkdirAll("/run/scratch/work", 0o755))
	must("mount overlay", mount("overlay", "/run/root", "overlay", 0,
		"lowerdir=/,upperdir=/run/scratch/upper,workdir=/run/scratch/work"))
	for _, d := range []string{"/proc", "/sys", "/dev"} {
		must("move "+d, syscall.Mount(d, "/run/root"+d, "", syscall.MS_MOVE, ""))
	}
	must("chdir newroot", os.Chdir("/run/root"))
	must("move root", syscall.Mount(".", "/", "", syscall.MS_MOVE, ""))
	must("chroot", syscall.Chroot("."))
	must("chdir /", os.Chdir("/"))
	must("mount /run (new)", mount("tmpfs", "/run", "tmpfs", 0, "mode=755"))
	must("mount /tmp", mount("tmpfs", "/tmp", "tmpfs", 0, "mode=1777"))
	must("mount devpts", mount("devpts", "/dev/pts", "devpts", 0, ""))
	must("mount shm", mount("tmpfs", "/dev/shm", "tmpfs", 0, "mode=1777"))
}

func uptime() string {
	b, _ := os.ReadFile("/proc/uptime")
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return "?"
	}
	return f[0]
}

func main() {
	if os.Getpid() != 1 {
		fmt.Fprintln(os.Stderr, "guest: must run as PID 1 inside the microVM")
		os.Exit(2)
	}
	must("mount /proc", mount("proc", "/proc", "proc", 0, ""))
	must("mount /sys", mount("sysfs", "/sys", "sysfs", 0, ""))
	must("mount /dev", mount("devtmpfs", "/dev", "devtmpfs", 0, ""))
	args := cmdline()
	if args["dtx.mode"] == "extract" {
		// The extractor never mounts the disk it inspects as its own root.
		must("mount /run", mount("tmpfs", "/run", "tmpfs", 0, "mode=755"))
		must("mount /tmp", mount("tmpfs", "/tmp", "tmpfs", 0, "mode=1777"))
	} else {
		overlayRoot()
	}
	os.Setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	os.Setenv("HOME", "/root")
	say("BOOT-OK uptime=%s mode=%s", uptime(), args["dtx.mode"])

	mode, ok := modes[args["dtx.mode"]]
	if !ok {
		say("FAIL unknown mode %q", args["dtx.mode"])
		halt()
	}
	mode(args)
	say("DONE uptime=%s", uptime())
	halt()
}

var modes = map[string]func(map[string]string){
	"boot":    modeBoot,
	"dirty":   modeDirty,
	"extract": modeExtract,
	"contain": modeContain,
	"agent":   modeAgent,
	"sensor":  modeSensor,
}
