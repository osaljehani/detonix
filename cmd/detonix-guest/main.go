// Command detonix-guest is PID 1 inside a Detonix microVM. In "run" mode it assembles the
// throwaway root (read-only image plus a scratch disk), connects to the host over vsock and
// does what it is told: configure the machine, start the recorder, unpack what is delivered,
// run commands and stream back their output. In "extract" mode it is the clean second VM
// that reads a finished run's scratch disk and streams it to the host as a tar.
//
// Nothing here is trusted by the host. Evidence that matters is collected outside the guest
// (network capture, gateway logs, the disk as read by the extractor).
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

// halt stops the VM. With reboot=k on the command line a restart ends Firecracker.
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

// overlayRoot mounts the scratch disk, layers it over the read-only image and makes the
// merged tree the new root, the way switch_root does. Everything the run changes lands in
// the scratch disk's upper directory, which is exactly what the extractor later reads.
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

func main() {
	if os.Getpid() != 1 {
		fmt.Fprintln(os.Stderr, "detonix-guest: must run as PID 1 inside the microVM")
		os.Exit(2)
	}
	must("mount /proc", mount("proc", "/proc", "proc", 0, ""))
	must("mount /sys", mount("sysfs", "/sys", "sysfs", 0, ""))
	must("mount /dev", mount("devtmpfs", "/dev", "devtmpfs", 0, ""))
	os.Setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	os.Setenv("HOME", "/root")
	switch mode := cmdline()["dtx.mode"]; mode {
	case "run":
		overlayRoot()
		say("BOOT-OK mode=run")
		modeRun()
	case "extract":
		// The extractor never uses the disk it inspects as its own root.
		must("mount /run", mount("tmpfs", "/run", "tmpfs", 0, "mode=755"))
		must("mount /tmp", mount("tmpfs", "/tmp", "tmpfs", 0, "mode=1777"))
		say("BOOT-OK mode=extract")
		modeExtract()
	default:
		say("FAIL unknown mode %q", mode)
	}
	say("DONE")
	halt()
}
