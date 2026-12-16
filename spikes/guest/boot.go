package main

import (
	"os"
	"os/exec"
	"strings"
)

// modeBoot proves the root is a writable overlay on a read-only base and reports basics.
func modeBoot(map[string]string) {
	must("write to overlay", os.WriteFile("/home/dev/written-by-guest", []byte("hello\n"), 0o644))
	if _, err := os.Stat("/run/scratch"); err == nil {
		say("WARN scratch mount visible in new root")
	}
	mounts, _ := os.ReadFile("/proc/mounts")
	for _, l := range strings.Split(string(mounts), "\n") {
		if strings.HasPrefix(l, "overlay ") {
			say("ROOT %s", strings.Fields(l)[2])
		}
	}
	mem, _ := os.ReadFile("/proc/meminfo")
	for _, l := range strings.Split(string(mem), "\n")[:3] {
		say("MEM %s", strings.Join(strings.Fields(l), " "))
	}
	for _, c := range [][]string{{"uname", "-r"}, {"node", "--version"}, {"claude", "--version"}, {"id", "dev"}} {
		out, err := exec.Command(c[0], c[1:]...).CombinedOutput()
		say("CMD %s → %s (err=%v)", strings.Join(c, " "), strings.TrimSpace(string(out)), err)
	}
}
