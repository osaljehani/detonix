package main

import (
	"os"
	"os/exec"
)

// netUp configures the guest side of the tap: one address, one default route, the gateway as
// resolver. Whatever the guest does with this, the far end is a namespace with no way out.
func netUp() {
	for _, c := range [][]string{
		{"ip", "link", "set", "lo", "up"},
		{"ip", "addr", "add", "10.77.0.2/24", "dev", "eth0"},
		{"ip", "link", "set", "eth0", "up"},
		{"ip", "route", "add", "default", "via", "10.77.0.1"},
	} {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			say("FAIL net %v: %v %s", c, err, out)
			halt()
		}
	}
	must("resolv.conf", os.WriteFile("/etc/resolv.conf", []byte("nameserver 10.77.0.1\n"), 0o644))
}
