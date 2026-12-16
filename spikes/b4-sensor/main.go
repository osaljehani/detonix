// Command b4-sensor is spike B4: boot the guest on the Detonix kernel, run Falco modern_ebpf
// with the recording ruleset, receive its events over vsock and check that exec, file and
// connect activity from a known workload shows up.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type event struct {
	Rule   string         `json:"rule"`
	Time   string         `json:"time"`
	Fields map[string]any `json:"output_fields"`
}

func main() {
	home, _ := os.UserHomeDir()
	kernel := flag.String("kernel", filepath.Join(home, ".local/share/detonix/kernels/vmlinux-detonix"), "guest kernel with BTF")
	flag.Parse()
	dir := "spikes/.cache/b4-work"
	_ = os.RemoveAll(dir)
	_ = os.MkdirAll(dir, 0o755)
	sock := filepath.Join(dir, "v.sock")
	ln, err := net.Listen("unix", sock+"_5001")
	if err != nil {
		panic(err)
	}
	var events []event
	raw, _ := os.Create(filepath.Join(dir, "falco-events.jsonl"))
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		sc := bufio.NewScanner(c)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			raw.Write(append(sc.Bytes(), '\n'))
			var e event
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				events = append(events, e)
			}
		}
	}()
	c := exec.Command("spikes/.cache/runvm", "-mode", "sensor", "-kernel", *kernel, "-vsock", sock, "-timeout", "90s")
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	vmErr := c.Run()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
	raw.Close()

	byRule := map[string]int{}
	for _, e := range events {
		byRule[e.Rule]++
	}
	fmt.Printf("\nreceived %d events over vsock: %v\n", len(events), byRule)
	has := func(rule string, match func(map[string]any) bool) (bool, string) {
		for _, e := range events {
			if e.Rule == rule && match(e.Fields) {
				b, _ := json.Marshal(e.Fields)
				return true, string(b)
			}
		}
		return false, ""
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	bad := 0
	check := func(name string, ok bool, detail string) {
		mark := "ok  "
		if !ok {
			mark, bad = "FAIL", bad+1
		}
		if len(detail) > 230 {
			detail = detail[:230] + "…"
		}
		fmt.Printf("  %s %-40s %s\n", mark, name, detail)
	}
	check("VM ran to completion", vmErr == nil, fmt.Sprint(vmErr))
	ok, d := has("dtx_exec", func(m map[string]any) bool { return strings.HasSuffix(str(m, "proc.exepath"), "/cat") })
	check("exec of cat, with ancestry", ok, d)
	ok, d = has("dtx_exec", func(m map[string]any) bool { return strings.Contains(str(m, "proc.exepath"), "python3") })
	check("exec of python3", ok, d)
	ok, d = has("dtx_file_read", func(m map[string]any) bool {
		return str(m, "fd.name") == "/home/dev/.aws/credentials" && strings.HasSuffix(str(m, "proc.exepath"), "/cat")
	})
	check("cat read the credentials file", ok, d)
	ok, d = has("dtx_file_read", func(m map[string]any) bool {
		return str(m, "fd.name") == "/home/dev/.aws/credentials" && strings.Contains(str(m, "proc.exepath"), "node")
	})
	check("node read the credentials file", ok, d)
	ok, d = has("dtx_file_write", func(m map[string]any) bool { return str(m, "fd.name") == "/home/dev/.bashrc.dtx-marker" })
	check("write of a persistence marker", ok, d)
	ok, d = has("dtx_connect", func(m map[string]any) bool { return strings.Contains(str(m, "evt.args"), "172.16.0.10:3001") })
	check("failed connect to 172.16.0.10:3001", ok, d)
	ok, d = has("dtx_connect", func(m map[string]any) bool { return str(m, "fd.sip") == "127.0.0.1" })
	check("connect to 127.0.0.1:9 with tuple", ok, d)
	ok, d = has("dtx_file_write", func(m map[string]any) bool { return str(m, "fd.name") == "/home/dev/.aws/credentials" })
	check("write of the credentials file", ok, d)
	if bad > 0 {
		fmt.Printf("\nB4 FAIL: %d checks failed\n", bad)
		os.Exit(1)
	}
	fmt.Println("\nB4 PASS")
}
