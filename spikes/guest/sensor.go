package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const sensorPort = 5001

func rssOf(pid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "VmRSS:") || strings.HasPrefix(l, "VmHWM:") {
			out = append(out, strings.Join(strings.Fields(l), " "))
		}
	}
	return strings.Join(out, " ")
}

// modeSensor starts Falco with the recording ruleset, forwards every JSON event line to the
// host over vsock, runs a small known workload as the dev user, and reports Falco's memory.
func modeSensor(args map[string]string) {
	_ = exec.Command("ip", "link", "set", "lo", "up").Run()
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		say("FAIL kernel has no BTF: %v", err)
		halt()
	}
	conn, err := dialHost(sensorPort)
	must("dial host", err)

	falco := exec.Command("falco", "-c", "/dtx/falco/falco.yaml")
	stdout, _ := falco.StdoutPipe()
	stderr, _ := falco.StderrPipe()
	t0 := time.Now()
	must("start falco", falco.Start())
	ready := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		once := false
		for sc.Scan() {
			l := sc.Text()
			say("FALCO| %s", l)
			if !once && (strings.Contains(l, "Opening 'syscall' source") || strings.Contains(l, "Starting health webserver") || strings.Contains(l, "Enabled event sources")) {
				once = true
				close(ready)
			}
		}
	}()
	events := 0
	sawProbe := make(chan struct{})
	fwdDone := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		seen := false
		for sc.Scan() {
			if !seen && strings.Contains(sc.Text(), "dtx-sensor-ready") {
				seen = true
				close(sawProbe)
				continue
			}
			if strings.Contains(sc.Text(), "dtx-sensor-ready") {
				continue
			}
			events++
			conn.Write(append(sc.Bytes(), '\n'))
		}
		close(fwdDone)
	}()
	select {
	case <-ready:
	case <-time.After(20 * time.Second):
		say("WARN falco did not announce readiness within 20s")
	}
	// The log line comes before the probe is attached. Readiness is proven, not assumed: keep
	// starting a marker process until Falco reports one.
	deadline := time.After(20 * time.Second)
	probes := 0
wait:
	for {
		_ = exec.Command("/bin/true", "dtx-sensor-ready").Run()
		probes++
		select {
		case <-sawProbe:
			break wait
		case <-deadline:
			say("FAIL falco never reported the readiness marker")
			halt()
		case <-time.After(100 * time.Millisecond):
		}
	}
	say("SENSOR falco recording after %.1fs (%d marker probes), %s", time.Since(t0).Seconds(), probes, rssOf(falco.Process.Pid))

	runDev("WORK", 30*time.Second, devHome, nil, "bash", "-c", `
mkdir -p ~/.aws && printf '[default]\naws_access_key_id=AKIADTXSPIKE000000001\n' > ~/.aws/credentials
cat ~/.aws/credentials > /dev/null
python3 -c "import socket; s=socket.socket(); s.settimeout(1);
try: s.connect(('172.16.0.10', 3001))
except Exception as e: print('connect:', e)"
python3 -c "import socket; s=socket.socket(); s.settimeout(1);
try: s.connect(('127.0.0.1', 9))
except Exception as e: print('connect:', e)"
echo persisted > ~/.bashrc.dtx-marker
node -e "require('fs').readFileSync(process.env.HOME + '/.aws/credentials')"
echo workload-done`)

	time.Sleep(1500 * time.Millisecond)
	say("SENSOR after workload: events=%d %s", events, rssOf(falco.Process.Pid))
	_ = falco.Process.Signal(os.Interrupt)
	select {
	case <-fwdDone:
	case <-time.After(5 * time.Second):
		_ = falco.Process.Kill()
	}
	_ = falco.Wait()
	conn.Close()
	mem, _ := os.ReadFile("/proc/meminfo")
	for _, l := range strings.Split(string(mem), "\n")[:3] {
		say("MEM %s", strings.Join(strings.Fields(l), " "))
	}
	say("SENSOR-OK forwarded=%d", events)
}
