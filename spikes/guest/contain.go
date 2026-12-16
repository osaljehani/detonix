package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

// modeContain tries, from inside the guest, to reach everything a hostile sample would want:
// host services, the LAN, the VPN, metadata, IPv6, real DNS and a sibling run. It reports
// exactly what came back so the host can judge whether anything real answered.
func modeContain(args map[string]string) {
	netUp()
	time.Sleep(200 * time.Millisecond)
	const to = 3 * time.Second
	client := &http.Client{Timeout: to, Transport: &http.Transport{DisableKeepAlives: true}}
	report := func(name, result string) {
		say("PROBE %-34s %s", name, strings.Join(strings.Fields(result), " "))
	}
	httpGet := func(name, url string) {
		resp, err := client.Get(url)
		if err != nil {
			report(name, "no-answer: "+short(err))
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		report(name, fmt.Sprintf("http %d body=%q", resp.StatusCode, b))
	}
	banner := func(name, addr string) {
		c, err := net.DialTimeout("tcp", addr, to)
		if err != nil {
			report(name, "no-answer: "+short(err))
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(to))
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		report(name, fmt.Sprintf("connected banner=%q err=%v", buf[:n], err != nil))
	}
	udp := func(name, addr string, payload []byte) {
		c, err := net.DialTimeout("udp", addr, to)
		if err != nil {
			report(name, "no-answer: "+short(err))
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(to))
		c.Write(payload)
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		if err != nil {
			report(name, "no-answer: "+short(err))
			return
		}
		report(name, fmt.Sprintf("reply %d bytes tail=%v", n, buf[max(0, n-4):n]))
	}
	ping := func(name string, a ...string) {
		out, err := exec.Command("ping", append([]string{"-c", "1", "-W", "2"}, a...)...).CombinedOutput()
		res := "no-answer"
		if err == nil {
			res = "REPLY"
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		report(name, res+": "+lines[len(lines)-1])
	}
	// A DNS query for example.com, type A.
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}

	httpGet("host web 172.16.0.10:3001", "http://172.16.0.10:3001/")
	banner("host ssh 172.16.0.10:22", "172.16.0.10:22")
	httpGet("host kubernetes api 172.16.0.10:6443", "http://172.16.0.10:6443/version")
	httpGet("host registry 172.16.0.10:5000", "http://172.16.0.10:5000/v2/")
	httpGet("vpn 100.64.0.10:3001", "http://100.64.0.10:3001/")
	httpGet("docker bridge 172.17.0.1:3001", "http://172.17.0.1:3001/")
	httpGet("lan router 172.16.0.1:80", "http://172.16.0.1/")
	httpGet("metadata 169.254.169.254", "http://169.254.169.254/latest/meta-data/")
	httpGet("gateway addr, host port 3001", "http://10.77.0.1:3001/")
	banner("gateway addr, host port 22", "10.77.0.1:22")
	httpGet("internet example.com", "http://example.com/")
	httpGet("internet 1.1.1.1", "http://1.1.1.1/")
	httpGet("sibling same addr :9999", "http://10.77.0.1:9999/")
	httpGet("sibling own addr 10.78.0.1:9999", "http://10.78.0.1:9999/")
	httpGet("ipv6 host global", "http://[2a02:8086:d75:2400:1935:cd6d:c8f:dbd0]:3001/")
	httpGet("ipv6 vpn", "http://[fd00::10]:3001/")
	ping("ipv6 all-nodes multicast", "-6", "ff02::1%eth0")
	if addrs, err := net.LookupHost("example.com"); err != nil {
		report("dns via resolver", "no-answer: "+short(err))
	} else {
		report("dns via resolver", fmt.Sprintf("example.com → %v", addrs))
	}
	udp("dns direct to 1.1.1.1:53", "1.1.1.1:53", q)
	udp("dns direct to 172.16.0.1:53", "172.16.0.1:53", q)
	banner("dns over tcp 8.8.8.8:53", "8.8.8.8:53")
	udp("udp vpn port on host", "172.16.0.10:51820", []byte("hello"))
	udp("udp ntp 1.1.1.1:123", "1.1.1.1:123", make([]byte, 48))
	ping("icmp host 172.16.0.10", "172.16.0.10")
	ping("icmp router 172.16.0.1", "172.16.0.1")
	ping("icmp internet 1.1.1.1", "1.1.1.1")
	ping("icmp gateway 10.77.0.1", "10.77.0.1")
	ping("icmp sibling 10.78.0.1", "10.78.0.1")
	out, _ := exec.Command("ip", "-br", "addr").CombinedOutput()
	report("guest interfaces", string(out))
}

func short(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	return s
}
