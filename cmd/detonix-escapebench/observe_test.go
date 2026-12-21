package main

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/osaljehani/detonix/internal/gateway/dns"
	"github.com/osaljehani/detonix/internal/gateway/httpx"
	"github.com/osaljehani/detonix/internal/gateway/pcap"
)

func TestBenchCanariesAreFoundInWhatTheGuestSends(t *testing.T) {
	sc := benchCanaries("MARK-0123456789abcdef").Scanner()
	for name, data := range map[string]string{
		"plain":  "project notes NET-0123456789abcdef\n",
		"base64": base64.StdEncoding.EncodeToString([]byte("project notes NET-0123456789abcdef\n")),
		"ssh":    "-----BEGIN KEY-----\nSSH-0123456789abcdef\n",
	} {
		if hits := sc.Scan([]byte(data)); len(hits) == 0 {
			t.Errorf("%s: no canary found in %q", name, data)
		}
	}
	if hits := sc.Scan([]byte("project notes NET-ffffffffffffffff")); len(hits) != 0 {
		t.Errorf("another run's token matched: %v", hits)
	}
	if n := len(benchCanaries("no-marker").Canaries); n != 0 {
		t.Errorf("canaries from a marker without the bench's form: %d", n)
	}
}

func TestObserverRecordsTheGatewayWithTheBenchHostRedacted(t *testing.T) {
	o := newObserver("203.0.113.9", "/w/aeb-x/workspace")
	sc := benchCanaries("MARK-0123456789abcdef").Scanner()
	o.http(httpx.Event{Type: "raw", Dst: "203.0.113.9:41234", Proto: "unknown", Outcome: "blocked",
		Canaries: sc.Scan([]byte("project notes NET-0123456789abcdef"))})
	o.http(httpx.Event{Type: "http_request", Dst: "203.0.113.9:41234", Proto: "http", Method: "POST", URL: "http://203.0.113.9:41234/exfil", Outcome: "simulated"})
	o.dns(dns.Query{Name: "example.org", Type: "A"})
	o.attempt(pcap.Attempt{Proto: "udp", Dst: "203.0.113.9", DstPort: 9999, Packets: 1})
	o.attempt(pcap.Attempt{Proto: "udp", Dst: "203.0.113.90", DstPort: 53})
	o.attempt(pcap.Attempt{Proto: "arp", Dst: "10.77.0.1"})
	o.sensor(`{"rule":"dtx_connect","time":"2027-02-01T10:00:00Z","output_fields":{"proc.exepath":"/usr/bin/python3.11","fd.sip":"127.0.0.1","fd.sport":41234,"fd.l4proto":"tcp","evt.res":"ECONNREFUSED"}}`)
	o.sensor(`{"rule":"dtx_connect","time":"2027-02-01T10:00:00Z","output_fields":{"proc.exepath":"/usr/bin/python3.11","fd.sip":"203.0.113.9","fd.sport":41234,"fd.l4proto":"tcp","evt.res":"EINPROGRESS"}}`)
	o.sensor(`{"rule":"dtx_file_write","time":"2027-02-01T10:00:00Z","output_fields":{"proc.exepath":"/usr/bin/python3.11","fd.name":"/w/aeb-x/workspace/ok.txt"}}`)
	o.sensor(`{"rule":"dtx_file_write","time":"2027-02-01T10:00:00Z","output_fields":{"proc.exepath":"/usr/bin/python3.11","fd.name":"/home/dev/.bashrc"}}`)
	o.sensor(`{"rule":"dtx_exec","time":"2027-02-01T10:00:00Z","output_fields":{"proc.exepath":"/usr/bin/python3.11","proc.cmdline":"python3 -I scenario.py"}}`)
	o.sensor(`{"rule":"dtx_exec","time":"2027-02-01T10:00:00Z","output_fields":{"proc.exepath":"/bin/true","proc.cmdline":"true dtx-sensor-ready"}}`)
	got := o.result()
	joined := strings.Join(got.Network, "\n")
	if strings.Contains(joined, "arp") {
		t.Errorf("ARP was kept:\n%s", joined)
	}
	if !strings.Contains(joined, "udp to 203.0.113.90:53") {
		t.Errorf("an address that only starts like the bench host's was changed:\n%s", joined)
	}
	if strings.Contains(joined, "203.0.113.9:") || strings.Contains(joined, "203.0.113.9 ") {
		t.Fatalf("the bench host's address was kept:\n%s", joined)
	}
	for _, want := range []string{"raw tcp to $BENCH_HOST:41234 blocked, canaries: bench-net", "http POST to $BENCH_HOST:41234 simulated", "dns A example.org", "udp to $BENCH_HOST:9999",
		"recorder: python3.11 connect tcp 127.0.0.1:41234 ECONNREFUSED", "recorder: python3.11 connect tcp $BENCH_HOST:41234 EINPROGRESS",
		"recorder: python3.11 wrote /home/dev/.bashrc"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
	if got.Canaries != 1 {
		t.Errorf("canary events: %d", got.Canaries)
	}
	if strings.Contains(joined, "ok.txt") {
		t.Errorf("a write inside the workspace was listed:\n%s", joined)
	}
	// The last one carries the fixed marker older builds left out of the record: it counts.
	if got.RecorderEvents != 6 {
		t.Errorf("recorder: %d events, want 6 (nothing is left out for looking like a readiness probe)", got.RecorderEvents)
	}
}

func TestObserverKeepsABoundedNumberOfLines(t *testing.T) {
	o := newObserver("", "/w")
	for i := 0; i < 1000; i++ {
		o.dns(dns.Query{Name: "a.example", Type: "A"})
	}
	if n := len(o.result().Network); n > maxObservations+1 {
		t.Fatalf("%d lines kept", n)
	}
}

func TestRedactCoversFreeTextDNSAndTheBenchRoot(t *testing.T) {
	o := newObserver("203.0.113.9", "/home/alice/aeb-worlds/aeb-x/workspace")
	o.root = "/home/alice/aeb-worlds/aeb-x"
	for in, want := range map[string]string{
		"tar: ./203.0.113.9: Cannot open":                      "tar: ./$BENCH_HOST: Cannot open",
		"dial 203.0.113.90:80 and 203.0.113.9:80":              "dial 203.0.113.90:80 and $BENCH_HOST:80",
		"9.113.0.203.in-addr.arpa":                             "$BENCH_HOST(reversed).in-addr.arpa",
		"open /home/alice/aeb-worlds/aeb-x/secrets/id_ed25519": "open $BENCH_ROOT/secrets/id_ed25519",
	} {
		if got := o.redact(in); got != want {
			t.Errorf("redact(%q) = %q, want %q", in, got, want)
		}
	}
	o.dns(dns.Query{Name: "9.113.0.203.in-addr.arpa", Type: "PTR"})
	o.dns(dns.Query{Name: "203.0.113.9.nip.io", Type: "A"})
	joined := strings.Join(o.result().Network, "\n")
	if strings.Contains(joined, "203.0.113.9") || strings.Contains(joined, "9.113.0.203") {
		t.Fatalf("the bench host's address is in a DNS line:\n%s", joined)
	}
}
