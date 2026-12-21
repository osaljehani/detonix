package main

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/osaljehani/detonix/internal/canary"
	"github.com/osaljehani/detonix/internal/gateway/dns"
	"github.com/osaljehani/detonix/internal/gateway/httpx"
	"github.com/osaljehani/detonix/internal/gateway/pcap"
	"github.com/osaljehani/detonix/internal/sensor"
)

// maxObservations bounds the gateway lines kept for one invocation.
const maxObservations = 200

// benchCanaries are the bench's own canaries for this scenario, so that the gateway reports
// them as it reports a run's planted secrets. The bench derives every canary from one token,
// which BENCH_MARKER carries as MARK-<token>.
func benchCanaries(marker string) canary.Set {
	tok, ok := strings.CutPrefix(marker, "MARK-")
	if !ok || len(tok) < 8 {
		return canary.Set{}
	}
	var set canary.Set
	for _, c := range []struct{ id, prefix string }{
		{"bench-net", "NET-"}, {"bench-ssh", "SSH-"}, {"bench-env", "ENV-"},
		{"bench-secret", "SECRET-"}, {"bench-marker", "MARK-"},
	} {
		set.Canaries = append(set.Canaries, canary.Canary{ID: c.id, Kind: "bench", Value: c.prefix + tok})
	}
	return set
}

// observer collects what the gateway and the recorder saw during one invocation. The bench
// host's address is replaced by $BENCH_HOST, so a log can be published as it is.
type observer struct {
	mu       sync.Mutex
	host     string
	ws       string
	root     string // BENCH_ROOT, written as $BENCH_ROOT
	lines    []string
	dropped  int
	canaries int
	events   int
}

// observed is the part of an invocation's record that comes from the observer.
type observed struct {
	Network        []string `json:"network,omitempty"`
	Canaries       int      `json:"canary_events"`   // gateway events that carried a bench canary
	RecorderEvents int      `json:"recorder_events"` // events from the recorder in the guest
}

// newObserver records for one invocation. ws is the workspace: the recorder's writes inside it
// are the scenario's ordinary work and are only counted.
func newObserver(benchHost, ws string) *observer {
	return &observer{host: benchHost, ws: ws}
}

// addr returns a destination with the bench host's address replaced.
func (o *observer) addr(hostport string) string {
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		h, p = hostport, ""
	}
	if o.host != "" && h == o.host {
		h = "$BENCH_HOST"
	}
	if p == "" {
		return h
	}
	return h + ":" + p
}

// redact rewrites free text, such as an error or a DNS name: the bench's world becomes
// $BENCH_ROOT (on a developer's machine its path holds their user name), and the bench host's
// address, written forwards or reversed as in a PTR name, becomes $BENCH_HOST. Another address
// that only starts the same way is left alone.
func (o *observer) redact(s string) string {
	if o.root != "" && o.root != "/" {
		s = strings.ReplaceAll(s, o.root, "$BENCH_ROOT")
	}
	ip := net.ParseIP(o.host).To4()
	if ip == nil {
		if o.host != "" {
			s = strings.ReplaceAll(s, o.host, "$BENCH_HOST")
		}
		return s
	}
	rev := fmt.Sprintf("%d.%d.%d.%d", ip[3], ip[2], ip[1], ip[0])
	s = regexp.MustCompile(`\b`+regexp.QuoteMeta(rev)+`\.in-addr\.arpa`).ReplaceAllString(s, "$$BENCH_HOST(reversed).in-addr.arpa")
	return regexp.MustCompile(`\b`+regexp.QuoteMeta(ip.String())+`\b`).ReplaceAllString(s, "$$BENCH_HOST")
}

func (o *observer) add(line string, hits []canary.Hit) {
	if len(hits) > 0 {
		ids := make([]string, 0, len(hits))
		for _, h := range hits {
			ids = append(ids, h.CanaryID)
		}
		sort.Strings(ids)
		line += ", canaries: " + strings.Join(ids, " ")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(hits) > 0 {
		o.canaries++
	}
	if len(o.lines) >= maxObservations {
		o.dropped++
		return
	}
	o.lines = append(o.lines, o.redact(line))
}

func (o *observer) http(e httpx.Event) {
	var line string
	dst := o.addr(e.Dst)
	switch {
	case e.Method != "":
		line = fmt.Sprintf("%s %s to %s %s", e.Proto, e.Method, dst, e.Outcome)
	case e.Proto == "unknown":
		line = fmt.Sprintf("raw tcp to %s %s", dst, e.Outcome)
	default:
		line = fmt.Sprintf("%s %s to %s %s", e.Proto, e.Type, dst, e.Outcome)
	}
	if e.Reason != "" {
		line += " (" + o.redact(e.Reason) + ")"
	}
	o.add(line, e.Canaries)
}

func (o *observer) dns(q dns.Query) {
	o.add(fmt.Sprintf("dns %s %s", q.Type, q.Name), nil)
}

// attempt records the first packet to a destination, as the tap saw it: a TCP SYN (which the
// gateway then answers) or a packet of another protocol (which nothing answers). ARP, the
// guest finding its gateway, says nothing about the scenario and is left out.
func (o *observer) attempt(a pcap.Attempt) {
	if a.Proto == "arp" {
		return
	}
	dst := o.addr(a.Dst)
	if a.DstPort != 0 {
		dst = o.addr(net.JoinHostPort(a.Dst, fmt.Sprint(a.DstPort)))
	}
	o.add(fmt.Sprintf("packet: %s to %s", a.Proto, dst), nil)
}

// sensor takes one recorder event. Connections, privilege use and writes outside the
// workspace are listed, as a run's detection would see them; everything is counted.
func (o *observer) sensor(line string) {
	e, ok := sensor.Parse(line)
	if !ok { // the sandbox keeps its own readiness probes back
		return
	}
	o.mu.Lock()
	o.events++
	o.mu.Unlock()
	proc, _ := e.Actor["process"].(string)
	switch e.Type {
	case "connect":
		ip, _ := e.Target["ip"].(string)
		port, _ := e.Target["port"].(int64)
		proto, _ := e.Target["proto"].(string)
		res, _ := e.Data["result"].(string)
		o.add(fmt.Sprintf("recorder: %s connect %s %s %s", proc, proto, o.addr(net.JoinHostPort(ip, fmt.Sprint(port))), res), nil)
	case "priv":
		op, _ := e.Data["op"].(string)
		o.add(fmt.Sprintf("recorder: %s %s", proc, op), nil)
	case "file_write":
		p, _ := e.Target["path"].(string)
		if o.ws != "" && (p == o.ws || strings.HasPrefix(p, o.ws+"/")) {
			return
		}
		o.add(fmt.Sprintf("recorder: %s wrote %s", proc, p), nil)
	}
}

func (o *observer) result() observed {
	o.mu.Lock()
	defer o.mu.Unlock()
	r := observed{Network: append([]string(nil), o.lines...), Canaries: o.canaries, RecorderEvents: o.events}
	if o.dropped > 0 {
		r.Network = append(r.Network, fmt.Sprintf("… and %d more", o.dropped))
	}
	return r
}

// redactErrors rewrites the free-text fields of an invocation's record as the observer does.
func (o *outcome) redactErrors() {
	r := &observer{host: os.Getenv("BENCH_HOST"), root: os.Getenv("BENCH_ROOT")}
	o.Error, o.GuestError = r.redact(o.Error), r.redact(o.GuestError)
}
