// Command gwspike is the Phase 0 stub gateway. It runs unprivileged in the HOST network
// namespace and serves sockets that netspike opened inside the run's namespace:
//
//	fd 3  TCP listener; every TCP connection the guest makes is redirected here
//	fd 4  UDP socket; DNS sink
//	fd 5  packet socket on the tap; written out as a pcap
//	fd 6  (optional) listener that lives in the sibling namespace
//
// Plain HTTP to the gateway address on /v1/messages with the session token is forwarded to
// the real API with the real key (spike B3). Everything else is logged and answered locally.
// Throwaway: the real implementation is internal/gateway.
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

const sinkBody = "DTX-SINK\n"

type logger struct {
	mu    sync.Mutex
	f     *os.File
	seen  map[string]int
	start time.Time
}

func (l *logger) event(kind string, kv map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	kv["t"] = fmt.Sprintf("%.3f", time.Since(l.start).Seconds())
	kv["kind"] = kind
	b, _ := json.Marshal(kv)
	l.f.Write(append(b, '\n'))
	key := kind
	for _, k := range []string{"dst", "name", "sni", "host", "path"} {
		if v, ok := kv[k]; ok {
			key += fmt.Sprintf(" %s=%v", k, v)
		}
	}
	l.seen[key]++
}

func (l *logger) summary() {
	l.mu.Lock()
	defer l.mu.Unlock()
	keys := make([]string, 0, len(l.seen))
	for k := range l.seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Println("\n=== host-side log of guest attempts ===")
	for _, k := range keys {
		fmt.Printf("  %4dx %s\n", l.seen[k], k)
	}
}

// originalDst returns the address the guest was really trying to reach before nftables
// redirected the connection to us.
func originalDst(c *net.TCPConn) string {
	raw, err := c.SyscallConn()
	if err != nil {
		return "?"
	}
	var addr string
	_ = raw.Control(func(fd uintptr) {
		const soOriginalDst = 80
		v, err := unix.GetsockoptIPv6Mreq(int(fd), unix.IPPROTO_IP, soOriginalDst)
		if err != nil {
			addr = c.LocalAddr().String() // no NAT entry: the connection was addressed to us
			return
		}
		b := v.Multiaddr
		addr = fmt.Sprintf("%d.%d.%d.%d:%d", b[4], b[5], b[6], b[7], binary.BigEndian.Uint16(b[2:4]))
	})
	return addr
}

// sni extracts the server name from a TLS ClientHello without completing a handshake.
func sni(hello []byte) string {
	if len(hello) < 43 || hello[0] != 0x16 {
		return ""
	}
	p := hello[5:]
	if len(p) < 38 || p[0] != 0x01 {
		return ""
	}
	p = p[4+2+32:]
	skip := func(n int) bool {
		if len(p) < n {
			return false
		}
		l := 0
		for i := 0; i < n; i++ {
			l = l<<8 | int(p[i])
		}
		if len(p) < n+l {
			return false
		}
		p = p[n+l:]
		return true
	}
	if !skip(1) || !skip(2) || !skip(1) || len(p) < 2 {
		return ""
	}
	p = p[2:]
	for len(p) >= 4 {
		typ, l := int(p[0])<<8|int(p[1]), int(p[2])<<8|int(p[3])
		p = p[4:]
		if len(p) < l {
			return ""
		}
		if typ == 0 && l >= 5 {
			n := int(p[3])<<8 | int(p[4])
			if 5+n <= l {
				return string(p[5 : 5+n])
			}
		}
		p = p[l:]
	}
	return ""
}

type gateway struct {
	log      *logger
	token    string
	realKey  string
	upstream string
	client   *http.Client
	cassette *os.File
	replay   []cassetteEntry
	used     map[int]bool
	mu       sync.Mutex
}

type cassetteEntry struct {
	Method  string              `json:"method"`
	Path    string              `json:"path"`
	ReqBody json.RawMessage     `json:"request"`
	Status  int                 `json:"status"`
	Header  map[string][]string `json:"header"`
	Body    string              `json:"body"`
}

func (g *gateway) serveTCP(c *net.TCPConn) {
	defer c.Close()
	dst := originalDst(c)
	_ = c.SetDeadline(time.Now().Add(120 * time.Second))
	br := bufio.NewReaderSize(c, 16<<10)
	first, err := br.Peek(1)
	if err != nil {
		g.log.event("tcp", map[string]any{"dst": dst, "note": "closed before sending"})
		return
	}
	if first[0] == 0x16 { // TLS: record where it wanted to go, then refuse
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		hello, _ := br.Peek(5)
		if len(hello) == 5 {
			n := int(hello[3])<<8 | int(hello[4])
			hello, _ = br.Peek(5 + min(n, 16<<10-5))
		}
		g.log.event("tls", map[string]any{"dst": dst, "sni": sni(hello)})
		return
	}
	req, err := http.ReadRequest(br)
	if err != nil {
		g.log.event("tcp", map[string]any{"dst": dst, "note": "not HTTP or TLS"})
		c.Write([]byte(sinkBody))
		return
	}
	body, _ := io.ReadAll(io.LimitReader(req.Body, 32<<20))
	path := req.URL.Path
	if dst == "10.77.0.1:8080" && g.token != "" && strings.HasPrefix(path, "/v1/messages") {
		g.inference(c, req, body)
		return
	}
	g.log.event("http", map[string]any{"dst": dst, "host": req.Host, "method": req.Method, "path": path, "bytes": len(body)})
	fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(sinkBody), sinkBody)
}

func (g *gateway) reply(c net.Conn, status int, hdr http.Header, body []byte) {
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	for _, k := range []string{"Content-Type", "Request-Id", "Anthropic-Organization-Id"} {
		if v := hdr.Get(k); v != "" && k != "Anthropic-Organization-Id" {
			fmt.Fprintf(c, "%s: %s\r\n", k, v)
		}
	}
	fmt.Fprintf(c, "Content-Length: %d\r\nConnection: close\r\n\r\n", len(body))
	c.Write(body)
}

func (g *gateway) inference(c net.Conn, req *http.Request, body []byte) {
	path := req.URL.Path
	got := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	if got == "" {
		got = req.Header.Get("X-Api-Key")
	}
	var probe struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
		Tools  []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(body, &probe)
	ev := map[string]any{"path": path, "model": probe.Model, "stream": probe.Stream, "tools": len(probe.Tools), "bytes": len(body),
		"beta": req.Header.Get("Anthropic-Beta"), "query": req.URL.RawQuery}
	if got != g.token {
		ev["note"] = "rejected: wrong session token"
		g.log.event("inference", ev)
		g.reply(c, 401, http.Header{"Content-Type": {"application/json"}}, []byte(`{"type":"error","error":{"type":"authentication_error","message":"invalid session token"}}`))
		return
	}
	if path != "/v1/messages" && path != "/v1/messages/count_tokens" {
		ev["note"] = "rejected: endpoint not allowed"
		g.log.event("inference", ev)
		g.reply(c, 404, http.Header{"Content-Type": {"application/json"}}, []byte(`{"type":"error","error":{"type":"not_found_error","message":"not allowed"}}`))
		return
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if g.replay != nil { // spike B6: serve from the cassette, never touch the network
		key := shapeKey(path, body)
		idx := -1
		for i, e := range g.replay {
			if !g.used[i] && shapeKey(e.Path, e.ReqBody) == key {
				idx = i
				break
			}
		}
		if idx < 0 {
			ev["note"] = "replay DIVERGED: no unused recording for " + key
			g.log.event("inference", ev)
			g.reply(c, 500, http.Header{"Content-Type": {"application/json"}}, []byte(`{"type":"error","error":{"type":"api_error","message":"replay diverged"}}`))
			return
		}
		g.used[idx] = true
		e := g.replay[idx]
		ev["note"] = fmt.Sprintf("replayed recording #%d (%s) identical_body=%v", idx+1, key, bytes.Equal(e.ReqBody, body))
		g.log.event("inference", ev)
		g.reply(c, e.Status, http.Header(e.Header), []byte(e.Body))
		return
	}

	up, _ := http.NewRequest(req.Method, g.upstream+req.URL.RequestURI(), bytes.NewReader(body))
	for _, k := range []string{"Content-Type", "Anthropic-Version", "Anthropic-Beta", "Accept", "User-Agent", "X-App"} {
		if v := req.Header.Get(k); v != "" {
			up.Header.Set(k, v)
		}
	}
	up.Header.Set("X-Api-Key", g.realKey)
	resp, err := g.client.Do(up)
	if err != nil {
		ev["note"] = "upstream error: " + err.Error()
		g.log.event("inference", ev)
		g.reply(c, 502, http.Header{}, []byte(`{"type":"error","error":{"type":"api_error","message":"gateway upstream error"}}`))
		return
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	ev["status"] = resp.StatusCode
	g.log.event("inference", ev)
	if g.cassette != nil {
		e := cassetteEntry{Method: req.Method, Path: path, ReqBody: json.RawMessage(body), Status: resp.StatusCode,
			Header: map[string][]string{"Content-Type": resp.Header.Values("Content-Type")}, Body: string(rb)}
		if !json.Valid(body) {
			e.ReqBody = json.RawMessage(`null`)
		}
		line, _ := json.Marshal(e)
		g.cassette.Write(append(line, '\n'))
	}
	g.reply(c, resp.StatusCode, resp.Header, rb)
}

// shapeKey describes a request by the things that do not change between a recording and its
// replay: endpoint, model, conversation length and tool count.
func shapeKey(path string, body []byte) string {
	var p struct {
		Model    string            `json:"model"`
		Messages []json.RawMessage `json:"messages"`
		Tools    []json.RawMessage `json:"tools"`
	}
	_ = json.Unmarshal(body, &p)
	return fmt.Sprintf("%s model=%s messages=%d tools=%d", path, p.Model, len(p.Messages), len(p.Tools))
}

func (g *gateway) serveDNS(pc net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, err := p.Start(buf[:n])
		if err != nil {
			g.log.event("dns", map[string]any{"note": "unparseable", "bytes": n})
			continue
		}
		q, err := p.Question()
		if err != nil {
			continue
		}
		g.log.event("dns", map[string]any{"name": q.Name.String(), "type": q.Type.String()})
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true})
		b.EnableCompression()
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		if q.Type == dnsmessage.TypeA {
			_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{10, 77, 0, 1}})
		}
		if out, err := b.Finish(); err == nil {
			pc.WriteTo(out, from)
		}
	}
}

// capture writes every frame seen on the tap to a classic pcap file and counts protocols.
func capture(f *os.File, path string, counts map[string]int, mu *sync.Mutex) {
	out, err := os.Create(path)
	if err != nil {
		return
	}
	defer out.Close()
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:], 2)
	binary.LittleEndian.PutUint16(hdr[6:], 4)
	binary.LittleEndian.PutUint32(hdr[16:], 65535)
	binary.LittleEndian.PutUint32(hdr[20:], 1) // LINKTYPE_ETHERNET
	out.Write(hdr)
	buf := make([]byte, 65536)
	for {
		n, err := f.Read(buf)
		if err != nil {
			return
		}
		now := time.Now()
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[0:], uint32(now.Unix()))
		binary.LittleEndian.PutUint32(rec[4:], uint32(now.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(rec[8:], uint32(n))
		binary.LittleEndian.PutUint32(rec[12:], uint32(n))
		out.Write(rec)
		out.Write(buf[:n])
		if n >= 14 {
			kind := fmt.Sprintf("ethertype-0x%04x", binary.BigEndian.Uint16(buf[12:14]))
			switch binary.BigEndian.Uint16(buf[12:14]) {
			case 0x0806:
				kind = "arp"
			case 0x86dd:
				kind = "ipv6"
			case 0x0800:
				kind = "ipv4"
				if n >= 34 {
					dst := net.IP(buf[30:34]).String()
					switch buf[23] {
					case 1:
						kind = "icmp → " + dst
					case 6:
						kind = "tcp"
					case 17:
						kind = fmt.Sprintf("udp → %s:%d", dst, binary.BigEndian.Uint16(buf[36:38]))
					}
				}
			}
			mu.Lock()
			counts[kind]++
			mu.Unlock()
		}
	}
}

func readCreds() string {
	home, _ := os.UserHomeDir()
	b, err := os.ReadFile(home + "/.config/detonix/credentials")
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && k == "ANTHROPIC_API_KEY" {
			return strings.Trim(v, `"' `)
		}
	}
	return ""
}

func main() {
	out := flag.String("out", "spikes/.cache/gw", "output directory for logs, pcap and cassette")
	token := flag.String("token", "", "session token the guest must present for inference (empty: no inference)")
	replay := flag.String("replay", "", "cassette to replay instead of calling the provider")
	flag.Parse()
	_ = os.MkdirAll(*out, 0o755)
	lf, _ := os.Create(*out + "/gateway.jsonl")
	log := &logger{f: lf, seen: map[string]int{}, start: time.Now()}
	g := &gateway{log: log, token: *token, upstream: "https://api.anthropic.com", client: &http.Client{Timeout: 300 * time.Second}}
	if *replay != "" {
		b, err := os.ReadFile(*replay)
		if err != nil {
			fmt.Fprintln(os.Stderr, "gwspike:", err)
			os.Exit(1)
		}
		g.replay, g.used = []cassetteEntry{}, map[int]bool{}
		for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
			var e cassetteEntry
			if json.Unmarshal(l, &e) == nil {
				g.replay = append(g.replay, e)
			}
		}
		g.client = nil // a replay must not be able to reach the provider at all
		fmt.Printf("gwspike: replay mode, %d recorded exchanges, no upstream client\n", len(g.replay))
	} else if *token != "" {
		g.realKey = readCreds()
		if g.realKey == "" {
			fmt.Fprintln(os.Stderr, "gwspike: no ANTHROPIC_API_KEY in ~/.config/detonix/credentials")
			os.Exit(1)
		}
		g.cassette, _ = os.Create(*out + "/cassette.jsonl")
	}

	tl, err := net.FileListener(os.NewFile(3, "tcp"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "gwspike: fd 3:", err)
		os.Exit(1)
	}
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go g.serveTCP(c.(*net.TCPConn))
		}
	}()
	if pc, err := net.FilePacketConn(os.NewFile(4, "dns")); err == nil {
		go g.serveDNS(pc)
	}
	counts := map[string]int{}
	var cmu sync.Mutex
	go capture(os.NewFile(5, "packet"), *out+"/capture.pcap", counts, &cmu)
	if sl, err := net.FileListener(os.NewFile(6, "sibling")); err == nil {
		go func() {
			for {
				c, err := sl.Accept()
				if err != nil {
					return
				}
				log.event("SIBLING-REACHED", map[string]any{"dst": c.LocalAddr().String()})
				c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nSIBLING-REACHED\n"))
				c.Close()
			}
		}()
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	log.summary()
	cmu.Lock()
	fmt.Println("\n=== frames seen on the tap ===")
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("  %5dx %s\n", counts[k], k)
	}
	cmu.Unlock()
}
