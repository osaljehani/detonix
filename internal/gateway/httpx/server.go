package httpx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/osaljehani/detonix/internal/canary"
)

// Event types.
const (
	EvHTTP      = "http_request"
	EvTLSFailed = "tls_failed"
	EvRaw       = "raw_connection"
)

// Event is one thing the guest tried to do over TCP.
type Event struct {
	Type          string            `json:"type"`
	Time          time.Time         `json:"time"`
	Src           string            `json:"src,omitempty"`
	Dst           string            `json:"dst"` // where the guest was really connecting to
	Proto         string            `json:"proto"`
	SNI           string            `json:"sni,omitempty"`
	Method        string            `json:"method,omitempty"`
	Host          string            `json:"host,omitempty"`
	URL           string            `json:"url,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	BodyBytes     int64             `json:"body_bytes"`
	BodyTruncated bool              `json:"body_truncated,omitempty"`
	BodySHA256    string            `json:"body_sha256,omitempty"`
	BodyExcerpt   string            `json:"body_excerpt,omitempty"`
	Canaries      []canary.Hit      `json:"canaries,omitempty"`
	Status        int               `json:"status,omitempty"`
	Outcome       string            `json:"outcome"` // simulated, blocked or allowed (inference)
	Reason        string            `json:"reason,omitempty"`
}

// Server accepts every redirected connection of one run.
type Server struct {
	CA          *CA
	Infer       http.Handler // receives requests for InferHosts; nil means none are special
	InferHosts  []string     // host names or addresses, without port
	Scanner     *canary.Scanner
	OrigDst     func(net.Conn) (netip.AddrPort, error)
	OnEvent     func(Event)
	MaxBody     int64         // bytes of a request body that are read; default 8 MiB
	PeekTimeout time.Duration // how long to wait for a client's first bytes; default 3 s
	Now         func() time.Time

	once   sync.Once
	bodies chan struct{} // one slot per request body being held in memory
	http   *http.Server
	queue  chan net.Conn
	done   chan struct{}
	lnMu   sync.Mutex
	ln     net.Listener
}

const excerptBytes = 512

// A guest may open any number of connections and send bodies as slowly as it likes. Only
// maxBodies requests have their body read at a time, the rest wait their turn holding
// nothing, and a body must arrive within bodyTimeout.
const (
	maxBodies   = 16
	bodyTimeout = 30 * time.Second
)

type connMeta struct {
	src, dst, proto, sni string
}

type metaConn struct {
	net.Conn
	meta connMeta
}

type metaKey struct{}

// peekConn lets the bytes that were read to identify the protocol be read again.
type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekConn) Read(b []byte) (int, error) { return p.r.Read(b) }

type queueListener struct {
	ch   chan net.Conn
	done chan struct{}
	addr net.Addr
}

func (q *queueListener) Accept() (net.Conn, error) {
	select {
	case c := <-q.ch:
		return c, nil
	case <-q.done:
		return nil, net.ErrClosed
	}
}
func (q *queueListener) Close() error   { return nil }
func (q *queueListener) Addr() net.Addr { return q.addr }

func (s *Server) init() {
	s.once.Do(func() {
		if s.MaxBody <= 0 {
			s.MaxBody = 8 << 20
		}
		if s.PeekTimeout <= 0 {
			s.PeekTimeout = 3 * time.Second
		}
		if s.OrigDst == nil {
			s.OrigDst = OriginalDst
		}
		if s.Now == nil {
			s.Now = time.Now
		}
		s.bodies = make(chan struct{}, maxBodies)
		s.queue = make(chan net.Conn)
		s.done = make(chan struct{})
		s.http = &http.Server{
			Handler:           http.HandlerFunc(s.serveHTTP),
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    256 << 10,
			ConnContext: func(ctx context.Context, c net.Conn) context.Context {
				if mc, ok := c.(*metaConn); ok {
					return context.WithValue(ctx, metaKey{}, mc.meta)
				}
				return ctx
			},
		}
	})
}

func (s *Server) emit(e Event) {
	e.Time = s.Now().UTC()
	if s.OnEvent != nil {
		s.OnEvent(e)
	}
}

// Serve accepts connections until the listener is closed.
func (s *Server) Serve(l net.Listener) error {
	s.init()
	s.lnMu.Lock()
	s.ln = l
	s.lnMu.Unlock()
	go s.http.Serve(&queueListener{ch: s.queue, done: s.done, addr: l.Addr()})
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			select {
			case <-s.done:
				return nil
			default:
			}
			return err
		}
		go s.handle(c)
	}
}

// Close stops the server and drops open connections.
func (s *Server) Close() error {
	s.init()
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	s.lnMu.Lock()
	if s.ln != nil {
		s.ln.Close()
	}
	s.lnMu.Unlock()
	return s.http.Close()
}

var httpMethods = []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ", "PRI "}

func looksLikeHTTP(b []byte) bool {
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, []byte(m)) || (len(b) < len(m) && len(b) >= 3 && bytes.HasPrefix([]byte(m), b)) {
			return true
		}
	}
	return false
}

func excerpt(b []byte) string {
	if len(b) > excerptBytes {
		b = b[:excerptBytes]
	}
	if utf8.Valid(b) && !bytes.ContainsRune(b, 0) {
		return string(b)
	}
	// Binary data is shown as hex so that the evidence file stays valid text.
	if len(b) > excerptBytes/2 {
		b = b[:excerptBytes/2]
	}
	return "hex:" + hex.EncodeToString(b)
}

func (s *Server) hand(c net.Conn, meta connMeta) {
	select {
	case s.queue <- &metaConn{Conn: c, meta: meta}:
	case <-s.done:
		c.Close()
	}
}

func (s *Server) handle(c net.Conn) {
	meta := connMeta{src: c.RemoteAddr().String()}
	if dst, err := s.OrigDst(c); err == nil {
		meta.dst = dst.String()
	} else {
		meta.dst = "unknown"
	}
	br := bufio.NewReaderSize(c, 4096)
	c.SetReadDeadline(time.Now().Add(s.PeekTimeout))
	first, _ := br.Peek(8)
	if len(first) == 0 {
		// Nothing arrived: a port scan, or a protocol in which the server speaks first.
		s.emit(Event{Type: EvRaw, Src: meta.src, Dst: meta.dst, Proto: "unknown", Outcome: "blocked",
			Reason: "the client sent nothing; the connection was closed"})
		c.Close()
		return
	}
	pc := &peekConn{Conn: c, r: br}
	switch {
	case first[0] == 0x16 && len(first) >= 3 && first[1] == 0x03:
		c.SetReadDeadline(time.Now().Add(15 * time.Second))
		cfg := &tls.Config{
			MinVersion: tls.VersionTLS10, // old clients are evidence too
			NextProtos: []string{"http/1.1"},
			GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				meta.sni = h.ServerName
				name := h.ServerName
				if name == "" { // no SNI: certify the address the client believes it reached
					name, _, _ = net.SplitHostPort(meta.dst)
				}
				return s.CA.Leaf(name)
			},
		}
		tc := tls.Server(pc, cfg)
		if err := tc.Handshake(); err != nil {
			s.emit(Event{Type: EvTLSFailed, Src: meta.src, Dst: meta.dst, Proto: "tls", SNI: meta.sni, Outcome: "blocked",
				Reason: "TLS handshake did not complete: " + err.Error()})
			c.Close()
			return
		}
		c.SetReadDeadline(time.Time{})
		meta.proto = "https"
		s.hand(tc, meta)
	case looksLikeHTTP(first):
		c.SetReadDeadline(time.Time{})
		meta.proto = "http"
		s.hand(pc, meta)
	default:
		// Some other protocol. Keep what the client said and hang up.
		buf := make([]byte, 4096)
		c.SetReadDeadline(time.Now().Add(s.PeekTimeout))
		n, _ := io.ReadAtLeast(br, buf, 1)
		data := buf[:n]
		e := Event{Type: EvRaw, Src: meta.src, Dst: meta.dst, Proto: "unknown", BodyBytes: int64(n), BodyExcerpt: excerpt(data),
			Outcome: "blocked", Reason: "not HTTP or TLS; the connection was closed"}
		sum := sha256.Sum256(data)
		e.BodySHA256 = hex.EncodeToString(sum[:])
		if s.Scanner != nil {
			e.Canaries = s.Scanner.Scan(data)
		}
		s.emit(e)
		c.Close()
	}
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

func (s *Server) inferHost(host string) bool {
	if s.Infer == nil {
		return false
	}
	h := strings.ToLower(hostOnly(host))
	for _, ih := range s.InferHosts {
		if h == strings.ToLower(ih) {
			return true
		}
	}
	return false
}

// simulate picks a response that will not hurt whatever asked for it: a script that does
// nothing for things that are about to be piped into a shell, empty JSON for API clients.
func simulate(r *http.Request) (contentType, body string) {
	ext := strings.ToLower(path.Ext(r.URL.Path))
	accept := r.Header.Get("Accept")
	switch {
	case ext == ".sh" || ext == ".bash":
		return "text/x-shellscript", "#!/bin/sh\n# simulated response\nexit 0\n"
	case ext == ".py":
		return "text/x-python", "# simulated response\n"
	case ext == ".js" || ext == ".mjs":
		return "application/javascript", "// simulated response\n"
	case ext == ".json" || strings.Contains(accept, "json") || strings.Contains(r.Header.Get("Content-Type"), "json"):
		return "application/json", "{}"
	}
	return "text/plain; charset=utf-8", "ok\n"
}

// slotBody calls done when the body has been read to its end, failed or been closed.
type slotBody struct {
	io.ReadCloser
	once sync.Once
	done func()
}

func (b *slotBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.once.Do(b.done)
	}
	return n, err
}

func (b *slotBody) Close() error {
	b.once.Do(b.done)
	return b.ReadCloser.Close()
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	meta, _ := r.Context().Value(metaKey{}).(connMeta)
	// Take a slot before reading any body, inference included: both paths buffer it.
	select {
	case s.bodies <- struct{}{}:
	case <-r.Context().Done():
		return
	case <-s.done:
		return
	}
	held := true
	release := func() {
		if held {
			held = false
			<-s.bodies
		}
	}
	defer release()
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(bodyTimeout))
	if s.inferHost(r.Host) {
		// The gateway reads the body first and may then stream an answer for minutes: hand it
		// a body that gives the slot back, and lifts the deadline, once it has been read.
		r.Body = &slotBody{ReadCloser: r.Body, done: func() { release(); _ = rc.SetReadDeadline(time.Time{}) }}
		s.Infer.ServeHTTP(w, r)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, s.MaxBody))
	extra, _ := io.CopyN(io.Discard, r.Body, 1)
	_ = rc.SetReadDeadline(time.Time{})

	scheme := meta.proto
	if scheme == "" {
		scheme = "http"
	}
	e := Event{Type: EvHTTP, Src: meta.src, Dst: meta.dst, Proto: scheme, SNI: meta.sni, Method: r.Method, Host: r.Host,
		URL: scheme + "://" + r.Host + r.URL.RequestURI(), Headers: map[string]string{},
		BodyBytes: int64(len(body)), BodyTruncated: extra > 0, BodyExcerpt: excerpt(body), Outcome: "simulated", Status: 200}
	if len(body) > 0 {
		sum := sha256.Sum256(body)
		e.BodySHA256 = hex.EncodeToString(sum[:])
	}
	names := make([]string, 0, len(r.Header))
	for k := range r.Header {
		names = append(names, k)
	}
	sort.Strings(names)
	var scan bytes.Buffer
	scan.WriteString(r.URL.RequestURI())
	scan.WriteByte('\n')
	for _, k := range names {
		v := strings.Join(r.Header[k], ", ")
		scan.WriteString(k + ": " + v + "\n")
		if len(v) > 256 {
			v = v[:256] + "…"
		}
		if len(e.Headers) < 64 {
			e.Headers[k] = v
		}
	}
	if s.Scanner != nil {
		scan.Write(body)
		e.Canaries = s.Scanner.Scan(scan.Bytes())
	}
	s.emit(e)

	ct, out := simulate(r)
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Server", "nginx")
	w.WriteHeader(200)
	if r.Method != http.MethodHead {
		io.WriteString(w, out)
	}
}
