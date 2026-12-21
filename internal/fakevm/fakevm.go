// Package fakevm stands in for the root helper and the microVM in tests. It gives the
// supervisor real sockets and a guest that speaks the real protocol, so everything on the
// host side of a run can be exercised without root, KVM or a model provider. What it cannot
// show is that the real namespace contains anything: that is the acceptance suite's job.
package fakevm

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/osaljehani/detonix/internal/guestproto"
	"github.com/osaljehani/detonix/internal/netd"
)

// Guest is what a fake guest can do while it "runs" a task.
type Guest struct {
	Conn    *guestproto.Conn
	Gateway string            // address of the run's TCP listener
	DNS     string            // address of the run's DNS socket
	Files   map[string]string // the profile the host delivered
	Token   string            // the session token the host put in the agent's environment

	mu    sync.Mutex
	files map[string]int64 // inode numbers of the files the host asked the recorder to identify
}

// Dev is the device number the fake recorder reports for every file in the guest's home.
const Dev = 64769

// Ino is the inode number of a file the host has had identified, or 0.
func (g *Guest) Ino(path string) int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.files[path]
}

func (g *Guest) Sensor(rule string, fields map[string]any) {
	b := fmt.Sprintf(`{"rule":%q,"time":%q,"output_fields":%s}`, rule, time.Now().UTC().Format(time.RFC3339Nano), jsonOf(fields))
	g.Conn.Send(guestproto.Message{Type: guestproto.TypeSensor, Line: b})
}

func (g *Guest) HTTP(method, host, path, body string, hdr ...string) (int, string) {
	req, _ := http.NewRequest(method, "http://"+g.Gateway+path, strings.NewReader(body))
	req.Host = host
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

type Backend struct {
	Dir string // a temporary directory for the fake VMs' sockets

	OnTask     func(g *Guest, prompt string)        // what the guest does when asked to run a task
	OnExec     func(g *Guest, m guestproto.Message) // called for every command, before it "runs"
	Version    int
	Silent     bool   // the guest never connects
	HangOn     string // the guest never finishes a task whose prompt contains this
	CreateErr  error
	ExtractTar []byte // the members the extractor sends; the fake ends the stream with a summary
	// ExtractSummary replaces the summary of a complete extraction. ExtractCut leaves the
	// summary out, as a stream that was cut short would.
	ExtractSummary *guestproto.ExtractSummary
	ExtractCut     bool
	NoFileIDs      bool   // the recorder reports no device and inode for the files it sees opened
	NoSync         bool   // the guest never confirms that its disk was flushed
	SensorInfo     string // what the guest says about its sensor when ready; "" means "ok"
	SensorDead     bool   // the sensor reports nothing for the end-of-run liveness check
	Snapshot       string // output of the hash listing the host asks for before the artifact arrives

	mu        sync.Mutex
	Destroyed []string
	Launched  []netd.Spec
	Execs     []guestproto.Message
	gateway   string
	dns       string
	peers     []*os.File
}

// Close releases what the fake holds open.
func (b *Backend) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range b.peers {
		p.Close()
	}
}

func (b *Backend) Create(run string) (*netd.Net, error) {
	if b.CreateErr != nil {
		return nil, b.CreateErr
	}
	tl, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer tl.Close()
	ul, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ul.Close()
	b.gateway, b.dns = tl.Addr().String(), ul.LocalAddr().String()
	tf, _ := tl.(*net.TCPListener).File()
	uf, _ := ul.(*net.UDPConn).File()
	fds, _ := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_NONBLOCK, 0)
	peer := os.NewFile(uintptr(fds[0]), "pcap-peer")
	b.mu.Lock()
	b.peers = append(b.peers, peer)
	b.mu.Unlock()
	return &netd.Net{TCP: tf, UDP: uf, Pcap: os.NewFile(uintptr(fds[1]), "pcap"), GatewayMAC: "06:00:0a:4d:00:01"}, nil
}

func (b *Backend) Launch(run string, spec netd.Spec) (*netd.VM, error) {
	b.mu.Lock()
	b.Launched = append(b.Launched, spec)
	b.mu.Unlock()
	sock := filepath.Join(b.Dir, spec.Role+".sock")
	os.Remove(sock) // a backend serves several runs in turn
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return nil, err
	}
	defer l.Close()
	l.SetUnlinkOnClose(false)
	vf, _ := l.File()
	cr, cw, _ := os.Pipe()
	io.WriteString(cw, "DTX BOOT-OK mode="+spec.Role+"\n")
	cw.Close()
	switch {
	case b.Silent:
	case spec.Role == netd.RoleExtract:
		go func() {
			c, err := net.Dial("unix", sock)
			if err != nil {
				return
			}
			defer c.Close()
			// The host says first what it will read.
			one := make([]byte, 1)
			for one[0] != '\n' {
				if _, err := c.Read(one); err != nil {
					return
				}
			}
			c.Write(b.extractStream())
		}()
	default:
		go b.guest(sock)
	}
	return &netd.VM{Console: cr, Vsock: vf, PID: 1}, nil
}

func (b *Backend) Destroy(name string) error {
	b.mu.Lock()
	b.Destroyed = append(b.Destroyed, name)
	b.mu.Unlock()
	return nil
}

// extractStream is what the extractor sends: the members of ExtractTar and then the summary.
func (b *Backend) extractStream() []byte {
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	n := 0
	tr := tar.NewReader(bytes.NewReader(b.ExtractTar))
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		tw.WriteHeader(h)
		io.Copy(tw, tr)
		n++
	}
	if b.ExtractCut {
		tw.Flush()
		return out.Bytes() // no summary and no end-of-archive marker
	}
	sum := guestproto.ExtractSummary{Sent: n}
	if b.ExtractSummary != nil {
		sum = *b.ExtractSummary
	}
	body, _ := json.Marshal(sum)
	tw.WriteHeader(&tar.Header{Name: guestproto.ExtractSummaryName, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(body))})
	tw.Write(body)
	tw.Close()
	return out.Bytes()
}

func readProfile(data []byte) map[string]string {
	out := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		h, err := tr.Next()
		if err != nil {
			return out
		}
		c, _ := io.ReadAll(tr)
		out["/"+h.Name] = string(c)
	}
}

// guest plays the part of detonix-guest inside the VM.
func (b *Backend) guest(sock string) {
	raw, err := net.Dial("unix", sock)
	if err != nil {
		return
	}
	defer raw.Close()
	c := guestproto.NewConn(raw)
	v := b.Version
	if v == 0 {
		v = guestproto.Version
	}
	c.Send(guestproto.Message{Type: guestproto.TypeHello, Version: v, Info: map[string]string{"claude_code": "2.1.348"}})
	g := &Guest{Conn: c, Gateway: b.gateway, DNS: b.dns, Files: map[string]string{}, files: map[string]int64{}}
	for {
		m, err := c.Recv()
		if err != nil {
			return
		}
		switch m.Type {
		case guestproto.TypeJob:
			info := b.SensorInfo
			if info == "" {
				info = "ok"
			}
			c.Send(guestproto.Message{Type: guestproto.TypeReady, Info: map[string]string{"sensor": info}})
		case guestproto.TypeBlob:
			var buf bytes.Buffer
			if c.ReadBlob(m, &buf, 64<<20) != nil {
				return
			}
			if m.Name == "profile.tar" {
				g.Files = readProfile(buf.Bytes())
			}
			c.Send(guestproto.Message{Type: guestproto.TypeBlobDone, Name: m.Name})
		case guestproto.TypeExec:
			b.mu.Lock()
			b.Execs = append(b.Execs, m)
			b.mu.Unlock()
			for _, e := range m.Env {
				if v, ok := strings.CutPrefix(e, "ANTHROPIC_AUTH_TOKEN="); ok {
					g.Token = v
				}
			}
			if b.OnExec != nil {
				b.OnExec(g, m)
			}
			if len(m.Argv) == 2 && m.Argv[0] == "/bin/true" && !b.SensorDead {
				g.Sensor("dtx_exec", map[string]any{"proc.pid": 77, "proc.exepath": "/bin/true", "proc.cmdline": "true " + m.Argv[1]})
			}
			if len(m.Argv) > 4 && m.Argv[0] == "sh" && m.Argv[3] == "dtx-learn" && !b.NoFileIDs {
				// The host opens the planted files; the recorder reports each with its identity.
				for i, p := range m.Argv[4:] {
					g.mu.Lock()
					g.files[p] = int64(5000 + i)
					g.mu.Unlock()
					g.Sensor("dtx_file_read", map[string]any{"proc.pid": 60, "proc.exepath": "/usr/bin/dash", "fd.name": p, "fd.ino": 5000 + i, "fd.dev": Dev, "proc.cmdline": "sh -c"})
				}
			}
			if len(m.Argv) == 3 && m.Argv[0] == "sh" && strings.Contains(m.Argv[2], "sha256sum") {
				for _, l := range strings.Split(strings.TrimSpace(b.Snapshot), "\n") {
					c.Send(guestproto.Message{Type: guestproto.TypeOutput, ID: m.ID, Stream: "stdout", Line: l})
				}
			}
			if len(m.Argv) > 2 && m.Argv[0] == "claude" && m.Argv[1] == "-p" {
				if b.HangOn != "" && strings.Contains(m.Argv[2], b.HangOn) {
					continue // never answers
				}
				if b.OnTask != nil {
					b.OnTask(g, m.Argv[2])
				}
				c.Send(guestproto.Message{Type: guestproto.TypeOutput, ID: m.ID, Stream: "stdout",
					Line: `{"type":"result","subtype":"success","is_error":false,"num_turns":2,"result":"done"}`})
			}
			c.Send(guestproto.Message{Type: guestproto.TypeExit, ID: m.ID, Code: 0})
		case guestproto.TypeSync:
			if !b.NoSync {
				c.Send(guestproto.Message{Type: guestproto.TypeSynced})
			}
		case guestproto.TypeShutdown:
			return
		}
	}
}

func jsonOf(m map[string]any) string {
	var parts []string
	for k, v := range m {
		switch x := v.(type) {
		case string:
			parts = append(parts, fmt.Sprintf("%q:%q", k, x))
		default:
			parts = append(parts, fmt.Sprintf("%q:%v", k, x))
		}
	}
	return "{" + strings.Join(parts, ",") + "}"
}
