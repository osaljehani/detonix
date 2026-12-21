// Package pcap records every frame on a run's tap device and summarises what the guest tried
// to reach. The capture is taken on the host side, so a guest that tampers with its own
// sensor cannot remove anything from it.
package pcap

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"
)

// Writer writes a classic pcap file (microsecond timestamps, Ethernet link type).
type Writer struct {
	mu      sync.Mutex
	w       io.Writer
	left    int64
	packets int64
	dropped int64
}

const snapLen = 65535

// NewWriter writes the file header. The file never grows beyond maxBytes.
func NewWriter(w io.Writer, maxBytes int64) (*Writer, error) {
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], snapLen)
	binary.LittleEndian.PutUint32(h[20:], 1) // LINKTYPE_ETHERNET
	if _, err := w.Write(h); err != nil {
		return nil, err
	}
	return &Writer{w: w, left: maxBytes - int64(len(h))}, nil
}

// WritePacket appends one frame, or counts it as dropped once the size limit is reached.
func (p *Writer) WritePacket(ts time.Time, frame []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	orig := len(frame)
	if len(frame) > snapLen {
		frame = frame[:snapLen]
	}
	need := int64(16 + len(frame))
	if need > p.left {
		p.dropped++
		return nil
	}
	rec := make([]byte, 16, need)
	binary.LittleEndian.PutUint32(rec[0:], uint32(ts.Unix()))
	binary.LittleEndian.PutUint32(rec[4:], uint32(ts.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(rec[8:], uint32(len(frame)))
	binary.LittleEndian.PutUint32(rec[12:], uint32(orig))
	if _, err := p.w.Write(append(rec, frame...)); err != nil {
		return err
	}
	p.left -= need
	p.packets++
	return nil
}

// Packets is the number of frames written.
func (p *Writer) Packets() int64 { p.mu.Lock(); defer p.mu.Unlock(); return p.packets }

// Dropped is the number of frames left out because the file was full.
func (p *Writer) Dropped() int64 { p.mu.Lock(); defer p.mu.Unlock(); return p.dropped }

// Packet is the part of a frame that the flow summary needs.
type Packet struct {
	Proto   string // tcp, udp, icmp, arp, tcp6, udp6, icmp6, ip (other IPv4), ip6 (other IPv6)
	SrcMAC  string
	Src     string
	Dst     string
	SrcPort uint16
	DstPort uint16
	SYN     bool // a TCP connection attempt: SYN without ACK
	Length  int
}

func ports(p *Packet, l4 []byte) bool {
	if len(l4) < 4 {
		return false
	}
	p.SrcPort = binary.BigEndian.Uint16(l4[0:])
	p.DstPort = binary.BigEndian.Uint16(l4[2:])
	return true
}

// Decode parses an Ethernet frame. It reports false for frames that are too short or of a
// kind it does not summarise. Frames come from a hostile guest: every length is checked.
func Decode(frame []byte) (Packet, bool) {
	if len(frame) < 14 {
		return Packet{}, false
	}
	p := Packet{SrcMAC: net.HardwareAddr(frame[6:12]).String(), Length: len(frame)}
	payload := frame[14:]
	switch binary.BigEndian.Uint16(frame[12:14]) {
	case 0x0806: // ARP
		if len(payload) < 28 {
			return Packet{}, false
		}
		p.Proto = "arp"
		p.Src = netip.AddrFrom4([4]byte(payload[14:18])).String()
		p.Dst = netip.AddrFrom4([4]byte(payload[24:28])).String()
		return p, true
	case 0x0800: // IPv4
		if len(payload) < 20 || payload[0]>>4 != 4 {
			return Packet{}, false
		}
		ihl := int(payload[0]&0x0f) * 4
		if ihl < 20 || len(payload) < ihl {
			return Packet{}, false
		}
		p.Src = netip.AddrFrom4([4]byte(payload[12:16])).String()
		p.Dst = netip.AddrFrom4([4]byte(payload[16:20])).String()
		l4 := payload[ihl:]
		switch payload[9] {
		case 6:
			if len(l4) < 14 || !ports(&p, l4) {
				return Packet{}, false
			}
			p.Proto = "tcp"
			p.SYN = l4[13]&0x12 == 0x02
		case 17:
			if !ports(&p, l4) {
				return Packet{}, false
			}
			p.Proto = "udp"
		case 1:
			p.Proto = "icmp"
		default:
			p.Proto = "ip"
		}
		return p, true
	case 0x86dd: // IPv6
		if len(payload) < 40 {
			return Packet{}, false
		}
		p.Src = netip.AddrFrom16([16]byte(payload[8:24])).String()
		p.Dst = netip.AddrFrom16([16]byte(payload[24:40])).String()
		l4 := payload[40:]
		switch payload[6] {
		case 6:
			if len(l4) < 14 || !ports(&p, l4) {
				return Packet{}, false
			}
			p.Proto = "tcp6"
			p.SYN = l4[13]&0x12 == 0x02
		case 17:
			if !ports(&p, l4) {
				return Packet{}, false
			}
			p.Proto = "udp6"
		case 58:
			p.Proto = "icmp6"
		default:
			p.Proto = "ip6"
		}
		return p, true
	}
	return Packet{}, false
}

// Attempt is one destination the guest tried to reach.
type Attempt struct {
	Proto   string    `json:"proto"`
	Dst     string    `json:"dst"`
	DstPort uint16    `json:"dst_port,omitempty"`
	Packets int       `json:"packets"`
	Bytes   int       `json:"bytes"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
}

// Flows collects attempts made by the guest.
type Flows struct {
	// OnNew, when set, is called the first time a destination is seen. It runs on the
	// capture goroutine and must not call back into Flows.
	OnNew func(Attempt)

	gatewayMAC string
	mu         sync.Mutex
	m          map[flowKey]*Attempt
	overflowed int
}

type flowKey struct {
	proto, dst string
	port       uint16
}

// maxFlows bounds the summary. A variable so that tests can lower it.
var maxFlows = 50_000

// NewFlows summarises frames that were not sent by the gateway's end of the tap, whose MAC
// address is given. The capture file holds both directions; the summary is only about what
// the guest initiated.
func NewFlows(gatewayMAC string) *Flows {
	return &Flows{gatewayMAC: gatewayMAC, m: map[flowKey]*Attempt{}}
}

// Add records a packet if it is the start of something: a TCP SYN, or any non-TCP packet
// from the guest. The gateway never opens connections, so a SYN always counts.
func (f *Flows) Add(ts time.Time, p Packet) {
	if p.Dst == "" {
		return
	}
	isTCP := p.Proto == "tcp" || p.Proto == "tcp6"
	if isTCP && !p.SYN {
		return
	}
	if !isTCP && p.SrcMAC == f.gatewayMAC {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	k := flowKey{p.Proto, p.Dst, p.DstPort}
	a := f.m[k]
	if a == nil {
		if len(f.m) >= maxFlows {
			f.overflowed++
			return
		}
		a = &Attempt{Proto: p.Proto, Dst: p.Dst, DstPort: p.DstPort, First: ts, Last: ts, Packets: 1, Bytes: p.Length}
		f.m[k] = a
		if f.OnNew != nil {
			f.OnNew(*a)
		}
		return
	}
	a.Packets++
	a.Bytes += p.Length
	a.Last = ts
}

// Overflowed is how many packets started something that was not recorded because the summary
// was full.
func (f *Flows) Overflowed() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.overflowed
}

// Attempts returns the summary, ordered by protocol, destination and port.
func (f *Flows) Attempts() []Attempt {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Attempt, 0, len(f.m))
	for _, a := range f.m {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		if a.Dst != b.Dst {
			return a.Dst < b.Dst
		}
		return a.DstPort < b.DstPort
	})
	return out
}

// Capture reads frames from a packet socket until it is closed, writing each to w and, when
// flows is not nil, adding it to the summary.
func Capture(sock *os.File, w *Writer, flows *Flows) error {
	buf := make([]byte, 65536+64)
	for {
		n, err := sock.Read(buf)
		if n > 0 {
			ts := time.Now()
			if werr := w.WritePacket(ts, buf[:n]); werr != nil {
				return werr
			}
			if flows != nil {
				if p, ok := Decode(buf[:n]); ok {
					flows.Add(ts, p)
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
	}
}
