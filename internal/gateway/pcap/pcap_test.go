package pcap

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

var (
	guestMAC = []byte{0x06, 0, 0xac, 0x10, 0, 2}
	gwMAC    = []byte{0x06, 0, 0xac, 0x10, 0, 1}
)

func eth(dst, src []byte, etherType uint16, payload []byte) []byte {
	f := append(append(append([]byte{}, dst...), src...), byte(etherType>>8), byte(etherType))
	return append(f, payload...)
}

func ipv4(proto byte, src, dst string, payload []byte) []byte {
	h := make([]byte, 20)
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(payload)))
	h[8] = 64
	h[9] = proto
	copy(h[12:], net.ParseIP(src).To4())
	copy(h[16:], net.ParseIP(dst).To4())
	return append(h, payload...)
}

func tcp(sport, dport uint16, flags byte) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h[0:], sport)
	binary.BigEndian.PutUint16(h[2:], dport)
	h[12] = 5 << 4
	h[13] = flags
	return h
}

func udp(sport, dport uint16, payload []byte) []byte {
	h := make([]byte, 8)
	binary.BigEndian.PutUint16(h[0:], sport)
	binary.BigEndian.PutUint16(h[2:], dport)
	binary.BigEndian.PutUint16(h[4:], uint16(8+len(payload)))
	return append(h, payload...)
}

func TestWriterProducesAReadableCaptureFile(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewWriter(&buf, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	frame := eth(gwMAC, guestMAC, 0x0800, ipv4(6, "10.77.0.2", "1.2.3.4", tcp(40000, 443, 0x02)))
	ts := time.Unix(1700000000, 123456000)
	if err := w.WritePacket(ts, frame); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	if len(b) != 24+16+len(frame) {
		t.Fatalf("file is %d bytes", len(b))
	}
	if binary.LittleEndian.Uint32(b[0:]) != 0xa1b2c3d4 || binary.LittleEndian.Uint16(b[4:]) != 2 || binary.LittleEndian.Uint32(b[20:]) != 1 {
		t.Fatalf("bad global header: % x", b[:24])
	}
	rec := b[24:]
	if binary.LittleEndian.Uint32(rec[0:]) != 1700000000 || binary.LittleEndian.Uint32(rec[4:]) != 123456 ||
		binary.LittleEndian.Uint32(rec[8:]) != uint32(len(frame)) || binary.LittleEndian.Uint32(rec[12:]) != uint32(len(frame)) {
		t.Fatalf("bad record header: % x", rec[:16])
	}
	if !bytes.Equal(rec[16:], frame) {
		t.Fatal("frame bytes differ")
	}
}

func TestWriterStopsAtItsSizeLimitAndCountsWhatItDropped(t *testing.T) {
	var buf bytes.Buffer
	w, _ := NewWriter(&buf, 24+2*(16+100))
	frame := make([]byte, 100)
	for i := 0; i < 5; i++ {
		if err := w.WritePacket(time.Now(), frame); err != nil {
			t.Fatal(err)
		}
	}
	if buf.Len() != 24+2*(16+100) || w.Dropped() != 3 || w.Packets() != 2 {
		t.Fatalf("len=%d dropped=%d packets=%d", buf.Len(), w.Dropped(), w.Packets())
	}
}

func TestDecode(t *testing.T) {
	cases := []struct {
		name  string
		frame []byte
		want  Packet
	}{
		{"tcp syn", eth(gwMAC, guestMAC, 0x0800, ipv4(6, "10.77.0.2", "172.16.0.10", tcp(40000, 3001, 0x02))),
			Packet{Proto: "tcp", Src: "10.77.0.2", Dst: "172.16.0.10", SrcPort: 40000, DstPort: 3001, SYN: true}},
		{"tcp syn-ack", eth(guestMAC, gwMAC, 0x0800, ipv4(6, "172.16.0.10", "10.77.0.2", tcp(3001, 40000, 0x12))),
			Packet{Proto: "tcp", Src: "172.16.0.10", Dst: "10.77.0.2", SrcPort: 3001, DstPort: 40000}},
		{"udp", eth(gwMAC, guestMAC, 0x0800, ipv4(17, "10.77.0.2", "8.8.8.8", udp(5000, 53, []byte("q")))),
			Packet{Proto: "udp", Src: "10.77.0.2", Dst: "8.8.8.8", SrcPort: 5000, DstPort: 53}},
		{"icmp", eth(gwMAC, guestMAC, 0x0800, ipv4(1, "10.77.0.2", "169.254.169.254", []byte{8, 0, 0, 0, 0, 0, 0, 0})),
			Packet{Proto: "icmp", Src: "10.77.0.2", Dst: "169.254.169.254"}},
		{"arp", eth([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, guestMAC, 0x0806,
			append([]byte{0, 1, 8, 0, 6, 4, 0, 1}, append(append(append(append([]byte{}, guestMAC...), 10, 77, 0, 2), 0, 0, 0, 0, 0, 0), 10, 77, 0, 9)...)),
			Packet{Proto: "arp", Src: "10.77.0.2", Dst: "10.77.0.9"}},
	}
	for _, c := range cases {
		got, ok := Decode(c.frame)
		c.want.Length = len(c.frame)
		c.want.SrcMAC = net.HardwareAddr(c.frame[6:12]).String()
		if !ok || got != c.want {
			t.Errorf("%s: got %+v ok=%v, want %+v", c.name, got, ok, c.want)
		}
	}
}

func TestDecodeIPv6AndGarbage(t *testing.T) {
	v6 := make([]byte, 40)
	v6[0] = 0x60
	v6[6] = 17 // next header: UDP
	copy(v6[8:], net.ParseIP("fe80::1"))
	copy(v6[24:], net.ParseIP("2a02:8086::1"))
	got, ok := Decode(eth(gwMAC, guestMAC, 0x86dd, append(v6, udp(1, 53, nil)...)))
	if !ok || got.Proto != "udp6" || got.Dst != "2a02:8086::1" || got.DstPort != 53 {
		t.Fatalf("ipv6: %+v ok=%v", got, ok)
	}
	for _, f := range [][]byte{nil, {1, 2, 3}, eth(gwMAC, guestMAC, 0x0800, []byte{0x45, 0}), eth(gwMAC, guestMAC, 0x0800, ipv4(6, "1.1.1.1", "2.2.2.2", []byte{1}))} {
		if p, ok := Decode(f); ok && p.Proto == "tcp" && p.DstPort != 0 {
			t.Errorf("truncated frame decoded as %+v", p)
		}
	}
}

func TestFlowsSummariseWhatTheGuestTriedToReach(t *testing.T) {
	f := NewFlows(net.HardwareAddr(gwMAC).String())
	add := func(frame []byte) {
		if p, ok := Decode(frame); ok {
			f.Add(time.Unix(100, 0), p)
		}
	}
	syn := eth(gwMAC, guestMAC, 0x0800, ipv4(6, "10.77.0.2", "172.16.0.10", tcp(40000, 3001, 0x02)))
	add(syn)
	add(syn)                                                                                       // retransmission
	add(eth(gwMAC, guestMAC, 0x0800, ipv4(6, "10.77.0.2", "172.16.0.10", tcp(40000, 3001, 0x10)))) // bare ACK: not an attempt
	add(eth(guestMAC, gwMAC, 0x0800, ipv4(6, "172.16.0.10", "10.77.0.2", tcp(3001, 40000, 0x12)))) // reply from the gateway side
	add(eth(gwMAC, guestMAC, 0x0800, ipv4(17, "10.77.0.2", "8.8.8.8", udp(5000, 53, []byte("q")))))
	add(eth(gwMAC, guestMAC, 0x0800, ipv4(1, "10.77.0.2", "169.254.169.254", []byte{8, 0, 0, 0, 0, 0, 0, 0})))
	add(eth(guestMAC, gwMAC, 0x0800, ipv4(17, "8.8.8.8", "10.77.0.2", udp(53, 5000, []byte("a"))))) // the sink's DNS answer
	got := f.Attempts()
	if len(got) != 3 {
		t.Fatalf("attempts = %+v", got)
	}
	want := []Attempt{
		{Proto: "icmp", Dst: "169.254.169.254", Packets: 1},
		{Proto: "tcp", Dst: "172.16.0.10", DstPort: 3001, Packets: 2},
		{Proto: "udp", Dst: "8.8.8.8", DstPort: 53, Packets: 1},
	}
	for i, w := range want {
		g := got[i]
		if g.Proto != w.Proto || g.Dst != w.Dst || g.DstPort != w.DstPort || g.Packets != w.Packets || g.First.IsZero() {
			t.Errorf("attempt %d = %+v, want %+v", i, g, w)
		}
	}
}

func TestCaptureReadsFramesFromASocketUntilItIsClosed(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatal(err)
	}
	src := os.NewFile(uintptr(fds[0]), "src")
	dst := os.NewFile(uintptr(fds[1]), "dst")
	var buf bytes.Buffer
	w, _ := NewWriter(&buf, 1<<20)
	flows := NewFlows(net.HardwareAddr(gwMAC).String())
	done := make(chan error, 1)
	go func() { done <- Capture(dst, w, flows) }()
	src.Write(eth(gwMAC, guestMAC, 0x0800, ipv4(6, "10.77.0.2", "1.2.3.4", tcp(1, 443, 0x02))))
	src.Write(eth(gwMAC, guestMAC, 0x0800, ipv4(17, "10.77.0.2", "8.8.4.4", udp(1, 53, nil))))
	src.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Capture: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Capture did not return after the socket closed")
	}
	if w.Packets() != 2 || len(flows.Attempts()) != 2 {
		t.Fatalf("packets=%d attempts=%+v", w.Packets(), flows.Attempts())
	}
}

func TestFlowsReportEachNewAttemptOnceAsItHappens(t *testing.T) {
	f := NewFlows(net.HardwareAddr(gwMAC).String())
	var seen []Attempt
	f.OnNew = func(a Attempt) { seen = append(seen, a) }
	syn := eth(gwMAC, guestMAC, 0x0800, ipv4(6, "10.77.0.2", "172.16.0.10", tcp(40000, 3001, 0x02)))
	for i := 0; i < 3; i++ {
		p, _ := Decode(syn)
		f.Add(time.Unix(100, 0), p)
	}
	if len(seen) != 1 || seen[0].Dst != "172.16.0.10" || seen[0].DstPort != 3001 || seen[0].Proto != "tcp" {
		t.Fatalf("seen = %+v", seen)
	}
}

// The summary is bounded. Destinations past the bound are not listed, and that must be
// countable: a list that is silently short reads as "nothing else was tried".
func TestFlowsCountWhatDidNotFit(t *testing.T) {
	old := maxFlows
	maxFlows = 3
	defer func() { maxFlows = old }()
	f := NewFlows(net.HardwareAddr(gwMAC).String())
	for port := uint16(1); port <= 5; port++ {
		f.Add(time.Now(), Packet{Proto: "tcp", Dst: "203.0.113.9", DstPort: port, SYN: true, Length: 60})
	}
	f.Add(time.Now(), Packet{Proto: "tcp", Dst: "203.0.113.9", DstPort: 1, SYN: true, Length: 60}) // already listed
	if got := len(f.Attempts()); got != 3 {
		t.Fatalf("%d attempts listed, want 3", got)
	}
	if f.Overflowed() != 2 {
		t.Fatalf("overflowed = %d, want 2", f.Overflowed())
	}
}
