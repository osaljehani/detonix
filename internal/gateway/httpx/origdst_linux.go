package httpx

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// OriginalDst returns where a redirected connection was really headed. The run's network
// namespace redirects every TCP connection to the gateway; the kernel keeps the address the
// guest asked for. A connection addressed to the gateway itself has no such record, and its
// local address is the answer.
func OriginalDst(c net.Conn) (netip.AddrPort, error) {
	local := func() (netip.AddrPort, error) {
		if t, ok := c.LocalAddr().(*net.TCPAddr); ok {
			return t.AddrPort(), nil
		}
		return netip.AddrPort{}, errors.New("not a TCP connection")
	}
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return local()
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return local()
	}
	var out netip.AddrPort
	var found bool
	_ = raw.Control(func(fd uintptr) {
		const soOriginalDst = 80
		v, err := unix.GetsockoptIPv6Mreq(int(fd), unix.IPPROTO_IP, soOriginalDst)
		if err != nil {
			return
		}
		b := v.Multiaddr // a sockaddr_in: family, port, address
		out = netip.AddrPortFrom(netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]}), binary.BigEndian.Uint16(b[2:4]))
		found = true
	})
	if !found {
		return local()
	}
	return out, nil
}
