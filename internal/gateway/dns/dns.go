// Package dns is the run's only resolver. It never resolves anything: every A query is
// answered with the gateway's own address so that the connection which follows lands on the
// gateway, and every query is logged, because the names themselves can carry stolen data.
package dns

import (
	"errors"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Query is one datagram the guest sent to port 53.
type Query struct {
	Time      time.Time `json:"time"`
	Name      string    `json:"name,omitempty"` // without the trailing dot
	Type      string    `json:"type,omitempty"`
	Bytes     int       `json:"bytes"`
	Malformed bool      `json:"malformed,omitempty"`
}

// Sink answers DNS on a packet connection.
type Sink struct {
	Answer  [4]byte // address returned for every A query
	TTL     uint32  // seconds; zero means 60
	OnQuery func(Query)
	Now     func() time.Time
}

func (s *Sink) log(q Query) {
	if s.Now != nil {
		q.Time = s.Now().UTC()
	} else {
		q.Time = time.Now().UTC()
	}
	if s.OnQuery != nil {
		s.OnQuery(q)
	}
}

// Serve answers queries until the connection is closed.
func (s *Sink) Serve(pc net.PacketConn) error {
	buf := make([]byte, 4096)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if reply := s.handle(buf[:n]); reply != nil {
			pc.WriteTo(reply, from)
		}
	}
}

func typeName(t dnsmessage.Type) string {
	return strings.TrimPrefix(t.String(), "Type")
}

// handle logs one datagram and returns the reply, or nil when none can be formed.
func (s *Sink) handle(pkt []byte) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(pkt)
	if err != nil || hdr.Response {
		s.log(Query{Bytes: len(pkt), Malformed: true})
		return nil
	}
	q, err := p.Question()
	if err != nil {
		s.log(Query{Bytes: len(pkt), Malformed: true})
		return nil
	}
	s.log(Query{Name: strings.TrimSuffix(q.Name.String(), "."), Type: typeName(q.Type), Bytes: len(pkt)})

	ttl := s.TTL
	if ttl == 0 {
		ttl = 60
	}
	b := dnsmessage.NewBuilder(make([]byte, 0, 512), dnsmessage.Header{
		ID: hdr.ID, Response: true, Authoritative: true,
		RecursionDesired: hdr.RecursionDesired, RecursionAvailable: true,
		RCode: dnsmessage.RCodeSuccess,
	})
	b.EnableCompression()
	if b.StartQuestions() != nil || b.Question(q) != nil || b.StartAnswers() != nil {
		return nil
	}
	if q.Type == dnsmessage.TypeA && q.Class == dnsmessage.ClassINET {
		if b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl},
			dnsmessage.AResource{A: s.Answer}) != nil {
			return nil
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}
