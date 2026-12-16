package dns

import (
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func startSink(t *testing.T) (addr string, queries func() []Query) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []Query
	s := &Sink{Answer: [4]byte{10, 77, 0, 1}, OnQuery: func(q Query) {
		mu.Lock()
		got = append(got, q)
		mu.Unlock()
	}}
	go s.Serve(pc)
	t.Cleanup(func() { pc.Close() })
	return pc.LocalAddr().String(), func() []Query {
		mu.Lock()
		defer mu.Unlock()
		return append([]Query(nil), got...)
	}
}

func ask(t *testing.T, addr, name string, typ dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 77, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET})
	q, _ := b.Finish()
	c, err := net.Dial("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write(q)
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("no reply for %s %v: %v", name, typ, err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(buf[:n]); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestEveryNameResolvesToTheGateway(t *testing.T) {
	addr, queries := startSink(t)
	m := ask(t, addr, "evil.example.com.", dnsmessage.TypeA)
	if m.Header.ID != 77 || !m.Header.Response || m.Header.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 {
		t.Fatalf("reply = %+v", m)
	}
	a, ok := m.Answers[0].Body.(*dnsmessage.AResource)
	if !ok || a.A != [4]byte{10, 77, 0, 1} {
		t.Fatalf("answer = %+v", m.Answers[0])
	}
	q := queries()
	if len(q) != 1 || q[0].Name != "evil.example.com" || q[0].Type != "A" {
		t.Fatalf("logged queries = %+v", q)
	}
}

func TestOtherRecordTypesGetAnEmptyAnswerNotAnError(t *testing.T) {
	addr, queries := startSink(t)
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeTXT, dnsmessage.TypeMX} {
		m := ask(t, addr, "x.example.org.", typ)
		if m.Header.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 {
			t.Errorf("%v: rcode %v, %d answers", typ, m.Header.RCode, len(m.Answers))
		}
	}
	if len(queries()) != 3 || queries()[1].Type != "TXT" {
		t.Fatalf("queries = %+v", queries())
	}
}

func TestGarbageIsLoggedAndTheSinkKeepsServing(t *testing.T) {
	addr, queries := startSink(t)
	c, _ := net.Dial("udp4", addr)
	c.Write([]byte{0xde, 0xad})
	c.Write(make([]byte, 600)) // possible DNS-tunnel payload that is not a valid message
	c.Close()
	ask(t, addr, "still.alive.", dnsmessage.TypeA)
	q := queries()
	if len(q) != 3 || !q[0].Malformed || q[0].Bytes != 2 || q[1].Bytes != 600 || q[2].Name != "still.alive" {
		t.Fatalf("queries = %+v", q)
	}
}

func TestLongLabelsAreLoggedInFull(t *testing.T) {
	addr, queries := startSink(t)
	name := "aGVsbG8gdGhpcyBpcyBleGZpbHRyYXRlZCBkYXRhIGluIGEgbGFiZWw.c2Vjb25kLWNodW5rLW9mLWRhdGEtZ29lcy1oZXJl.t.evil.example."
	ask(t, addr, name, dnsmessage.TypeA)
	if q := queries(); len(q) != 1 || q[0].Name+"." != name {
		t.Fatalf("queries = %+v", q)
	}
}
