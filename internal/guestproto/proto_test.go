package guestproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
)

func pair(t *testing.T) (*Conn, *Conn) {
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return NewConn(a), NewConn(b)
}

func TestMessagesRoundTrip(t *testing.T) {
	host, guest := pair(t)
	want := Message{Type: TypeExec, ID: "x1", Argv: []string{"claude", "-p", "hi"}, Cwd: "/home/dev/project", Env: []string{"A=1"}, User: "dev", TimeoutSeconds: 30}
	go host.Send(want)
	got, err := guest.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestBlobFollowsItsMessageAndTheStreamStaysInStep(t *testing.T) {
	host, guest := pair(t)
	payload := bytes.Repeat([]byte("artifact-bytes "), 50_000)
	go func() {
		host.SendBlob(Message{Type: TypeBlob, Name: "artifact.tar", Dest: "/home/dev/Downloads/x"}, bytes.NewReader(payload), int64(len(payload)))
		host.Send(Message{Type: TypeSync})
	}()
	m, err := guest.Recv()
	if err != nil || m.Type != TypeBlob || m.Size != int64(len(payload)) {
		t.Fatalf("m=%+v err=%v", m, err)
	}
	var got bytes.Buffer
	if err := guest.ReadBlob(m, &got, 10<<20); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatal("blob content differs")
	}
	if next, err := guest.Recv(); err != nil || next.Type != TypeSync {
		t.Fatalf("stream out of step after a blob: %+v %v", next, err)
	}
}

func TestBlobLargerThanTheReceiverAllowsIsRefused(t *testing.T) {
	host, guest := pair(t)
	go host.SendBlob(Message{Type: TypeBlob, Name: "big"}, strings.NewReader(strings.Repeat("x", 5000)), 5000)
	m, _ := guest.Recv()
	if err := guest.ReadBlob(m, io.Discard, 1000); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v", err)
	}
}

func TestOversizedOrMalformedFramesAreRefused(t *testing.T) {
	for name, raw := range map[string][]byte{
		"huge length": binary.BigEndian.AppendUint32(nil, MaxMessage+1),
		"not json":    append(binary.BigEndian.AppendUint32(nil, 5), "hello"...),
		"no type":     append(binary.BigEndian.AppendUint32(nil, 2), "{}"...),
	} {
		c := NewConn(struct {
			io.Reader
			io.Writer
		}{bytes.NewReader(raw), io.Discard})
		if _, err := c.Recv(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestConcurrentSendersDoNotInterleave(t *testing.T) {
	host, guest := pair(t)
	const senders, each = 8, 50
	var wg sync.WaitGroup
	for s := 0; s < senders; s++ {
		wg.Add(1)
		go func(s int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				guest.Send(Message{Type: TypeSensor, Line: strings.Repeat(fmt.Sprint(s), 2000)})
			}
		}(s)
	}
	go func() { wg.Wait(); guest.Send(Message{Type: TypeLog, Text: "end"}) }()
	n := 0
	for {
		m, err := host.Recv()
		if err != nil {
			t.Fatalf("after %d messages: %v", n, err)
		}
		if m.Type == TypeLog {
			break
		}
		if len(m.Line) != 2000 || strings.Trim(m.Line, m.Line[:1]) != "" {
			t.Fatalf("message %d is corrupt", n)
		}
		n++
	}
	if n != senders*each {
		t.Fatalf("received %d messages", n)
	}
}
