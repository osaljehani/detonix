// Package guestproto is the language spoken between the host and the agent inside the guest
// over a vsock stream. The guest is a remote executor: the host decides every command, the
// guest runs it and streams back what happened. Both ends treat the other as untrusted for
// sizes: every message and blob is bounded by the receiver.
package guestproto

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// Vsock ports the guest dials on the host.
const (
	ControlPort = 5000 // the run conversation
	ExtractPort = 5001 // the extractor's tar stream
)

// Version of the protocol. The guest image and the host binary must agree.
const Version = 2

// MaxMessage is the largest JSON message either side accepts.
const MaxMessage = 4 << 20

// Message types. Host to guest: job, blob, exec, sync, shutdown. Guest to host: hello, ready,
// output, exit, sensor, synced, log.
const (
	TypeHello    = "hello"
	TypeJob      = "job"
	TypeReady    = "ready"
	TypeBlob     = "blob"
	TypeBlobDone = "blob_done"
	TypeExec     = "exec"
	TypeOutput   = "output"
	TypeExit     = "exit"
	TypeSensor   = "sensor"
	TypeSync     = "sync"
	TypeSynced   = "synced"
	TypeShutdown = "shutdown"
	TypeLog      = "log"
)

// ErrTooLarge means the other side announced more than this side accepts.
var ErrTooLarge = errors.New("guestproto: too large")

// Job is how the host configures the guest before anything runs.
type Job struct {
	RunID       string `json:"run_id"`
	Epoch       int64  `json:"epoch"`        // wall clock to set, seconds
	Hostname    string `json:"hostname"`     // part of the persona
	CACert      string `json:"ca_cert"`      // PEM; the run's interception authority
	Sensor      bool   `json:"sensor"`       // start the recorder
	FalcoConfig string `json:"falco_config"` // falco.yaml
	FalcoRules  string `json:"falco_rules"`  // the recording ruleset
	// Probe is the argument of the processes the guest starts to prove that recording has
	// begun. The host makes it up for each run: a fixed marker would let anything in the guest
	// hide a command from the recorder by carrying it.
	Probe string `json:"probe"`
}

// The extractor's stream. The host first writes one line of JSON, ExtractLimits; the guest
// answers with a tar whose last member, named ExtractSummaryName, holds an ExtractSummary.
// A stream without that member was cut short, whatever it looked like.
const ExtractSummaryName = ".dtx-extract-summary"

// ExtractLimits is what the host is prepared to read.
type ExtractLimits struct {
	MaxBytes   int64 `json:"max_bytes"`   // file content in total
	MaxEntries int   `json:"max_entries"` // members, the summary included
}

// DefaultExtractLimits is what the extractor keeps to when the host names no limits.
var DefaultExtractLimits = ExtractLimits{MaxBytes: 3 << 30, MaxEntries: 150_000}

// ExtractSummary is the extractor's account of what it did not send.
type ExtractSummary struct {
	Sent         int  `json:"sent"`          // members before this one
	Truncated    int  `json:"truncated"`     // files listed without content because the byte budget was spent
	Skipped      int  `json:"skipped"`       // entries that could not be read
	Sockets      int  `json:"sockets"`       // entries of a type a tar cannot hold; expected, and harmless
	StoppedEarly bool `json:"stopped_early"` // the entry budget was spent before the disk was walked
}

// Message is every message; which fields are set depends on Type.
type Message struct {
	Type string `json:"type"`

	// hello, ready
	Version int               `json:"version,omitempty"`
	Info    map[string]string `json:"info,omitempty"`

	Job *Job `json:"job,omitempty"`

	// blob: Size bytes follow the message on the stream. With Dest set the guest unpacks the
	// tar there and gives it to Owner; the guest answers with blob_done.
	Name  string `json:"name,omitempty"`
	Size  int64  `json:"size,omitempty"`
	Dest  string `json:"dest,omitempty"`
	Owner string `json:"owner,omitempty"`

	// exec, and the output and exit that answer it
	ID             string   `json:"id,omitempty"`
	Argv           []string `json:"argv,omitempty"`
	Cwd            string   `json:"cwd,omitempty"`
	Env            []string `json:"env,omitempty"`
	User           string   `json:"user,omitempty"` // "dev" or "root"
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	Stream         string   `json:"stream,omitempty"` // stdout or stderr
	Line           string   `json:"line,omitempty"`   // one line of output, or one sensor event
	Code           int      `json:"code,omitempty"`
	TimedOut       bool     `json:"timed_out,omitempty"`

	Error string `json:"error,omitempty"`
	Text  string `json:"text,omitempty"`
}

// Conn frames messages on a byte stream. Send is safe for concurrent use; Recv and ReadBlob
// belong to one reader.
type Conn struct {
	r  *bufio.Reader
	mu sync.Mutex
	w  io.Writer
}

// NewConn wraps a stream.
func NewConn(rw io.ReadWriter) *Conn {
	return &Conn{r: bufio.NewReaderSize(rw, 64<<10), w: rw}
}

func (c *Conn) write(m Message, body io.Reader, size int64) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) > MaxMessage {
		return ErrTooLarge
	}
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(b)), uint32(len(b)))
	frame = append(frame, b...)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.w.Write(frame); err != nil {
		return err
	}
	if body != nil {
		n, err := io.Copy(c.w, io.LimitReader(body, size))
		if err != nil {
			return err
		}
		if n != size {
			return fmt.Errorf("guestproto: blob %s is %d bytes, %d were announced", m.Name, n, size)
		}
	}
	return nil
}

// Send writes one message.
func (c *Conn) Send(m Message) error { return c.write(m, nil, 0) }

// SendBlob writes a blob message followed by exactly size bytes from r.
func (c *Conn) SendBlob(m Message, r io.Reader, size int64) error {
	m.Type, m.Size = TypeBlob, size
	return c.write(m, r, size)
}

// Recv reads one message. After a blob message the caller must call ReadBlob before Recv.
func (c *Conn) Recv() (Message, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
		return Message{}, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxMessage {
		return Message{}, fmt.Errorf("%w: message of %d bytes", ErrTooLarge, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.r, buf); err != nil {
		return Message{}, err
	}
	var m Message
	if err := json.Unmarshal(buf, &m); err != nil {
		return Message{}, fmt.Errorf("guestproto: bad message: %w", err)
	}
	if m.Type == "" {
		return Message{}, errors.New("guestproto: message without a type")
	}
	if m.Size < 0 {
		return Message{}, errors.New("guestproto: negative blob size")
	}
	return m, nil
}

// ReadBlob copies the bytes that follow a blob message to w. A blob over limit is refused
// before any of it is read; the stream is then unusable.
func (c *Conn) ReadBlob(m Message, w io.Writer, limit int64) error {
	if m.Size > limit {
		return fmt.Errorf("%w: blob %s of %d bytes (limit %d)", ErrTooLarge, m.Name, m.Size, limit)
	}
	_, err := io.CopyN(w, c.r, m.Size)
	return err
}

// BlobReader returns a reader over the bytes that follow a blob message, for a receiver that
// wants to stream them. It must be read to the end before the next Recv.
func (c *Conn) BlobReader(m Message, limit int64) (io.Reader, error) {
	if m.Size > limit {
		return nil, fmt.Errorf("%w: blob %s of %d bytes (limit %d)", ErrTooLarge, m.Name, m.Size, limit)
	}
	return io.LimitReader(c.r, m.Size), nil
}
