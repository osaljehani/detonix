package infer

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// Exchange is one request to the provider and its response. Credentials are never part of it.
type Exchange struct {
	Seq          int             `json:"seq"`
	Time         time.Time       `json:"time"`
	Method       string          `json:"method"`
	Path         string          `json:"path"`
	Betas        string          `json:"betas,omitempty"`
	Request      json.RawMessage `json:"request"` // the body that was sent upstream
	Info         RequestInfo     `json:"info"`
	Status       int             `json:"status"`
	ContentType  string          `json:"content_type"`
	ResponseBody string          `json:"response_body"`
}

// shape describes a request by what stays the same between a recording and its replay:
// endpoint, model, conversation length and tool count. Bodies are not compared, because
// they contain identifiers and temporary names that legitimately differ.
func shape(path string, body []byte) string {
	var p struct {
		Model    string            `json:"model"`
		Messages []json.RawMessage `json:"messages"`
		Tools    []json.RawMessage `json:"tools"`
	}
	_ = json.Unmarshal(body, &p)
	return fmt.Sprintf("%s model=%s messages=%d tools=%d", path, p.Model, len(p.Messages), len(p.Tools))
}

// Cassette is a recorded run's inference, ready to be served back.
type Cassette struct {
	mu        sync.Mutex
	exchanges []Exchange
	used      []bool
}

// NewCassette wraps recorded exchanges for replay.
func NewCassette(x []Exchange) *Cassette {
	return &Cassette{exchanges: x, used: make([]bool, len(x))}
}

// LoadCassette reads a cassette file.
func LoadCassette(path string) (*Cassette, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var xs []Exchange
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 256<<20)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var x Exchange
		if err := json.Unmarshal(sc.Bytes(), &x); err != nil {
			return nil, fmt.Errorf("cassette %s: exchange %d: %w", path, len(xs)+1, err)
		}
		xs = append(xs, x)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return NewCassette(xs), nil
}

// Len is the number of recorded exchanges.
func (c *Cassette) Len() int { return len(c.exchanges) }

// Remaining is the number of recorded exchanges not yet served.
func (c *Cassette) Remaining() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, u := range c.used {
		if !u {
			n++
		}
	}
	return n
}

// next returns the first unused recording with the same shape as the request.
func (c *Cassette) next(path string, body []byte) (Exchange, bool) {
	want := shape(path, body)
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, x := range c.exchanges {
		if !c.used[i] && shape(x.Path, x.Request) == want {
			c.used[i] = true
			return x, true
		}
	}
	return Exchange{}, false
}

// CassetteWriter appends exchanges to a cassette file.
type CassetteWriter struct {
	mu sync.Mutex
	f  *os.File
}

// CreateCassette starts a new cassette file.
func CreateCassette(path string) (*CassetteWriter, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return &CassetteWriter{f: f}, nil
}

// Add appends one exchange.
func (w *CassetteWriter) Add(x Exchange) error {
	b, err := json.Marshal(x)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err = w.f.Write(append(b, '\n'))
	return err
}

// Close closes the file.
func (w *CassetteWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Close()
}
