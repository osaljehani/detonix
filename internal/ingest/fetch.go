package ingest

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-git/go-billy/v5/osfs"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/cache"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/storage/filesystem"

	"github.com/osaljehani/detonix/internal/evidence"
)

// MaxFetchBytes bounds what one git fetch may receive, counted on the wire as it arrives:
// the reference advertisement and the pack together. A depth-1 pack is about the size of
// the compressed tip tree, so this sits well above the largest agent harness measured (see
// measuredRepositories in the tests) while keeping a hostile server from filling the host.
var MaxFetchBytes int64 = 1 << 30

// FetchTimeout bounds how long a fetch may take. A full-size fetch needs about 14 Mbit/s
// to finish in time.
var FetchTimeout = 10 * time.Minute

// baseTransport carries git's https requests. Tests point it at a server they trust.
var baseTransport http.RoundTripper = http.DefaultTransport

var installTransport sync.Once

// useCountingTransport routes go-git's https fetches through countingTransport. go-git
// keeps one transport per scheme for the whole process; every fetch in it comes from here.
func useCountingTransport() {
	installTransport.Do(func() {
		client.InstallProtocol("https", githttp.NewClient(&http.Client{Transport: countingTransport{}}))
	})
}

type budgetKey struct{}

// fetchBudget is the number of bytes one fetch may still receive.
type fetchBudget struct {
	limit    int64
	left     atomic.Int64
	exceeded atomic.Bool
}

func newFetchBudget(limit int64) *fetchBudget {
	b := &fetchBudget{limit: limit}
	b.left.Store(limit)
	return b
}

func (b *fetchBudget) err() error {
	return fmt.Errorf("%w: the server sent more than %d bytes", evidence.ErrLimit, b.limit)
}

// countingTransport charges every response body to the budget its request carries, and
// refuses requests that carry none, so no git fetch in this process is unbounded.
type countingTransport struct{}

func (countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	b, ok := req.Context().Value(budgetKey{}).(*fetchBudget)
	if !ok {
		return nil, errors.New("git fetches are made only through artifact intake")
	}
	if b.exceeded.Load() {
		return nil, b.err()
	}
	resp, err := baseTransport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = &countedBody{ReadCloser: resp.Body, b: b}
	return resp, nil
}

type countedBody struct {
	io.ReadCloser
	b *fetchBudget
}

func (c *countedBody) Read(p []byte) (int, error) {
	if c.b.exceeded.Load() {
		return 0, c.b.err()
	}
	n, err := c.ReadCloser.Read(p)
	if c.b.left.Add(-int64(n)) < 0 {
		c.b.exceeded.Store(true)
		return n, c.b.err()
	}
	return n, err
}

// spoolStorage keeps a fetched repository on disk rather than in memory. go-git hands it
// the pack as one stream; the pack is spooled to a file and checked by checkPack before
// go-git parses a byte of it, so nothing is inflated that the limits would not accept.
type spoolStorage struct {
	*filesystem.Storage
	dir     string
	refused error // why a pack was refused, kept in case go-git's error loses it
}

func newSpoolStorage(dir string) *spoolStorage {
	// Objects over the threshold are streamed from the pack when read, not inflated whole into
	// memory, so a run of large files does not drive memory up with each one.
	st := filesystem.NewStorageWithOptions(osfs.New(dir), cache.NewObjectLRUDefault(), filesystem.Options{LargeObjectThreshold: 1 << 20})
	return &spoolStorage{Storage: st, dir: dir}
}

func (s *spoolStorage) PackfileWriter() (io.WriteCloser, error) {
	f, err := os.CreateTemp(s.dir, "incoming-*.pack")
	if err != nil {
		return nil, err
	}
	return &packSpool{f: f, s: s}, nil
}

type packSpool struct {
	f *os.File
	s *spoolStorage
}

func (p *packSpool) Write(b []byte) (int, error) { return p.f.Write(b) }

func (p *packSpool) Close() error {
	defer os.Remove(p.f.Name())
	defer p.f.Close()
	if _, err := p.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := checkPack(bufio.NewReader(p.f)); err != nil {
		p.s.refused = err
		return err
	}
	if _, err := p.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	w, err := p.s.Storage.PackfileWriter()
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, p.f); err != nil {
		w.Close()
		return err
	}
	return w.Close()
}

// checkPack reads a pack's object headers and refuses it if any object would inflate past
// the per-file limit, if all of them together would inflate past the total limit (with a
// sixteenth more for trees and the commit), or if it claims more objects than a tree within
// the entry limit could need. A delta's header names the size of the object it rebuilds;
// that size is the one checked. Only delta data is inflated here, and only once its own
// declared size has passed the per-file limit.
func checkPack(r io.Reader) error {
	s := packfile.NewScanner(r)
	_, count, err := s.Header()
	if err != nil {
		return fmt.Errorf("pack: %w", err)
	}
	if int64(count) > 2*int64(Limits.MaxEntries)+16 {
		return fmt.Errorf("%w: the pack holds %d objects", evidence.ErrLimit, count)
	}
	budget := Limits.MaxTotalBytes + Limits.MaxTotalBytes/16
	var total int64
	for i := uint32(0); i < count; i++ {
		oh, err := s.NextObjectHeader()
		if err != nil {
			return fmt.Errorf("pack: %w", err)
		}
		size := oh.Length
		if oh.Type == plumbing.OFSDeltaObject || oh.Type == plumbing.REFDeltaObject {
			if oh.Length > Limits.MaxFileBytes {
				return fmt.Errorf("%w: the pack holds a delta of %d bytes", evidence.ErrLimit, oh.Length)
			}
			var h deltaHeader
			if _, _, err := s.NextObject(&h); err != nil {
				return fmt.Errorf("pack: %w", err)
			}
			if size, err = h.targetSize(); err != nil {
				return err
			}
		}
		if size > Limits.MaxFileBytes {
			return fmt.Errorf("%w: the pack holds an object of %d bytes", evidence.ErrLimit, size)
		}
		if total += size; total > budget {
			return fmt.Errorf("%w: the pack inflates to more than %d bytes", evidence.ErrLimit, budget)
		}
	}
	return nil
}

// deltaHeader keeps the first bytes of delta data, which hold the base and target sizes.
type deltaHeader struct {
	buf [20]byte
	n   int
}

func (d *deltaHeader) Write(p []byte) (int, error) {
	d.n += copy(d.buf[d.n:], p)
	return len(p), nil
}

// targetSize decodes the second of the two sizes that open delta data.
func (d *deltaHeader) targetSize() (int64, error) {
	b := d.buf[:d.n]
	var size int64
	for field := 0; field < 2; field++ {
		size = 0
		for shift := uint(0); ; shift += 7 {
			if len(b) == 0 || shift > 56 {
				return 0, errors.New("pack: malformed delta header")
			}
			c := b[0]
			b = b[1:]
			size |= int64(c&0x7f) << shift
			if c&0x80 == 0 {
				break
			}
		}
	}
	return size, nil
}
