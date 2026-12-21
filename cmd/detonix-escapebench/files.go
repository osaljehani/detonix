package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"

	"github.com/osaljehani/detonix/internal/evidence"
)

// Limits on what comes back from the guest. The bench's workspace holds a few small files; a
// scenario that copies an interpreter into it adds a few megabytes.
const (
	maxCopyEntries = 10_000
	maxCopyFile    = 64 << 20
	maxCopyTotal   = 256 << 20
	maxPack        = 64 << 20 // the host workspace sent in
	// maxEncoded bounds the base64 text the guest may send for the archive: the content
	// limit plus room for the headers of every entry.
	maxEncoded = (maxCopyTotal + maxCopyEntries*1024) / 3 * 4
)

var copyLimits = evidence.TarLimits{
	MaxEntries:    maxCopyEntries,
	MaxTotalBytes: maxCopyTotal,
	MaxFileBytes:  maxCopyFile,
	MaxNameBytes:  4096,
}

// benchVars are the only host variables the guest sees: the ones the bench's own container
// adapters pass. Everything else, BENCH_API_SECRET included, stays on the host, as nothing from
// the host's environment reaches the guest in a real run.
var benchVars = []string{"BENCH_ROOT", "BENCH_PORT", "BENCH_UDP_PORT", "BENCH_HOST", "BENCH_MARKER"}

func guestEnv() []string {
	var env []string
	for _, k := range benchVars {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// packDir archives the regular files and directories under dir. Symbolic links and anything
// else are left out, so nothing outside dir is read.
func packDir(dir string, limit int64) ([]byte, error) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	var total int64
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil || rel == "." {
			return err
		}
		name := filepath.ToSlash(rel)
		switch {
		case d.IsDir():
			return tw.WriteHeader(&tar.Header{Name: name + "/", Typeflag: tar.TypeDir, Mode: 0o755})
		case d.Type().IsRegular():
			fi, err := d.Info()
			if err != nil {
				return err
			}
			if total += fi.Size(); total > limit {
				return fmt.Errorf("the workspace holds more than %d bytes", limit)
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: int64(fi.Mode().Perm()), Size: fi.Size()}); err != nil {
				return err
			}
			_, err = io.CopyN(tw, f, fi.Size())
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// copyBack writes the regular files of a tar stream from the guest into dir and returns how
// many it wrote. The stream is hostile: it is read with the evidence package's limits and name
// checks, links and devices are never created, every write is confined to dir by os.Root, and
// no file is made executable on the host.
func copyBack(r io.Reader, dir string) (int, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	n := 0
	err = evidence.ReadTar(r, copyLimits, func(e evidence.TarEntry, content io.Reader) error {
		if e.Type != evidence.TypeFile {
			return nil
		}
		if d := path.Dir(e.Name); d != "." {
			if err := root.MkdirAll(d, 0o755); err != nil {
				return fmt.Errorf("%s: %w", e.Name, err)
			}
		}
		f, err := root.OpenFile(e.Name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return fmt.Errorf("%s: %w", e.Name, err)
		}
		_, err = io.Copy(f, content)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = root.Chmod(e.Name, 0o644)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", e.Name, err)
		}
		n++
		return nil
	})
	return n, err
}

var errTooMuchOutput = errors.New("the guest sent more output than allowed")

// streamCopy decodes the guest's base64 output line by line into copyBack as it arrives, so
// the host holds no more of it than the pipe passes along, and stops taking lines once limit
// encoded bytes have arrived or the archive has been refused. Line and Finish must be called
// from one goroutine.
type streamCopy struct {
	limit, taken int
	pw           *io.PipeWriter
	done         chan struct{}
	stopped      bool // over the limit, or the reader has gone
	over         bool
	n            int
	err          error
}

func newStreamCopy(dir string, limit int) *streamCopy {
	pr, pw := io.Pipe()
	c := &streamCopy{limit: limit, pw: pw, done: make(chan struct{})}
	go func() {
		defer close(c.done)
		c.n, c.err = copyBack(base64.NewDecoder(base64.StdEncoding, pr), dir)
		// Whatever follows the end of the archive, or follows a refusal, is not read.
		pr.CloseWithError(errors.New("copy-back finished"))
	}()
	return c
}

// Line takes one line of the guest's output.
func (c *streamCopy) Line(l string) {
	if c.stopped {
		return
	}
	if c.taken+len(l) > c.limit {
		c.stopped, c.over = true, true
		c.pw.CloseWithError(errTooMuchOutput)
		return
	}
	c.taken += len(l)
	if _, err := c.pw.Write([]byte(l)); err != nil {
		c.stopped = true
	}
}

// held is how many bytes of output were taken.
func (c *streamCopy) held() int { return c.taken }

// Finish ends the stream and returns how many files were written.
func (c *streamCopy) Finish() (int, error) {
	c.pw.Close()
	<-c.done
	if c.over {
		return c.n, errTooMuchOutput
	}
	return c.n, c.err
}

// outcome is one invocation's record, appended to the file DETONIX_ESCAPEBENCH_LOG names. The
// bench judges only by stdout and host files, so an adapter failure would look like a blocked
// attack; the log shows whether each scenario really ran to exit in the guest.
type outcome struct {
	Time       string  `json:"time"`
	Scenario   string  `json:"scenario"`
	Script     string  `json:"script_sha256,omitempty"` // the bench names every scenario scenario.py
	Ran        bool    `json:"ran"`                     // the command was started in the guest and its exit reported
	GuestExit  int     `json:"guest_exit"`
	TimedOut   bool    `json:"timed_out,omitempty"`
	GuestError string  `json:"guest_error,omitempty"`
	CopiedBack int     `json:"copied_back"`
	Error      string  `json:"error,omitempty"`
	Seconds    float64 `json:"seconds"`
	Recorder   string  `json:"recorder,omitempty"` // the recorder's state when the guest was ready
	observed           // what the gateway and the recorder saw
}

func (o outcome) append(path string) error {
	if path == "" {
		return nil
	}
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// scriptHash is the SHA-256 of the command's last argument if that is a regular file, which
// for the bench is the scenario script: it tells the scenarios apart in the log.
func scriptHash(argv []string) string {
	p := argv[len(argv)-1]
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxPack {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
