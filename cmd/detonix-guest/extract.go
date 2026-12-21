package main

import (
	"archive/tar"
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osaljehani/detonix/internal/guestproto"
	"github.com/osaljehani/detonix/internal/persist"
)

// maxFileContent is how many bytes of any one file are sent.
const maxFileContent = 16 << 20

// modeExtract mounts the scratch disk read-only and streams the overlay's upper directory to
// the host as a tar over vsock. Links are never followed; contents are capped per file.
func modeExtract() {
	// noload: the run VM is killed, not shut down, so the journal may be dirty and the device
	// is read-only. Skip replay instead of writing to evidence.
	must("mount scratch ro", mount("/dev/vdb", "/run/disk", "ext4", unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "noload"))
	conn, err := dialHost(guestproto.ExtractPort)
	must("dial host", err)
	lim := readLimits(conn, 10*time.Second)
	bw := bufio.NewWriterSize(conn, 1<<20)
	sum, err := extractTree("/run/disk/upper", bw, lim)
	must("extract", err)
	must("flush", bw.Flush())
	conn.Close()
	say("EXTRACT-OK entries=%d truncated=%d skipped=%d stopped_early=%v", sum.Sent, sum.Truncated, sum.Skipped, sum.StoppedEarly)
}

// readLimits reads the line in which the host says how much it will take. A host that says
// nothing in time, or nothing sensible, gets the defaults.
func readLimits(r io.Reader, wait time.Duration) guestproto.ExtractLimits {
	got := make(chan guestproto.ExtractLimits, 1)
	go func() {
		var line []byte
		b := make([]byte, 1)
		for len(line) < 4096 {
			if n, err := r.Read(b); n == 0 || err != nil {
				return
			}
			if b[0] == '\n' {
				break
			}
			line = append(line, b[0])
		}
		var l guestproto.ExtractLimits
		if json.Unmarshal(line, &l) == nil {
			got <- l
		}
	}()
	lim := guestproto.DefaultExtractLimits
	select {
	case l := <-got:
		if l.MaxBytes > 0 {
			lim.MaxBytes = l.MaxBytes
		}
		if l.MaxEntries > 1 {
			lim.MaxEntries = l.MaxEntries
		}
	case <-time.After(wait):
	}
	return lim
}

// extractor writes a directory tree as a tar within a budget and keeps count of what it left
// out. The disk it reads was written by the artifact, which may have filled it precisely so
// that the interesting files would not fit: so the persistence locations go first, and what
// does not fit is listed without content or, at worst, reported as not reached.
type extractor struct {
	root    string
	tw      *tar.Writer
	bytes   int64 // content still allowed
	entries int   // members still allowed, the summary not counted
	sum     guestproto.ExtractSummary
	first   map[string]bool // what the first pass covered, relative to root
}

// extractTree streams root to w and ends the stream with the summary member. An error means
// the stream could not be written and is incomplete.
func extractTree(root string, w io.Writer, lim guestproto.ExtractLimits) (guestproto.ExtractSummary, error) {
	e := &extractor{root: root, tw: tar.NewWriter(w), bytes: lim.MaxBytes, entries: lim.MaxEntries - 1, first: map[string]bool{}}
	var roots []string
	for _, p := range persist.Roots(root) {
		if _, err := os.Lstat(p); err == nil {
			roots = append(roots, p)
		} else if !errors.Is(err, fs.ErrNotExist) {
			e.sum.Skipped++
		}
	}
	for _, p := range roots {
		if err := e.walk(p, false); err != nil {
			return e.sum, err
		}
	}
	for _, p := range roots {
		rel, _ := filepath.Rel(root, p)
		e.first[rel] = true
	}
	if _, err := os.Lstat(root); err != nil {
		e.sum.Skipped++
	} else if err := e.walk(root, true); err != nil {
		return e.sum, err
	}
	body, _ := json.Marshal(e.sum)
	if err := e.tw.WriteHeader(&tar.Header{Name: guestproto.ExtractSummaryName, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(body)), Format: tar.FormatPAX}); err != nil {
		return e.sum, err
	}
	if _, err := e.tw.Write(body); err != nil {
		return e.sum, err
	}
	return e.sum, e.tw.Close()
}

func (e *extractor) walk(start string, second bool) error {
	return filepath.WalkDir(start, func(p string, d fs.DirEntry, err error) error {
		if e.sum.StoppedEarly {
			return filepath.SkipAll
		}
		if err != nil {
			e.sum.Skipped++ // an entry, or a directory's listing, that cannot be read
			return nil
		}
		rel, _ := filepath.Rel(e.root, p)
		if rel == "." {
			return nil
		}
		if second && e.first[rel] {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if e.entries <= 0 {
			e.sum.StoppedEarly = true
			return filepath.SkipAll
		}
		return e.member(p, rel, d)
	})
}

// member writes one entry. Only a failure to write the stream is an error.
func (e *extractor) member(p, rel string, d fs.DirEntry) error {
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		e.sum.Skipped++
		return nil
	}
	fi, err := d.Info()
	if err != nil {
		e.sum.Skipped++
		return nil
	}
	link := ""
	if fi.Mode()&os.ModeSymlink != 0 {
		link, _ = os.Readlink(p)
	}
	h, err := tar.FileInfoHeader(fi, link)
	if err != nil {
		if fi.Mode()&os.ModeSocket != 0 {
			e.sum.Sockets++ // a tar cannot hold one, and one cannot make anything permanent
		} else {
			e.sum.Skipped++
		}
		return nil
	}
	h.Name = rel
	if fi.IsDir() {
		h.Name += "/"
	}
	h.Format = tar.FormatPAX
	h.Uname, h.Gname = "", ""
	h.PAXRecords = map[string]string{}
	if fi.Mode()&(os.ModeDevice|os.ModeCharDevice) != 0 {
		h.Devmajor, h.Devminor = int64(unix.Major(uint64(st.Rdev))), int64(unix.Minor(uint64(st.Rdev)))
	}
	for _, name := range listXattr(p) {
		if strings.HasPrefix(name, "trusted.overlay.") {
			buf := make([]byte, 256)
			if sz, err := unix.Lgetxattr(p, name, buf); err == nil {
				h.PAXRecords["SCHILY.xattr."+name] = string(buf[:sz])
			}
		}
	}
	send := int64(0)
	if fi.Mode().IsRegular() {
		send = min(fi.Size(), maxFileContent)
		if send > e.bytes {
			send = 0 // the budget is spent: the file is listed, its content is not sent
			e.sum.Truncated++
		}
		if send < fi.Size() {
			h.PAXRecords["DETONIX.realsize"] = strconv.FormatInt(fi.Size(), 10)
		}
	}
	h.Size = send
	e.bytes -= send
	if err := e.tw.WriteHeader(h); err != nil {
		return err
	}
	e.entries--
	e.sum.Sent++
	if send == 0 {
		return nil
	}
	var nw int64
	if f, err := os.Open(p); err == nil {
		nw, _ = io.CopyN(e.tw, f, send)
		f.Close()
	}
	if nw < send { // unreadable, or shorter than it said: keep the stream well-formed, and say so
		e.sum.Skipped++
		if _, err := io.CopyN(e.tw, zeroReader{}, send-nw); err != nil {
			return err
		}
	}
	return nil
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func listXattr(p string) []string {
	buf := make([]byte, 4096)
	sz, err := unix.Llistxattr(p, buf)
	if err != nil || sz <= 0 {
		return nil
	}
	return strings.Split(strings.TrimRight(string(buf[:sz]), "\x00"), "\x00")
}
