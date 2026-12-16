// Package ingest turns an artifact (a directory, an archive or a git repository) into one
// normalised tar and a digest. Nothing from the artifact is executed, checked out or written
// to the host filesystem: links are recorded as data and never followed, and git repositories
// are read with a pure-Go implementation, so no hook, filter or submodule can run.
package ingest

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/osaljehani/detonix/internal/evidence"
	"github.com/osaljehani/detonix/internal/policy"
)

// Kinds of source.
const (
	KindDirectory = "directory"
	KindArchive   = "archive"
	KindGit       = "git"
)

// Limits bounds what intake accepts and, for a git URL, what it fetches. They come from the
// run's policy (see LimitsFor); the defaults fit the largest agent harnesses and AI tools
// measured (see measuredRepositories in the tests: up to 15k files, 716 MiB, a 31 MiB file)
// with room to grow, while still refusing datasets and model weights.
type Limits struct {
	MaxEntries    int
	MaxTotalBytes int64 // file content, all files
	MaxFileBytes  int64
	// MaxFetchBytes bounds what one git fetch may receive, counted on the wire as it arrives:
	// the reference advertisement and the pack together. A depth-1 pack is about the size of
	// the compressed tip tree.
	MaxFetchBytes int64
	FetchTimeout  time.Duration
}

// maxNameBytes bounds a member's name and a link's target.
const maxNameBytes = 1024

// LimitsFor turns a policy's intake section into limits.
func LimitsFor(in policy.Intake) Limits {
	return Limits{
		MaxEntries:    in.MaxEntries,
		MaxTotalBytes: int64(in.MaxTotalMiB) << 20,
		MaxFileBytes:  int64(in.MaxFileMiB) << 20,
		MaxFetchBytes: int64(in.MaxFetchMiB) << 20,
		FetchTimeout:  time.Duration(in.FetchTimeoutSeconds) * time.Second,
	}
}

// DefaultLimits are the limits of the default policy.
func DefaultLimits() Limits { return LimitsFor(policy.Default().Intake) }

// MaxTarBytes is the size of the largest tar these limits admit: all the content, then per
// entry a header block, a PAX header block, PAX records for a name and a link target of the
// longest length allowed, and up to a block of padding; then the two end-of-archive blocks.
func (l Limits) MaxTarBytes() int64 {
	paxBlocks := int64(2*maxNameBytes+100+511) / 512
	return l.MaxTotalBytes + int64(l.MaxEntries)*(3+paxBlocks)*512 + 2*512
}

// Tar is the limits as ReadTar takes them.
func (l Limits) Tar() evidence.TarLimits {
	return evidence.TarLimits{MaxEntries: l.MaxEntries, MaxTotalBytes: l.MaxTotalBytes, MaxFileBytes: l.MaxFileBytes, MaxNameBytes: maxNameBytes}
}

// Artifact describes what was taken in.
type Artifact struct {
	Source string              `json:"source"`
	Kind   string              `json:"kind"`
	Commit string              `json:"commit,omitempty"`
	Digest string              `json:"digest"` // "sha256:" + hash of the normalised tar
	Files  []evidence.TarEntry `json:"files"`
	Notes  []string            `json:"notes,omitempty"` // things left out, and why
}

// member is one entry of the artifact. A file's content is never held in memory: it is read
// from open, size bytes, only as the tar is written. It sits in the git clone, or in the
// builder's spool for a directory or an archive.
type member struct {
	typ  string
	exec bool
	link string
	size int64
	open func() (io.ReadCloser, error)
}

// builder collects members and writes them out in one canonical form, so that the same files
// give the same digest whether they arrived as a directory, an archive or a repository.
type builder struct {
	lim     Limits
	members map[string]*member
	total   int64
	notes   []string
	spool   *os.File // file content from a directory or an archive, end to end
	spooled int64
}

func newBuilder(lim Limits) *builder {
	b := &builder{lim: lim, members: map[string]*member{}}
	if def := DefaultLimits(); lim.MaxEntries > def.MaxEntries || lim.MaxTotalBytes > def.MaxTotalBytes ||
		lim.MaxFileBytes > def.MaxFileBytes || lim.MaxFetchBytes > def.MaxFetchBytes || lim.FetchTimeout > def.FetchTimeout {
		b.note("intake limits raised by policy: %d files, %d MiB in all, %d MiB per file; git fetch %d MiB, %s",
			lim.MaxEntries, lim.MaxTotalBytes>>20, lim.MaxFileBytes>>20, lim.MaxFetchBytes>>20, lim.FetchTimeout)
	}
	return b
}

// close releases the spool. Its file was unlinked when it was made, so nothing is left behind
// even if the process is killed.
func (b *builder) close() {
	if b.spool != nil {
		b.spool.Close()
	}
}

// spoolFile copies a file's content to the spool, refusing it past the per-file limit, and
// returns a member that reads it back.
func (b *builder) spoolFile(r io.Reader, name string, exec bool) (*member, error) {
	if b.spool == nil {
		f, err := os.CreateTemp("", "detonix-intake-")
		if err != nil {
			return nil, err
		}
		os.Remove(f.Name())
		b.spool = f
	}
	off := b.spooled
	n, err := io.Copy(b.spool, io.LimitReader(r, b.lim.MaxFileBytes+1))
	b.spooled += n
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", name, err)
	}
	// Whatever is written here is on the host's disk, counted as content or not.
	if b.spooled > b.lim.MaxTotalBytes+b.lim.MaxFileBytes {
		return nil, fmt.Errorf("%w: more than %d bytes of content", evidence.ErrLimit, b.lim.MaxTotalBytes)
	}
	if n > b.lim.MaxFileBytes {
		return nil, fmt.Errorf("%w: %q is larger than %d bytes", evidence.ErrLimit, name, b.lim.MaxFileBytes)
	}
	spool := b.spool
	return &member{typ: evidence.TypeFile, exec: exec, size: n, open: func() (io.ReadCloser, error) {
		return io.NopCloser(io.NewSectionReader(spool, off, n)), nil
	}}, nil
}

func (b *builder) note(format string, a ...any) { b.notes = append(b.notes, fmt.Sprintf(format, a...)) }

// leftOut reports whether add would drop a member of this name without counting it. Such a
// member's content must not be read: nothing would charge it to a limit.
func leftOut(name string) bool {
	clean, err := evidence.CleanName(name)
	return err == nil && (clean == "" || clean == ".git" || strings.HasPrefix(clean, ".git/"))
}

func (b *builder) add(name string, m *member) error {
	clean, err := evidence.CleanName(name)
	if err != nil {
		return err
	}
	if clean == "" {
		return nil
	}
	if len(clean) > maxNameBytes || len(m.link) > maxNameBytes {
		return fmt.Errorf("%w: name longer than %d bytes", evidence.ErrLimit, maxNameBytes)
	}
	if clean == ".git" || strings.HasPrefix(clean, ".git/") {
		if len(b.notes) == 0 || !strings.HasPrefix(b.notes[len(b.notes)-1], "left out .git") {
			b.note("left out .git: repository metadata is not part of the artifact")
		}
		return nil
	}
	if _, dup := b.members[clean]; !dup && len(b.members) >= b.lim.MaxEntries {
		return fmt.Errorf("%w: more than %d entries", evidence.ErrLimit, b.lim.MaxEntries)
	}
	b.total += m.size
	if b.total > b.lim.MaxTotalBytes {
		return fmt.Errorf("%w: more than %d bytes of content", evidence.ErrLimit, b.lim.MaxTotalBytes)
	}
	b.members[clean] = m
	for dir := path.Dir(clean); dir != "."; dir = path.Dir(dir) {
		if _, ok := b.members[dir]; !ok {
			b.members[dir] = &member{typ: evidence.TypeDir}
		}
	}
	return nil
}

// readLink reads a link target stored as content, refusing one longer than a name may be.
func readLink(r io.Reader, name string) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxNameBytes+1))
	if err != nil {
		return "", fmt.Errorf("read %q: %w", name, err)
	}
	if len(data) > maxNameBytes {
		return "", fmt.Errorf("%w: link %q has a target longer than %d bytes", evidence.ErrLimit, name, maxNameBytes)
	}
	return string(data), nil
}

// finish streams the canonical tar to w, hashing it and listing it as it goes, so the
// artifact is never held in memory whole.
func (b *builder) finish(w io.Writer, art Artifact) (Artifact, error) {
	type listing struct {
		files []evidence.TarEntry
		err   error
	}
	pr, pw := io.Pipe()
	listed := make(chan listing, 1)
	go func() {
		files, err := evidence.ListTar(pr, b.lim.Tar())
		if err != nil {
			pr.CloseWithError(err)
		} else {
			_, _ = io.Copy(io.Discard, pr) // the tar's end padding
		}
		listed <- listing{files, err}
	}()
	h := sha256.New()
	err := b.writeTar(io.MultiWriter(w, h, pw))
	pw.CloseWithError(err)
	l := <-listed
	if err != nil {
		return Artifact{}, err
	}
	if l.err != nil {
		return Artifact{}, l.err
	}
	art.Digest = "sha256:" + hex.EncodeToString(h.Sum(nil))
	art.Notes = b.notes
	art.Files = l.files
	return art, nil
}

func (b *builder) writeTar(out io.Writer) error {
	names := make([]string, 0, len(b.members))
	for n := range b.members {
		names = append(names, n)
	}
	sort.Strings(names)
	tw := tar.NewWriter(out)
	for _, n := range names {
		m := b.members[n]
		h := &tar.Header{Name: n, ModTime: time.Unix(0, 0), Format: tar.FormatPAX}
		switch m.typ {
		case evidence.TypeDir:
			h.Typeflag, h.Mode, h.Name = tar.TypeDir, 0o755, n+"/"
		case evidence.TypeSymlink:
			h.Typeflag, h.Mode, h.Linkname = tar.TypeSymlink, 0o777, m.link
		default:
			h.Typeflag, h.Mode, h.Size = tar.TypeReg, 0o644, m.size
			if m.exec {
				h.Mode = 0o755
			}
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if err := m.writeContent(tw, n); err != nil {
			return err
		}
	}
	return tw.Close()
}

func (m *member) writeContent(w io.Writer, name string) error {
	if m.open == nil {
		return nil
	}
	r, err := m.open()
	if err != nil {
		return fmt.Errorf("read %q: %w", name, err)
	}
	defer r.Close()
	n, err := io.Copy(w, io.LimitReader(r, m.size))
	if err != nil {
		return fmt.Errorf("read %q: %w", name, err)
	}
	if n != m.size {
		return fmt.Errorf("read %q: %d bytes, expected %d", name, n, m.size)
	}
	return nil
}

// FromDir takes in a local directory. Symbolic links are recorded with their target text and
// are never opened, so a link pointing outside the directory cannot pull host files in.
func FromDir(dir string, w io.Writer, lim Limits) (Artifact, error) {
	b := newBuilder(lim)
	defer b.close()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil || rel == "." {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == ".git" && d.IsDir() {
			b.note("left out .git: repository metadata is not part of the artifact")
			return filepath.SkipDir
		}
		switch t := d.Type(); {
		case t.IsDir():
			return b.add(rel, &member{typ: evidence.TypeDir})
		case t&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return b.add(rel, &member{typ: evidence.TypeSymlink, link: target})
		case t.IsRegular():
			fi, err := d.Info()
			if err != nil {
				return err
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			m, err := b.spoolFile(f, rel, fi.Mode()&0o111 != 0)
			if err != nil {
				return err
			}
			return b.add(rel, m)
		default:
			b.note("left out %s: not a regular file, directory or link", rel)
			return nil
		}
	})
	if err != nil {
		return Artifact{}, fmt.Errorf("ingest %s: %w", dir, err)
	}
	return b.finish(w, Artifact{Source: dir, Kind: KindDirectory})
}

// FromArchive takes in a .zip, .tar, .tar.gz or .tgz file. The format is decided by content,
// not by file name.
func FromArchive(file string, w io.Writer, lim Limits) (Artifact, error) {
	f, err := os.Open(file)
	if err != nil {
		return Artifact{}, err
	}
	defer f.Close()
	magic := make([]byte, 4)
	n, _ := io.ReadFull(f, magic)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return Artifact{}, err
	}
	b := newBuilder(lim)
	defer b.close()
	switch {
	case n >= 4 && bytes.Equal(magic, []byte("PK\x03\x04")):
		err = b.fromZip(f)
	case n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		var zr *gzip.Reader
		if zr, err = gzip.NewReader(f); err == nil {
			err = b.fromTar(zr)
		}
	default:
		err = b.fromTar(f)
	}
	if err != nil {
		return Artifact{}, fmt.Errorf("ingest %s: %w", file, err)
	}
	return b.finish(w, Artifact{Source: file, Kind: KindArchive})
}

func (b *builder) fromTar(r io.Reader) error {
	return evidence.ReadTar(r, b.lim.Tar(), func(e evidence.TarEntry, content io.Reader) error {
		switch e.Type {
		case evidence.TypeDir:
			return b.add(e.Name, &member{typ: evidence.TypeDir})
		case evidence.TypeSymlink:
			return b.add(e.Name, &member{typ: evidence.TypeSymlink, link: e.Linkname})
		case evidence.TypeFile:
			if leftOut(e.Name) {
				return b.add(e.Name, &member{typ: evidence.TypeFile})
			}
			m, err := b.spoolFile(content, e.Name, e.Mode&0o111 != 0)
			if err != nil {
				return err
			}
			return b.add(e.Name, m)
		default:
			b.note("left out %s: %s entries are not part of an artifact", e.Name, e.Type)
			return nil
		}
	})
}

func (b *builder) fromZip(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(f, fi.Size())
	if err != nil {
		return err
	}
	if len(zr.File) > b.lim.MaxEntries {
		return fmt.Errorf("%w: more than %d entries", evidence.ErrLimit, b.lim.MaxEntries)
	}
	for _, zf := range zr.File {
		mode := zf.Mode()
		switch {
		case mode.IsDir():
			if err := b.add(zf.Name, &member{typ: evidence.TypeDir}); err != nil {
				return err
			}
			continue
		case !mode.IsRegular() && mode&fs.ModeSymlink == 0:
			b.note("left out %s: not a regular file, directory or link", zf.Name)
			continue
		}
		// Check the name before decompressing anything.
		if _, err := evidence.CleanName(zf.Name); err != nil {
			return err
		}
		if leftOut(zf.Name) {
			if err := b.add(zf.Name, &member{typ: evidence.TypeFile}); err != nil {
				return err
			}
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		// Read within the limits; the size the zip declares is not trusted.
		var m *member
		if mode&fs.ModeSymlink != 0 {
			var link string
			if link, err = readLink(rc, zf.Name); err == nil {
				m = &member{typ: evidence.TypeSymlink, link: link}
			}
		} else {
			m, err = b.spoolFile(rc, zf.Name, mode&0o111 != 0)
		}
		rc.Close()
		if err != nil {
			return err
		}
		if err := b.add(zf.Name, m); err != nil {
			return err
		}
	}
	return nil
}

// looksRemote reports whether a source names a repository and not a local path.
func looksRemote(source string) bool {
	return strings.Contains(source, "://") || strings.HasPrefix(source, "git@")
}

// checkRemote allows only https URLs without credentials. Anything else could make the host
// use its own SSH keys or tokens on behalf of an untrusted repository.
func checkRemote(source string) (*url.URL, error) {
	u, err := url.Parse(source)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("only credential-free https:// repository URLs can be fetched")
	}
	return u, nil
}

// Ingest takes in an artifact from a local directory, a local archive or an https git URL,
// within the given limits.
func Ingest(source string, w io.Writer, lim Limits) (Artifact, error) {
	if looksRemote(source) {
		if _, err := checkRemote(source); err != nil {
			return Artifact{}, fmt.Errorf("ingest %s: %w", source, err)
		}
		return FromGit(source, w, lim)
	}
	fi, err := os.Stat(source)
	if err != nil {
		return Artifact{}, fmt.Errorf("ingest: %w", err)
	}
	if fi.IsDir() {
		return FromDir(source, w, lim)
	}
	if fi.Mode().IsRegular() {
		return FromArchive(source, w, lim)
	}
	return Artifact{}, fmt.Errorf("ingest %s: not a directory or an archive", source)
}
