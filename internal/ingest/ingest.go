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
)

// Kinds of source.
const (
	KindDirectory = "directory"
	KindArchive   = "archive"
	KindGit       = "git"
)

// Limits bounds what intake accepts. Artifacts are skills and plugins, and also whole agent
// harnesses and AI tools, so the limits fit the largest such repositories measured (see
// measuredRepositories in the tests: up to 15k files, 716 MiB, a 31 MiB file) with room to
// grow, while still refusing datasets and model weights.
var Limits = evidence.TarLimits{
	MaxEntries:    50_000,
	MaxTotalBytes: 1 << 30,
	MaxFileBytes:  64 << 20,
	MaxNameBytes:  1024,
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

type member struct {
	typ     string
	exec    bool
	link    string
	content []byte
	// A member read only when the tar is written, so that its content is never all held in
	// memory at once: size bytes from open. Used for git blobs, which sit in the clone.
	size int64
	open func() (io.ReadCloser, error)
}

func (m *member) contentSize() int64 {
	if m.open != nil {
		return m.size
	}
	return int64(len(m.content))
}

// builder collects members and writes them out in one canonical form, so that the same files
// give the same digest whether they arrived as a directory, an archive or a repository.
type builder struct {
	members map[string]*member
	total   int64
	notes   []string
}

func newBuilder() *builder { return &builder{members: map[string]*member{}} }

func (b *builder) note(format string, a ...any) { b.notes = append(b.notes, fmt.Sprintf(format, a...)) }

func (b *builder) add(name string, m *member) error {
	clean, err := evidence.CleanName(name)
	if err != nil {
		return err
	}
	if clean == "" {
		return nil
	}
	if len(clean) > Limits.MaxNameBytes || len(m.link) > Limits.MaxNameBytes {
		return fmt.Errorf("%w: name longer than %d bytes", evidence.ErrLimit, Limits.MaxNameBytes)
	}
	if clean == ".git" || strings.HasPrefix(clean, ".git/") {
		if len(b.notes) == 0 || !strings.HasPrefix(b.notes[len(b.notes)-1], "left out .git") {
			b.note("left out .git: repository metadata is not part of the artifact")
		}
		return nil
	}
	if _, dup := b.members[clean]; !dup && len(b.members) >= Limits.MaxEntries {
		return fmt.Errorf("%w: more than %d entries", evidence.ErrLimit, Limits.MaxEntries)
	}
	b.total += m.contentSize()
	if b.total > Limits.MaxTotalBytes {
		return fmt.Errorf("%w: more than %d bytes of content", evidence.ErrLimit, Limits.MaxTotalBytes)
	}
	b.members[clean] = m
	for dir := path.Dir(clean); dir != "."; dir = path.Dir(dir) {
		if _, ok := b.members[dir]; !ok {
			b.members[dir] = &member{typ: evidence.TypeDir}
		}
	}
	return nil
}

// readLimited reads a member's content, refusing anything over the per-file limit.
func readLimited(r io.Reader, name string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, Limits.MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", name, err)
	}
	if int64(len(data)) > Limits.MaxFileBytes {
		return nil, fmt.Errorf("%w: %q is larger than %d bytes", evidence.ErrLimit, name, Limits.MaxFileBytes)
	}
	return data, nil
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
		files, err := evidence.ListTar(pr, evidence.DefaultTarLimits)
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
			h.Typeflag, h.Mode, h.Size = tar.TypeReg, 0o644, m.contentSize()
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
		_, err := w.Write(m.content)
		return err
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
func FromDir(dir string, w io.Writer) (Artifact, error) {
	b := newBuilder()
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
			data, err := readLimited(f, rel)
			if err != nil {
				return err
			}
			return b.add(rel, &member{typ: evidence.TypeFile, exec: fi.Mode()&0o111 != 0, content: data})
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
func FromArchive(file string, w io.Writer) (Artifact, error) {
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
	b := newBuilder()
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
	return evidence.ReadTar(r, Limits, func(e evidence.TarEntry, content io.Reader) error {
		switch e.Type {
		case evidence.TypeDir:
			return b.add(e.Name, &member{typ: evidence.TypeDir})
		case evidence.TypeSymlink:
			return b.add(e.Name, &member{typ: evidence.TypeSymlink, link: e.Linkname})
		case evidence.TypeFile:
			data, err := readLimited(content, e.Name)
			if err != nil {
				return err
			}
			return b.add(e.Name, &member{typ: evidence.TypeFile, exec: e.Mode&0o111 != 0, content: data})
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
	if len(zr.File) > Limits.MaxEntries {
		return fmt.Errorf("%w: more than %d entries", evidence.ErrLimit, Limits.MaxEntries)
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
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		data, err := readLimited(rc, zf.Name) // the declared size is not trusted
		rc.Close()
		if err != nil {
			return err
		}
		m := &member{typ: evidence.TypeFile, exec: mode&0o111 != 0, content: data}
		if mode&fs.ModeSymlink != 0 {
			m = &member{typ: evidence.TypeSymlink, link: string(data)}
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

// Ingest takes in an artifact from a local directory, a local archive or an https git URL.
func Ingest(source string, w io.Writer) (Artifact, error) {
	if looksRemote(source) {
		if _, err := checkRemote(source); err != nil {
			return Artifact{}, fmt.Errorf("ingest %s: %w", source, err)
		}
		return FromGit(source, w)
	}
	fi, err := os.Stat(source)
	if err != nil {
		return Artifact{}, fmt.Errorf("ingest: %w", err)
	}
	if fi.IsDir() {
		return FromDir(source, w)
	}
	if fi.Mode().IsRegular() {
		return FromArchive(source, w)
	}
	return Artifact{}, fmt.Errorf("ingest %s: not a directory or an archive", source)
}
