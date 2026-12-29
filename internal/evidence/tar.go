package evidence

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Errors returned by ReadTar. Both mean the stream was refused.
var (
	ErrUnsafeName = errors.New("unsafe name in archive")
	ErrLimit      = errors.New("archive exceeds limit")
)

// TarLimits bounds what ReadTar will accept from a hostile source.
type TarLimits struct {
	MaxEntries    int
	MaxTotalBytes int64
	MaxFileBytes  int64
	MaxNameBytes  int
}

// DefaultTarLimits suits both artifact intake and extractor output.
var DefaultTarLimits = TarLimits{
	MaxEntries:    200_000,
	MaxTotalBytes: 4 << 30,
	MaxFileBytes:  64 << 20,
	MaxNameBytes:  4096,
}

// maxXattrBytes bounds the extended attributes of one member. The extractor sends only the
// overlay's own, which are a few bytes.
const maxXattrBytes = 4096

// Entry types. Only TypeFile ever carries content.
const (
	TypeFile     = "file"
	TypeDir      = "dir"
	TypeSymlink  = "symlink"
	TypeHardlink = "hardlink"
	TypeChar     = "char"
	TypeBlock    = "block"
	TypeFifo     = "fifo"
	TypeOther    = "other"
)

// TarEntry describes one archive member. Nothing in it is ever created on the host: link
// targets and device numbers are recorded as data.
type TarEntry struct {
	Name      string            `json:"name"`
	Type      string            `json:"type"`
	Mode      uint32            `json:"mode"`
	UID       int               `json:"uid"`
	GID       int               `json:"gid"`
	Size      int64             `json:"size"`
	RealSize  int64             `json:"real_size,omitempty"`
	Truncated bool              `json:"truncated,omitempty"`
	Linkname  string            `json:"linkname,omitempty"`
	Major     int64             `json:"major,omitempty"`
	Minor     int64             `json:"minor,omitempty"`
	ModTime   time.Time         `json:"mtime"`
	Xattrs    map[string]string `json:"xattrs,omitempty"`
	SHA256    string            `json:"sha256,omitempty"`
}

// IsWhiteout reports whether the entry is an overlayfs deletion marker.
func (e TarEntry) IsWhiteout() bool { return e.Type == TypeChar && e.Major == 0 && e.Minor == 0 }

// IsOpaque reports whether the entry is a directory that replaces the one beneath it.
func (e TarEntry) IsOpaque() bool {
	return e.Type == TypeDir && e.Xattrs["trusted.overlay.opaque"] == "y"
}

// CleanName turns an archive member name into a relative slash path, or refuses it. A leading
// "./" and a trailing "/" are normal and are removed. Any ".." segment, an absolute path or a
// NUL byte is refused outright: such a name has no honest reason to exist.
func CleanName(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, 0) || strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("%w: %q", ErrUnsafeName, name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: %q", ErrUnsafeName, name)
		}
	}
	c := path.Clean(name)
	if c == "." {
		return "", nil // the archive root itself
	}
	if strings.HasPrefix(c, "../") || c == ".." || strings.HasPrefix(c, "/") {
		return "", fmt.Errorf("%w: %q", ErrUnsafeName, name)
	}
	return c, nil
}

func entryType(flag byte) string {
	switch flag {
	case tar.TypeReg, 0:
		return TypeFile
	case tar.TypeDir:
		return TypeDir
	case tar.TypeSymlink:
		return TypeSymlink
	case tar.TypeLink:
		return TypeHardlink
	case tar.TypeChar:
		return TypeChar
	case tar.TypeBlock:
		return TypeBlock
	case tar.TypeFifo:
		return TypeFifo
	}
	return TypeOther
}

// ReadTar walks a tar stream from an untrusted source. fn is called once per member; for
// regular files content is a reader over the member's bytes, otherwise it is nil. ReadTar
// stops at the first unsafe name or exceeded limit.
func ReadTar(r io.Reader, lim TarLimits, fn func(e TarEntry, content io.Reader) error) error {
	_, err := readTar(r, lim, fn)
	return err
}

// ListTar reads the whole stream and returns every member with its content hash.
func ListTar(r io.Reader, lim TarLimits) ([]TarEntry, error) {
	return readTar(r, lim, nil)
}

func readTar(r io.Reader, lim TarLimits, fn func(e TarEntry, content io.Reader) error) ([]TarEntry, error) {
	tr := tar.NewReader(r)
	var out []TarEntry
	var total int64
	n := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, fmt.Errorf("read archive: %w", err)
		}
		// Every member counts, also one that names the root and is not reported.
		n++
		if n > lim.MaxEntries {
			return out, fmt.Errorf("%w: more than %d entries", ErrLimit, lim.MaxEntries)
		}
		if len(h.Name) > lim.MaxNameBytes || len(h.Linkname) > lim.MaxNameBytes {
			return out, fmt.Errorf("%w: name longer than %d bytes", ErrLimit, lim.MaxNameBytes)
		}
		name, err := CleanName(h.Name)
		if err != nil {
			return out, err
		}
		if name == "" {
			continue
		}
		e := TarEntry{
			Name: name, Type: entryType(h.Typeflag), Mode: uint32(h.Mode) & 0o7777, UID: h.Uid, GID: h.Gid,
			Linkname: h.Linkname, Major: h.Devmajor, Minor: h.Devminor, ModTime: h.ModTime.UTC(),
		}
		xattrBytes := 0
		for k, v := range h.PAXRecords {
			if x, ok := strings.CutPrefix(k, "SCHILY.xattr."); ok {
				if e.Xattrs == nil {
					e.Xattrs = map[string]string{}
				}
				e.Xattrs[x] = v
				if xattrBytes += len(x) + len(v); xattrBytes > maxXattrBytes {
					return out, fmt.Errorf("%w: %q carries more than %d bytes of extended attributes", ErrLimit, name, maxXattrBytes)
				}
			}
		}
		if e.Type != TypeFile {
			if fn != nil {
				if err := fn(e, nil); err != nil {
					return out, err
				}
			} else {
				out = append(out, e)
			}
			continue
		}
		if h.Size < 0 || h.Size > lim.MaxFileBytes {
			return out, fmt.Errorf("%w: %q is %d bytes, limit %d", ErrLimit, name, h.Size, lim.MaxFileBytes)
		}
		total += h.Size
		if total > lim.MaxTotalBytes {
			return out, fmt.Errorf("%w: more than %d bytes of content", ErrLimit, lim.MaxTotalBytes)
		}
		e.Size, e.RealSize = h.Size, h.Size
		if v, ok := h.PAXRecords["DETONIX.realsize"]; ok {
			if real, err := strconv.ParseInt(v, 10, 64); err == nil && real > h.Size {
				e.RealSize, e.Truncated = real, true
			}
		}
		sum := sha256.New()
		body := io.TeeReader(tr, sum)
		if fn != nil {
			if err := fn(e, body); err != nil {
				return out, err
			}
		}
		// Whatever the callback left unread still counts towards the hash.
		if _, err := io.Copy(io.Discard, body); err != nil {
			return out, fmt.Errorf("read %q: %w", name, err)
		}
		e.SHA256 = hex.EncodeToString(sum.Sum(nil))
		if fn == nil { // a caller that streams has had the entry already; only a listing keeps it
			out = append(out, e)
		}
	}
}

// Kinds of change reported by Diff.
const (
	ChangeAdded    = "added"
	ChangeModified = "modified"
	ChangeDeleted  = "deleted"
	ChangeReplaced = "replaced" // a directory whose previous contents were discarded
)

// Change is one difference between the base image and the state a run left behind.
type Change struct {
	Path   string   `json:"path"`
	Change string   `json:"change"`
	Entry  TarEntry `json:"entry"`
}

// Diff interprets the entries of an overlay upper directory against the set of paths in the
// base image. Plain directories that merely contain changes are not changes themselves.
func Diff(entries []TarEntry, base map[string]bool) []Change {
	var out []Change
	for _, e := range entries {
		switch {
		case e.IsWhiteout():
			out = append(out, Change{e.Name, ChangeDeleted, e})
		case e.IsOpaque():
			out = append(out, Change{e.Name, ChangeReplaced, e})
		case e.Type == TypeDir:
			if !base[e.Name] {
				continue // implied by the files inside it
			}
		case base[e.Name]:
			out = append(out, Change{e.Name, ChangeModified, e})
		default:
			out = append(out, Change{e.Name, ChangeAdded, e})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
