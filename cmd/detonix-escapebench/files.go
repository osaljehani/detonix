package main

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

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

// decodeLines joins base64 output lines and decodes them, refusing more than limit encoded
// bytes.
func decodeLines(lines []string, limit int) ([]byte, error) {
	size := 0
	for _, l := range lines {
		if size += len(l); size > limit {
			return nil, errTooMuchOutput
		}
	}
	return base64.StdEncoding.DecodeString(strings.Join(lines, ""))
}
