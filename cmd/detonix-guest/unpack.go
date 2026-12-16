package main

import (
	"archive/tar"
	"errors"
	"io"
	"os"
	"path"
	"strings"
)

// mkdirAll creates a directory and its missing parents inside root, giving the ones it
// creates to uid:gid.
func mkdirAll(root *os.Root, dir string, uid, gid int) error {
	if dir == "." || dir == "" {
		return nil
	}
	cur := ""
	for _, part := range strings.Split(dir, "/") {
		cur = path.Join(cur, part)
		if _, err := root.Lstat(cur); err == nil {
			continue
		}
		if err := root.Mkdir(cur, 0o755); err != nil {
			return err
		}
		if uid >= 0 {
			_ = root.Lchown(cur, uid, gid)
		}
	}
	return nil
}

// unpack extracts a tar into dest. Every path is resolved inside dest by the kernel-backed
// os.Root, so an entry cannot name, or reach through a link to, anything outside it. Hard
// links and device nodes are not created. Entries that cannot be written are skipped: what
// arrives is hostile, and one bad entry should not hide the rest of the artifact.
// A negative uid leaves ownership alone.
func unpack(r io.Reader, dest string, uid, gid int) error {
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return err
	}
	defer root.Close()
	if uid >= 0 && dest != "/" {
		_ = os.Lchown(dest, uid, gid)
	}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := path.Clean(strings.TrimLeft(h.Name, "/"))
		if name == "." || name == ".." || strings.HasPrefix(name, "../") {
			continue
		}
		own := func() {
			if uid >= 0 {
				_ = root.Lchown(name, uid, gid)
			}
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if mkdirAll(root, name, uid, gid) == nil {
				_ = root.Chmod(name, os.FileMode(h.Mode&0o777)|0o700)
			}
		case tar.TypeReg:
			if mkdirAll(root, path.Dir(name), uid, gid) != nil {
				continue
			}
			f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(h.Mode&0o777))
			if err != nil {
				continue
			}
			_, cerr := io.Copy(f, tr)
			f.Close()
			if cerr != nil {
				return cerr
			}
			_ = root.Chmod(name, os.FileMode(h.Mode&0o777))
			own()
		case tar.TypeSymlink:
			if mkdirAll(root, path.Dir(name), uid, gid) != nil {
				continue
			}
			if root.Symlink(h.Linkname, name) == nil {
				own()
			}
		}
	}
}
