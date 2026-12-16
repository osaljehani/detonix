package main

import (
	"archive/tar"
	"bufio"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/osaljehani/detonix/internal/guestproto"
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
	bw := bufio.NewWriterSize(conn, 1<<20)
	tw := tar.NewWriter(bw)
	root := "/run/disk/upper"
	n := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entry: skip, keep going
		}
		rel, _ := filepath.Rel(root, p)
		if rel == "." {
			return nil
		}
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		link := ""
		if fi.Mode()&os.ModeSymlink != 0 {
			link, _ = os.Readlink(p)
		}
		h, err := tar.FileInfoHeader(fi, link)
		if err != nil {
			return nil // sockets and other types tar cannot represent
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
			send = fi.Size()
			if send > maxFileContent {
				h.PAXRecords["DETONIX.realsize"] = strconv.FormatInt(fi.Size(), 10)
				send = maxFileContent
			}
		}
		h.Size = send
		must("tar header", tw.WriteHeader(h))
		if send > 0 {
			f, err := os.Open(p)
			if err != nil {
				_, err = io.CopyN(tw, zeroReader{}, send)
				must("tar pad", err)
			} else {
				nw, _ := io.CopyN(tw, f, send)
				f.Close()
				if nw < send { // file shrank or read failed: keep the stream well-formed
					_, err = io.CopyN(tw, zeroReader{}, send-nw)
					must("tar pad", err)
				}
			}
		}
		n++
		return nil
	})
	must("walk", err)
	must("tar close", tw.Close())
	must("flush", bw.Flush())
	conn.Close()
	say("EXTRACT-OK entries=%d", n)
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
