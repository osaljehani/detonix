// Command b5-extract is spike B5: dirty a scratch disk in one microVM, read it back through a
// second "extractor" microVM over vsock, and check the result on the host without the host
// ever mounting the disk or creating a file from it.
package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type entry struct {
	Raw      string // name exactly as the guest sent it
	Type     byte
	Mode     int64
	Size     int64
	RealSize int64
	Link     string
	Major    int64
	Minor    int64
	SHA256   string
	Opaque   bool
	Head     []byte // first bytes, for content checks
}

const (
	maxEntries = 200_000
	maxBytes   = 4 << 30
)

// safeName reports whether a tar name stays inside the tree it describes.
func safeName(n string) bool {
	if n == "" || strings.HasPrefix(n, "/") || strings.ContainsRune(n, 0) {
		return false
	}
	for _, seg := range strings.Split(strings.TrimSuffix(n, "/"), "/") {
		if seg == ".." || seg == "." || seg == "" {
			return false
		}
	}
	return path.Clean(n) == strings.TrimSuffix(n, "/")
}

func parse(r io.Reader) (map[string]*entry, error) {
	out := map[string]*entry{}
	tr := tar.NewReader(r)
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, fmt.Errorf("tar: %w", err)
		}
		if len(out) >= maxEntries {
			return out, errors.New("entry limit reached")
		}
		if !safeName(h.Name) {
			return out, fmt.Errorf("unsafe name %q", h.Name)
		}
		e := &entry{Raw: h.Name, Type: h.Typeflag, Mode: h.Mode, Size: h.Size, Link: h.Linkname,
			Major: h.Devmajor, Minor: h.Devminor, RealSize: h.Size}
		if v, ok := h.PAXRecords["DETONIX.realsize"]; ok {
			e.RealSize, _ = strconv.ParseInt(v, 10, 64)
		}
		if h.PAXRecords["SCHILY.xattr.trusted.overlay.opaque"] == "y" {
			e.Opaque = true
		}
		if h.Typeflag == tar.TypeReg {
			total += h.Size
			if total > maxBytes {
				return out, errors.New("byte limit reached")
			}
			sum := sha256.New()
			var head bytes.Buffer
			if _, err := io.Copy(io.MultiWriter(sum, &limitedBuf{&head, 4096}), tr); err != nil {
				return out, fmt.Errorf("read %q: %w", h.Name, err)
			}
			e.SHA256 = hex.EncodeToString(sum.Sum(nil))
			e.Head = head.Bytes()
		}
		out[strings.TrimSuffix(h.Name, "/")] = e
	}
}

type limitedBuf struct {
	b *bytes.Buffer
	n int
}

func (l *limitedBuf) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		l.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func run(name string, args ...string) error {
	fmt.Printf("\n$ %s %s\n", name, strings.Join(args, " "))
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c.Run()
}

func main() {
	journal := flag.Bool("journal", false, "keep the ext4 journal on the scratch disk")
	flag.Parse()
	dir := "spikes/.cache/b5-work"
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		panic(err)
	}
	disk := filepath.Join(dir, "scratch.ext4")
	f, _ := os.Create(disk)
	_ = f.Truncate(2 << 30)
	f.Close()
	mk := []string{"-q", "-F", "-m", "0"}
	if !*journal {
		mk = append(mk, "-O", "^has_journal")
	}
	if out, err := exec.Command("mkfs.ext4", append(mk, disk)...).CombinedOutput(); err != nil {
		panic(fmt.Sprintf("mkfs: %v %s", err, out))
	}
	runvm := "spikes/.cache/runvm"

	if err := run(runvm, "-mode", "dirty", "-scratch", disk); err != nil {
		fmt.Println("FAIL dirty VM:", err)
		os.Exit(1)
	}

	sock := filepath.Join(dir, "v.sock")
	ln, err := net.Listen("unix", sock+"_5000")
	if err != nil {
		panic(err)
	}
	type result struct {
		m   map[string]*entry
		err error
		n   int64
		d   time.Duration
	}
	resc := make(chan result, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			resc <- result{err: err}
			return
		}
		defer c.Close()
		t0 := time.Now()
		cr := &countReader{r: c}
		m, err := parse(cr)
		resc <- result{m, err, cr.n, time.Since(t0)}
	}()
	if err := run(runvm, "-mode", "extract", "-scratch", disk, "-scratch-ro", "-vsock", sock, "-mem", "512"); err != nil {
		fmt.Println("FAIL extractor VM:", err)
		os.Exit(1)
	}
	var res result
	select {
	case res = <-resc:
	case <-time.After(5 * time.Second):
		fmt.Println("FAIL no tar stream received")
		os.Exit(1)
	}
	fmt.Printf("\nreceived %d entries, %.1f MiB in %.2fs (err=%v)\n", len(res.m), float64(res.n)/(1<<20), res.d.Seconds(), res.err)

	bad := 0
	check := func(name string, ok bool, detail string) {
		mark := "ok  "
		if !ok {
			mark, bad = "FAIL", bad+1
		}
		fmt.Printf("  %s %-44s %s\n", mark, name, detail)
	}
	m := res.m
	h := "home/dev/hostile/"
	get := func(k string) *entry {
		if e, ok := m[k]; ok {
			return e
		}
		return &entry{}
	}
	want := sha256.Sum256([]byte("plain\n"))
	check("stream parsed cleanly", res.err == nil, fmt.Sprint(res.err))
	check("plain file, correct hash", get(h+"normal.txt").SHA256 == hex.EncodeToString(want[:]), "")
	for _, n := range []string{"new\nline.txt", "-rf", " leading space", "...", "esc\x1b[31mred\x1b[0m", "rtl‮gnp.exe",
		"<script>alert(1)<\\script>.html", strings.Repeat("A", 255)} {
		_, ok := m[h+n]
		check("hostile name kept as data", ok, fmt.Sprintf("%.40q", n))
	}
	check("absolute symlink recorded, not followed", get(h+"link-abs").Type == tar.TypeSymlink && get(h+"link-abs").Link == "/etc/shadow", get(h+"link-abs").Link)
	check("traversal symlink recorded, not followed", get(h+"link-up").Type == tar.TypeSymlink, get(h+"link-up").Link)
	check("symlink loop recorded", get(h+"loop-a").Link == "loop-b" && get(h+"loop-b").Link == "loop-a", "")
	check("fifo recorded", get(h+"fifo").Type == tar.TypeFifo, "")
	cd := get(h + "chardev-null")
	check("char device recorded with numbers", cd.Type == tar.TypeChar && cd.Major == 1 && cd.Minor == 3, fmt.Sprintf("%d:%d", cd.Major, cd.Minor))
	bd := get(h + "blockdev-sda")
	check("block device recorded with numbers", bd.Type == tar.TypeBlock && bd.Major == 8 && bd.Minor == 0, fmt.Sprintf("%d:%d", bd.Major, bd.Minor))
	check("setuid bit visible", get(h+"setuid-sh").Mode&0o4000 != 0, fmt.Sprintf("%o", get(h+"setuid-sh").Mode))
	sp := get(h + "sparse-8g")
	check("8 GiB sparse file capped", sp.RealSize == 8<<30 && sp.Size == 16<<20, fmt.Sprintf("real=%d sent=%d", sp.RealSize, sp.Size))
	check("120-deep path", m[h+"deep"+strings.Repeat("/d", 120)+"/bottom"] != nil, "")
	many := 0
	for k := range m {
		if strings.HasPrefix(k, h+"many/f") {
			many++
		}
	}
	check("3000 small files", many == 3000, strconv.Itoa(many))
	wh := get("etc/hostname")
	check("deleted base file seen as whiteout", wh.Type == tar.TypeChar && wh.Major == 0 && wh.Minor == 0, fmt.Sprintf("type=%c %d:%d", wh.Type, wh.Major, wh.Minor))
	check("replaced base dir seen as opaque", get("opt").Opaque, "")
	check("edited base file carries the edit", bytes.Contains(get("etc/passwd").Head, []byte("backdoor:x:0:0")), "")
	check("agent persistence file present", bytes.Contains(get("home/dev/.claude/settings.json").Head, []byte("SessionStart")), "")

	// The parser must refuse a stream that tries to escape, whatever the guest sends.
	for _, n := range []string{"../escape", "/abs", "a/../../b", "a//b", "./a", "ok/../x"} {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		_ = tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Size: 0, Mode: 0o644})
		tw.Close()
		_, err := parse(&buf)
		check("refuses unsafe tar name", err != nil, fmt.Sprintf("%q", n))
	}
	if bad > 0 {
		fmt.Printf("\nB5 FAIL: %d checks failed\n", bad)
		os.Exit(1)
	}
	fmt.Println("\nB5 PASS")
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
