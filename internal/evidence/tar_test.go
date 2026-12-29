package evidence

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

type th = tar.Header

func buildTar(t *testing.T, entries ...any) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := 0; i < len(entries); i += 2 {
		h := entries[i].(*th)
		body := entries[i+1].(string)
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeReg && h.Size == 0 {
			h.Size = int64(len(body))
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	return &buf
}

func collect(t *testing.T, r io.Reader, lim TarLimits) ([]TarEntry, map[string]string, error) {
	t.Helper()
	var es []TarEntry
	contents := map[string]string{}
	err := ReadTar(r, lim, func(e TarEntry, content io.Reader) error {
		if content != nil {
			b, _ := io.ReadAll(content)
			contents[e.Name] = string(b)
		}
		es = append(es, e)
		return nil
	})
	return es, contents, err
}

func TestReadTarReturnsCleanNamesAndContent(t *testing.T) {
	buf := buildTar(t,
		&th{Name: "./", Typeflag: tar.TypeDir}, "",
		&th{Name: "./skill/SKILL.md"}, "hello",
		&th{Name: "skill/scripts/", Typeflag: tar.TypeDir}, "",
	)
	es, contents, err := collect(t, buf, DefaultTarLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 2 || es[0].Name != "skill/SKILL.md" || es[1].Name != "skill/scripts" || es[1].Type != TypeDir {
		t.Fatalf("unexpected entries: %+v", es)
	}
	if contents["skill/SKILL.md"] != "hello" {
		t.Fatalf("content = %q", contents["skill/SKILL.md"])
	}
}

func TestReadTarRejectsNamesThatEscape(t *testing.T) {
	for _, name := range []string{"../escape", "/etc/passwd", "a/../../b", "a/../b", ".."} {
		buf := buildTar(t, &th{Name: name}, "x")
		_, _, err := collect(t, buf, DefaultTarLimits)
		if !errors.Is(err, ErrUnsafeName) {
			t.Errorf("name %q: err = %v, want ErrUnsafeName", name, err)
		}
	}
}

// Names the tar writer refuses to produce can still arrive from a hostile stream.
func TestCleanNameRejectsNulAndEmpty(t *testing.T) {
	for _, name := range []string{"nul\x00byte", ""} {
		if _, err := CleanName(name); !errors.Is(err, ErrUnsafeName) {
			t.Errorf("name %q: err = %v, want ErrUnsafeName", name, err)
		}
	}
	for in, want := range map[string]string{"./a/b/": "a/b", "a//b": "a/b", "...": "...", "-rf": "-rf", "./": ""} {
		if got, err := CleanName(in); err != nil || got != want {
			t.Errorf("CleanName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestReadTarRecordsLinksWithoutFollowingThem(t *testing.T) {
	buf := buildTar(t,
		&th{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"}, "",
		&th{Name: "hard", Typeflag: tar.TypeLink, Linkname: "../../outside"}, "",
	)
	es, contents, err := collect(t, buf, DefaultTarLimits)
	if err != nil {
		t.Fatal(err)
	}
	if es[0].Type != TypeSymlink || es[0].Linkname != "/etc/shadow" || es[1].Type != TypeHardlink || es[1].Linkname != "../../outside" {
		t.Fatalf("links not recorded as data: %+v", es)
	}
	if len(contents) != 0 {
		t.Fatalf("a link produced content: %v", contents)
	}
}

func TestReadTarRecordsDevicesAndOverlayMarkers(t *testing.T) {
	buf := buildTar(t,
		&th{Name: "etc/hostname", Typeflag: tar.TypeChar, Devmajor: 0, Devminor: 0}, "",
		&th{Name: "dev/sda", Typeflag: tar.TypeBlock, Devmajor: 8, Devminor: 0}, "",
		&th{Name: "opt/", Typeflag: tar.TypeDir, PAXRecords: map[string]string{"SCHILY.xattr.trusted.overlay.opaque": "y"}}, "",
		&th{Name: "big", Size: 4, PAXRecords: map[string]string{"DETONIX.realsize": "8589934592"}}, "data",
	)
	es, _, err := collect(t, buf, DefaultTarLimits)
	if err != nil {
		t.Fatal(err)
	}
	if !es[0].IsWhiteout() || es[1].IsWhiteout() || es[1].Major != 8 {
		t.Errorf("device handling wrong: %+v %+v", es[0], es[1])
	}
	if !es[2].IsOpaque() {
		t.Errorf("opaque directory not recognised: %+v", es[2])
	}
	if !es[3].Truncated || es[3].RealSize != 8589934592 || es[3].Size != 4 {
		t.Errorf("truncation not recorded: %+v", es[3])
	}
}

func TestReadTarEnforcesLimits(t *testing.T) {
	small := TarLimits{MaxEntries: 2, MaxTotalBytes: 10, MaxFileBytes: 6, MaxNameBytes: 16}
	cases := map[string]*bytes.Buffer{
		"entries": buildTar(t, &th{Name: "a"}, "1", &th{Name: "b"}, "1", &th{Name: "c"}, "1"),
		"total":   buildTar(t, &th{Name: "a"}, "123456", &th{Name: "b"}, "123456"),
		"file":    buildTar(t, &th{Name: "a"}, "1234567"),
		"name":    buildTar(t, &th{Name: strings.Repeat("n", 17)}, "1"),
		// Members that name the root are not reported, but reading them costs the same.
		"root entries": buildTar(t, &th{Name: "./", Typeflag: tar.TypeDir}, "", &th{Name: "./", Typeflag: tar.TypeDir}, "", &th{Name: "./", Typeflag: tar.TypeDir}, ""),
	}
	for what, buf := range cases {
		_, _, err := collect(t, buf, small)
		if !errors.Is(err, ErrLimit) {
			t.Errorf("%s limit: err = %v, want ErrLimit", what, err)
		}
	}
}

func TestReadTarHashesContentEvenWhenCallerDoesNotReadIt(t *testing.T) {
	buf := buildTar(t, &th{Name: "f"}, "hello")
	var got TarEntry
	err := ReadTar(buf, DefaultTarLimits, func(e TarEntry, _ io.Reader) error { got = e; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if got.SHA256 != "" {
		t.Fatalf("hash is only known after the content is consumed; got %q in callback", got.SHA256)
	}
	es, err := ListTar(bytes.NewReader(buildTar(t, &th{Name: "f"}, "hello").Bytes()), DefaultTarLimits)
	if err != nil || es[0].SHA256 != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" {
		t.Fatalf("ListTar: %v %+v", err, es)
	}
}

func TestDiffClassifiesAgainstBaseImage(t *testing.T) {
	base := map[string]bool{"etc/passwd": true, "etc/hostname": true, "opt": true}
	entries := []TarEntry{
		{Name: "etc/passwd", Type: TypeFile, SHA256: "aa"},
		{Name: "home/dev/new.txt", Type: TypeFile, SHA256: "bb"},
		{Name: "etc/hostname", Type: TypeChar},
		{Name: "opt", Type: TypeDir, Xattrs: map[string]string{"trusted.overlay.opaque": "y"}},
		{Name: "home", Type: TypeDir},
	}
	d := Diff(entries, base)
	want := map[string]string{"etc/passwd": ChangeModified, "home/dev/new.txt": ChangeAdded, "etc/hostname": ChangeDeleted, "opt": ChangeReplaced}
	if len(d) != len(want) {
		t.Fatalf("got %d changes, want %d: %+v", len(d), len(want), d)
	}
	for _, c := range d {
		if want[c.Path] != c.Change {
			t.Errorf("%s: change %q, want %q", c.Path, c.Change, want[c.Path])
		}
	}
}
