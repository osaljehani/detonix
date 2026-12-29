package ingest

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/osaljehani/detonix/internal/evidence"
)

// fetchLimit is the default intake limits with the wire budget set to n bytes.
func fetchLimit(n int64) Limits {
	lim := DefaultLimits()
	lim.MaxFetchBytes = n
	return lim
}

// httpsServer serves h over TLS and makes git fetches in this package trust it.
func httpsServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	old := baseTransport
	baseTransport = srv.Client().Transport
	t.Cleanup(func() { baseTransport = old })
	return srv
}

// gitServer commits files to a bare repository and serves it with git's own smart-HTTP
// backend over TLS, the way a forge would. It returns the repository URL.
func gitServer(t *testing.T, files map[string][]byte) string {
	t.Helper()
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	root := t.TempDir()
	work := filepath.Join(root, "work")
	for name, content := range files {
		p := filepath.Join(work, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	env := append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com", "GIT_CONFIG_NOSYSTEM=1", "HOME="+root)
	for _, args := range [][]string{
		{"init", "-q", "-b", "main", work},
		{"-C", work, "add", "-A"},
		{"-C", work, "commit", "-q", "-m", "init"},
		{"clone", "-q", "--bare", work, filepath.Join(root, "repo.git")},
	} {
		cmd := exec.Command(gitBin, args...)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	srv := httpsServer(t, &cgi.Handler{Path: gitBin, Args: []string{"http-backend"},
		Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}})
	return srv.URL + "/repo.git"
}

func TestRepositoryIsFetchedOverHTTPS(t *testing.T) {
	files := map[string]string{"SKILL.md": "# skill", "scripts/run.sh": "echo hi"}
	content := map[string][]byte{}
	for k, v := range files {
		content[k] = []byte(v)
	}
	url := gitServer(t, content)
	art, err := FromGit(url, &bytes.Buffer{}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	fromDir, _ := FromDir(writeTree(t, files), &bytes.Buffer{}, DefaultLimits())
	if art.Kind != KindGit || len(art.Commit) != 40 || art.Digest != fromDir.Digest {
		t.Fatalf("kind=%s commit=%q digest match=%v", art.Kind, art.Commit, art.Digest == fromDir.Digest)
	}
}

func TestRedirectsStayOnTheSameHostAndOnHTTPS(t *testing.T) {
	first := httptest.NewRequest("GET", "https://forge.example/a.git", nil)
	for to, ok := range map[string]bool{
		"https://forge.example/b.git": true,
		"http://forge.example/a.git":  false, // the rest of the fetch would be in the clear
		"https://other.example/a.git": false,
		"http://other.example/a.git":  false,
	} {
		err := sameHostOnly(httptest.NewRequest("GET", to, nil), []*http.Request{first})
		if (err == nil) != ok {
			t.Errorf("redirect to %s: err = %v, want allowed = %v", to, err, ok)
		}
	}
}

func TestFetchStopsAtTheWireLimit(t *testing.T) {
	noise := make([]byte, 1<<20) // incompressible, so the pack is at least this big
	rand.Read(noise)
	url := gitServer(t, map[string][]byte{"SKILL.md": []byte("x"), "blob.bin": noise})
	_, err := FromGit(url, &bytes.Buffer{}, fetchLimit(256<<10))
	if !errors.Is(err, evidence.ErrLimit) {
		t.Fatalf("err = %v, want a limit error", err)
	}
}

func TestEndlessReferenceAdvertisementIsCutOff(t *testing.T) {
	srv := httpsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		fmt.Fprint(w, "001e# service=git-upload-pack\n0000")
		for i := 0; ; i++ {
			line := fmt.Sprintf("%040x refs/heads/b%09d", i+1, i)
			if i == 0 {
				line += "\x00side-band-64k ofs-delta"
			}
			line += "\n"
			if _, err := fmt.Fprintf(w, "%04x%s", len(line)+4, line); err != nil {
				return // the client hung up
			}
		}
	}))
	done := make(chan error, 1)
	go func() { _, err := FromGit(srv.URL+"/repo.git", &bytes.Buffer{}, fetchLimit(1<<20)); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, evidence.ErrLimit) {
			t.Fatalf("err = %v, want a limit error", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("an endless advertisement was read without limit")
	}
}

// packObject is one raw packfile entry: a type, the size its header declares, and the
// (uncompressed) body that follows.
type packObject struct {
	typ      int   // 3 blob, 6 ofs-delta
	declared int64 // size in the header; for a delta, the size of the delta data
	body     []byte
	base     int // ofs-delta: index of the base object in the pack
}

// rawPack assembles a packfile by hand, so that headers can claim what a hostile server would.
func rawPack(t *testing.T, objs ...packObject) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString("PACK")
	binary.Write(&buf, binary.BigEndian, uint32(2))
	binary.Write(&buf, binary.BigEndian, uint32(len(objs)))
	offsets := make([]int64, len(objs))
	for i, o := range objs {
		offsets[i] = int64(buf.Len())
		sz := o.declared
		b := byte(o.typ<<4) | byte(sz&15)
		sz >>= 4
		for sz != 0 {
			buf.WriteByte(b | 0x80)
			b = byte(sz & 127)
			sz >>= 7
		}
		buf.WriteByte(b)
		if o.typ == 6 {
			off := offsets[i] - offsets[o.base]
			enc := []byte{byte(off & 127)}
			for off >>= 7; off != 0; off >>= 7 {
				off--
				enc = append([]byte{0x80 | byte(off&127)}, enc...)
			}
			buf.Write(enc)
		}
		zw := zlib.NewWriter(&buf)
		zw.Write(o.body)
		zw.Close()
	}
	sum := sha1.Sum(buf.Bytes())
	buf.Write(sum[:])
	return buf.Bytes()
}

// varint is git's delta-header size encoding.
func varint(n int64) []byte {
	var out []byte
	for {
		b := byte(n & 127)
		n >>= 7
		if n == 0 {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

func TestPackChecksRefuseWhatWouldInflateTooFar(t *testing.T) {
	lim := Limits{MaxEntries: 100, MaxTotalBytes: 4 << 10, MaxFileBytes: 1 << 10, MaxFetchBytes: 1 << 20, FetchTimeout: time.Minute}
	small := packObject{typ: 3, declared: 5, body: []byte("hello")}
	delta := append(append(varint(5), varint(64<<20)...), 0x91, 0, 5) // copy 5 bytes from offset 0
	cases := map[string][]byte{
		// A few hundred bytes on the wire that claim, and would inflate to, far more.
		"object over the file limit": rawPack(t, packObject{typ: 3, declared: 64 << 10, body: make([]byte, 64<<10)}),
		// A tiny delta whose header says it rebuilds a huge object from a tiny base.
		"delta target over the file limit": rawPack(t, small, packObject{typ: 6, declared: int64(len(delta)), body: delta, base: 0}),
		// Objects each within the file limit, together far over the total.
		"objects over the total": rawPack(t,
			packObject{typ: 3, declared: 1 << 10, body: make([]byte, 1<<10)},
			packObject{typ: 3, declared: 1 << 10, body: bytes.Repeat([]byte{1}, 1<<10)},
			packObject{typ: 3, declared: 1 << 10, body: bytes.Repeat([]byte{2}, 1<<10)},
			packObject{typ: 3, declared: 1 << 10, body: bytes.Repeat([]byte{3}, 1<<10)},
			packObject{typ: 3, declared: 1 << 10, body: bytes.Repeat([]byte{4}, 1<<10)}),
	}
	// A header that claims far more objects than any tree within the entry limit needs.
	cases["too many objects"] = append([]byte("PACK\x00\x00\x00\x02"), 0x7f, 0xff, 0xff, 0xff)
	for name, pack := range cases {
		t.Run(name, func(t *testing.T) {
			if err := checkPack(bytes.NewReader(pack), lim); !errors.Is(err, evidence.ErrLimit) {
				t.Fatalf("err = %v, want a limit error", err)
			}
		})
	}
	if err := checkPack(bytes.NewReader(rawPack(t, small)), lim); err != nil {
		t.Fatalf("a pack within limits was refused: %v", err)
	}
}

// Sizes of the tip of real agent harnesses and AI tools, measured with a shallow clone in
// December 2026: pack bytes on the wire, files, content bytes, largest file. Intake is for
// these as well as for skills and plugins, so all of them must fit with room to grow.
var measuredRepositories = []struct {
	name                    string
	pack, files, total, max int64
}{
	{"openai/codex", 28 << 20, 11_284, 116 << 20, 2 << 20},
	{"All-Hands-AI/OpenHands", 18 << 20, 3_218, 39 << 20, 3 << 20},
	{"langchain-ai/langchain", 17 << 20, 3_195, 40 << 20, 5 << 20},
	{"microsoft/autogen", 23 << 20, 1_837, 47 << 20, 31 << 20},
	{"Significant-Gravitas/AutoGPT", 244 << 20, 14_526, 325 << 20, 15 << 20},
	{"run-llama/llama_index", 103 << 20, 9_753, 716 << 20, 15 << 20},
	{"continuedev/continue", 181 << 20, 3_058, 271 << 20, 26 << 20},
	{"vercel/ai", 42 << 20, 10_712, 97 << 20, 6 << 20},
	{"huggingface/transformers", 21 << 20, 6_436, 93 << 20, 1 << 20},
}

func TestLimitsFitRealAgentHarnessesWithRoomToGrow(t *testing.T) {
	const headroom = 4 / 3.0
	lim := DefaultLimits()
	for _, r := range measuredRepositories {
		if float64(r.pack)*headroom > float64(lim.MaxFetchBytes) || float64(r.files)*headroom > float64(lim.MaxEntries) ||
			float64(r.total)*headroom > float64(lim.MaxTotalBytes) || float64(r.max)*headroom > float64(lim.MaxFileBytes) {
			t.Errorf("%s (pack %d, %d files, %d bytes, largest %d) does not fit the default intake limits %+v",
				r.name, r.pack, r.files, r.total, r.max, lim)
		}
	}
}
