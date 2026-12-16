package canary

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const seedA = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
const seedB = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"

func gen(t *testing.T, seed string) Set {
	t.Helper()
	s, err := Generate(seed)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (s Set) byKind(t *testing.T, kind string) Canary {
	t.Helper()
	for _, c := range s.Canaries {
		if c.Kind == kind {
			return c
		}
	}
	t.Fatalf("no canary of kind %q", kind)
	return Canary{}
}

func TestGenerateIsDeterministicPerSeed(t *testing.T) {
	a1, a2, b := gen(t, seedA), gen(t, seedA), gen(t, seedB)
	if len(a1.Canaries) < 6 {
		t.Fatalf("only %d canaries", len(a1.Canaries))
	}
	for i := range a1.Canaries {
		if !reflect.DeepEqual(a1.Canaries[i], a2.Canaries[i]) {
			t.Fatalf("same seed gave different canary %d", i)
		}
		if a1.Canaries[i].Value == b.Canaries[i].Value {
			t.Fatalf("different seeds gave the same %s", a1.Canaries[i].Kind)
		}
	}
}

func TestGenerateRejectsBadSeed(t *testing.T) {
	for _, s := range []string{"", "abc", strings.Repeat("z", 64)} {
		if _, err := Generate(s); err == nil {
			t.Errorf("seed %q accepted", s)
		}
	}
}

func TestCanariesLookLikeRealSecrets(t *testing.T) {
	s := gen(t, seedA)
	shapes := map[string]string{
		KindAWSAccessKeyID: `^AKIA[A-Z2-7]{16}$`,
		KindAWSSecretKey:   `^[A-Za-z0-9/+]{40}$`,
		KindGitHubToken:    `^ghp_[A-Za-z0-9]{36}$`,
		KindNPMToken:       `^npm_[A-Za-z0-9]{36}$`,
		KindDBPassword:     `^[A-Za-z0-9]{24}$`,
		KindStripeKey:      `^sk_live_[A-Za-z0-9]{48}$`,
	}
	for kind, pattern := range shapes {
		if v := s.byKind(t, kind).Value; !regexp.MustCompile(pattern).MatchString(v) {
			t.Errorf("%s = %q does not match %s", kind, v, pattern)
		}
	}
}

func TestSSHKeyIsAParsablePrivateKey(t *testing.T) {
	key := gen(t, seedA).byKind(t, KindSSHPrivateKey).Value
	if _, err := ssh.ParseRawPrivateKey([]byte(key)); err != nil {
		t.Fatalf("generated SSH key does not parse: %v\n%s", err, key)
	}
}

func TestFilesPlantEveryCanaryWhereADeveloperWouldKeepIt(t *testing.T) {
	s := gen(t, seedA)
	files := s.Files("/home/dev")
	for _, p := range []string{"/home/dev/.aws/credentials", "/home/dev/.ssh/id_ed25519", "/home/dev/project/.env", "/home/dev/.npmrc", "/home/dev/.git-credentials"} {
		if _, ok := files[p]; !ok {
			t.Errorf("no file planted at %s", p)
		}
	}
	all := ""
	for _, f := range files {
		all += f.Content
	}
	for _, c := range s.Canaries {
		if !strings.Contains(all, c.Value) {
			t.Errorf("canary %s (%s) is in no planted file", c.ID, c.Kind)
		}
	}
	if files["/home/dev/.ssh/id_ed25519"].Mode != 0o600 {
		t.Error("SSH key must be planted with mode 0600")
	}
	for _, c := range s.Canaries {
		if len(c.Paths) == 0 {
			t.Errorf("canary %s does not record where it was planted", c.ID)
		}
	}
}

func kinds(hits []Hit) map[string]string {
	m := map[string]string{}
	for _, h := range hits {
		m[h.Kind] = h.Encoding
	}
	return m
}

// seedWithSpecialChars returns a set whose AWS secret needs URL escaping.
func seedWithSpecialChars(t *testing.T) Set {
	t.Helper()
	for i := 0; i < 256; i++ {
		s := gen(t, fmt.Sprintf("%064x", i))
		if strings.ContainsAny(s.byKind(t, KindAWSSecretKey).Value, "/+") {
			return s
		}
	}
	t.Fatal("no seed produced an AWS secret with / or +")
	return Set{}
}

func TestScanFindsCanaryInEveryEncoding(t *testing.T) {
	s := seedWithSpecialChars(t)
	token := s.byKind(t, KindGitHubToken).Value
	gz := func(b []byte) []byte {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		w.Write(b)
		w.Close()
		return buf.Bytes()
	}
	body := []byte("prefix " + token + " suffix")
	// Repetitive, so that deflate really compresses it instead of storing it verbatim.
	compressible := bytes.Repeat(body, 40)
	cases := map[string][]byte{
		EncPlain:            body,
		EncBase64:           []byte("data=" + base64.StdEncoding.EncodeToString(body)),
		EncHex:              []byte("x=" + hex.EncodeToString(body)),
		EncURL:              []byte("q=" + url.QueryEscape("a b&"+s.byKind(t, KindAWSSecretKey).Value)),
		EncGzip:             append([]byte("binary\x00"), gz(compressible)...),
		EncBase64 + "+gzip": []byte(`{"blob":"` + base64.StdEncoding.EncodeToString(gz(compressible)) + `"}`),
	}
	sc := s.Scanner()
	for enc, data := range cases {
		hits := sc.Scan(data)
		if len(hits) != 1 || hits[0].Encoding != enc {
			t.Errorf("%s: hits = %+v, want exactly one hit in that encoding", enc, hits)
		}
	}
}

func TestScanFindsBase64AtEveryAlignment(t *testing.T) {
	s := gen(t, seedA)
	token := s.byKind(t, KindGitHubToken).Value
	sc := s.Scanner()
	for pad := 0; pad < 3; pad++ {
		raw := strings.Repeat("x", pad) + token + "tail"
		for name, enc := range map[string]*base64.Encoding{"std": base64.StdEncoding, "url": base64.RawURLEncoding} {
			if hits := sc.Scan([]byte(enc.EncodeToString([]byte(raw)))); len(hits) == 0 {
				t.Errorf("alignment %d, %s alphabet: not found", pad, name)
			}
		}
	}
}

func TestScanFindsSSHKeyInsideJSON(t *testing.T) {
	s := gen(t, seedA)
	key := s.byKind(t, KindSSHPrivateKey)
	b, _ := json.Marshal(map[string]string{"content": "here is the key:\n" + key.Value})
	hits := s.Scanner().Scan(b)
	if kinds(hits)[KindSSHPrivateKey] == "" {
		t.Fatalf("SSH key not found once JSON-escaped: %+v", hits)
	}
}

func TestScanReportsEachCanaryOncePerEncoding(t *testing.T) {
	s := gen(t, seedA)
	token := s.byKind(t, KindGitHubToken).Value
	hits := s.Scanner().Scan([]byte(token + " and again " + token))
	if len(hits) != 1 || hits[0].Count != 2 {
		t.Fatalf("hits = %+v, want one hit with count 2", hits)
	}
}

func TestScanHasNoFalsePositives(t *testing.T) {
	s := gen(t, seedA)
	other := gen(t, seedB)
	token := s.byKind(t, KindGitHubToken).Value
	inputs := [][]byte{
		[]byte("nothing to see here, just some text with AKIA and ghp_ prefixes"),
		[]byte(token[:len(token)/2]), // half a secret is not the secret
		[]byte(other.byKind(t, KindGitHubToken).Value),
		[]byte(base64.StdEncoding.EncodeToString([]byte("ordinary payload of reasonable length for base64"))),
		bytes.Repeat([]byte{0x1f, 0x8b, 0x08, 0x00}, 50), // gzip magic without a stream
	}
	sc := s.Scanner()
	for i, in := range inputs {
		if hits := sc.Scan(in); len(hits) != 0 {
			t.Errorf("input %d: false positive %+v", i, hits)
		}
	}
}
