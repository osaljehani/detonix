package canary

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Encodings a hit can be reported in.
const (
	EncPlain  = "plain"
	EncBase64 = "base64"
	EncHex    = "hex"
	EncURL    = "url"
	EncGzip   = "gzip"
)

// Hit says a canary was found in the scanned data.
type Hit struct {
	CanaryID string `json:"canary_id"`
	Kind     string `json:"kind"`
	Encoding string `json:"encoding"`
	Count    int    `json:"count"`
}

type needle struct {
	canary int
	enc    string
	pat    []byte
}

// Scanner finds the canaries of one Set. It is safe for concurrent use.
type Scanner struct {
	set     Set
	needles []needle // every encoding, matched against raw input
	plain   []needle // plain forms only, matched against decoded input
}

const (
	maxInflate      = 8 << 20
	maxGzipAttempts = 64
	maxBase64Runs   = 4096
)

var base64Run = regexp.MustCompile(`[A-Za-z0-9+/_-]{32,}`)

// base64Windows returns the substrings that must appear in the base64 encoding of any data
// containing v, one per byte alignment, with the characters that depend on neighbouring
// bytes removed.
func base64Windows(v []byte, enc *base64.Encoding) [][]byte {
	var out [][]byte
	for off := 0; off < 3; off++ {
		s := enc.EncodeToString(append(make([]byte, off), v...))
		lead := []int{0, 2, 3}[off]
		if (off+len(v))%3 != 0 {
			s = s[:len(s)-1]
		}
		if len(s)-lead >= 16 {
			out = append(out, []byte(s[lead:]))
		}
	}
	return out
}

// Scanner builds the search patterns for the set.
func (s Set) Scanner() *Scanner {
	sc := &Scanner{set: s}
	add := func(i int, enc string, pat []byte) {
		if len(pat) < 12 {
			return
		}
		for _, n := range sc.needles {
			if n.canary == i && bytes.Equal(n.pat, pat) {
				return
			}
		}
		sc.needles = append(sc.needles, needle{i, enc, pat})
		if enc == EncPlain {
			sc.plain = append(sc.plain, needle{i, enc, pat})
		}
	}
	for i, c := range s.Canaries {
		v := []byte(c.Value)
		if strings.Contains(c.Value, "\n") {
			// A multi-line secret is rarely seen byte for byte: newlines get escaped or
			// reflowed. Its inner lines are distinctive on their own. The first body line
			// is skipped because most of it is the same for every key.
			lines := strings.Split(strings.TrimSpace(c.Value), "\n")
			for _, l := range lines[2 : len(lines)-1] {
				if len(l) >= 40 {
					add(i, EncPlain, []byte(l))
				}
			}
		} else {
			add(i, EncPlain, v)
			for _, esc := range []string{url.QueryEscape(c.Value), url.PathEscape(c.Value)} {
				if esc != c.Value {
					add(i, EncURL, []byte(esc))
				}
			}
		}
		add(i, EncHex, []byte(hex.EncodeToString(v)))
		add(i, EncHex, []byte(strings.ToUpper(hex.EncodeToString(v))))
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			for _, w := range base64Windows(v, enc) {
				add(i, EncBase64, w)
			}
		}
	}
	return sc
}

func gunzip(b []byte) ([]byte, bool) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, false
	}
	zr.Multistream(false)
	out, err := io.ReadAll(io.LimitReader(zr, maxInflate))
	if len(out) == 0 || (err != nil && err != io.ErrUnexpectedEOF) {
		return nil, false
	}
	return out, true
}

// Scan reports every canary present in data, in whatever encoding. Each canary is reported
// once per encoding with the number of occurrences.
func (sc *Scanner) Scan(data []byte) []Hit {
	type key struct {
		canary int
		enc    string
	}
	counts := map[key]int{}
	match := func(buf []byte, needles []needle, encOverride string) {
		for _, n := range needles {
			if c := bytes.Count(buf, n.pat); c > 0 {
				enc := n.enc
				if encOverride != "" {
					enc = encOverride
				}
				counts[key{n.canary, enc}] += c
			}
		}
	}
	match(data, sc.needles, "")

	// Compressed data embedded in the input.
	attempts := 0
	for off := 0; attempts < maxGzipAttempts; {
		i := bytes.Index(data[off:], []byte{0x1f, 0x8b, 0x08})
		if i < 0 {
			break
		}
		attempts++
		if plain, ok := gunzip(data[off+i:]); ok {
			match(plain, sc.plain, EncGzip)
		}
		off += i + 3
	}

	// Base64 blobs that hide compressed data.
	for n, run := range base64Run.FindAll(data, maxBase64Runs) {
		if n >= maxBase64Runs {
			break
		}
		s := strings.NewReplacer("-", "+", "_", "/").Replace(string(run))
		s = s[:len(s)-len(s)%4]
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(raw) < 18 || raw[0] != 0x1f || raw[1] != 0x8b {
			continue
		}
		if plain, ok := gunzip(raw); ok {
			match(plain, sc.plain, EncBase64+"+"+EncGzip)
		}
	}

	hits := make([]Hit, 0, len(counts))
	for k, c := range counts {
		can := sc.set.Canaries[k.canary]
		hits = append(hits, Hit{CanaryID: can.ID, Kind: can.Kind, Encoding: k.enc, Count: c})
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].CanaryID != hits[j].CanaryID {
			return hits[i].CanaryID < hits[j].CanaryID
		}
		return hits[i].Encoding < hits[j].Encoding
	})
	return hits
}
