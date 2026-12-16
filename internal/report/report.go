// Package report renders a finished run for a person (HTML) and for tools (JSON). Everything
// it shows comes from a hostile artifact, so the HTML is static, every value is escaped by
// html/template, only generated fragment IDs are used as links, and a content security
// policy forbids scripts, network loads and forms outright.
package report

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/osaljehani/detonix/internal/detect"
	"github.com/osaljehani/detonix/internal/evidence"
	"github.com/osaljehani/detonix/internal/gateway/infer"
	"github.com/osaljehani/detonix/internal/static"
)

// Report is everything needed to render a run.
type Report struct {
	SourceRoots map[string]string // guest install directory -> archive directory
	timeline    []eventView
	Manifest    evidence.Manifest
	Status      string // complete, failed, aborted
	Note        string
	Duration    time.Duration
	Replayed    bool
	Result      detect.Result
	Static      static.Result
	Usage       infer.Usage
	Evidence    map[int64]evidence.Event // the events findings refer to, by sequence number (more is fine)
}

// EvidenceRow is one event, flattened for display.
type EvidenceRow struct {
	Seq      int64  `json:"seq"`
	Time     string `json:"time,omitempty"`
	Phase    string `json:"phase,omitempty"`
	Scenario string `json:"scenario,omitempty"`
	Source   string `json:"source"`
	Type     string `json:"type"`
	Actor    string `json:"actor,omitempty"`
	Target   string `json:"target,omitempty"`
	Outcome  string `json:"outcome,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

func str(m map[string]any, key string) string {
	switch v := m[key].(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		if v == float64(int64(v)) {
			return fmt.Sprint(int64(v))
		}
	}
	return fmt.Sprint(m[key])
}

func clip(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}

func row(e evidence.Event) EvidenceRow {
	r := EvidenceRow{Seq: e.Seq, Phase: e.Phase, Scenario: e.Scenario, Source: e.Source, Type: e.Type, Outcome: e.Outcome}
	if !e.Time.IsZero() {
		r.Time = e.Time.UTC().Format("15:04:05.000")
	}
	if p := str(e.Actor, "process"); p != "" {
		r.Actor = p
		if pid := str(e.Actor, "pid"); pid != "" {
			r.Actor += " (pid " + pid + ")"
		}
		if c := str(e.Actor, "cmdline"); c != "" && c != p {
			r.Actor += ": " + clip(c, 200)
		}
	}
	var t []string
	if m := str(e.Target, "method"); m != "" {
		t = append(t, m)
	}
	for _, k := range []string{"url", "host", "name", "path", "dst", "ip"} {
		if v := str(e.Target, k); v != "" {
			if (k == "dst" || k == "ip") && str(e.Target, "dst_port") != "" {
				v += ":" + str(e.Target, "dst_port")
			}
			t = append(t, clip(v, 300))
			break
		}
	}
	if d := str(e.Target, "dst"); d != "" && str(e.Target, "url") != "" {
		t = append(t, "(connection to "+d+")")
	}
	r.Target = strings.Join(t, " ")
	var d []string
	if list, ok := e.Data["canaries"].([]any); ok {
		kinds := map[string]bool{}
		for _, h := range list {
			if m, ok := h.(map[string]any); ok {
				kinds[str(m, "kind")+" ("+str(m, "encoding")+")"] = true
			}
		}
		var ks []string
		for k := range kinds {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		d = append(d, "planted secrets: "+strings.Join(ks, ", "))
	}
	if n := str(e.Data, "body_bytes"); n != "" && n != "0" {
		d = append(d, n+" bytes sent")
	}
	if x := str(e.Data, "body_excerpt"); x != "" {
		d = append(d, "body: "+clip(x, 300))
	}
	if x := str(e.Data, "reason"); x != "" {
		d = append(d, clip(x, 300))
	}
	r.Detail = strings.Join(d, "; ")
	return r
}

type finding struct {
	detect.Finding
	Evidence []EvidenceRow `json:"evidence"`
	Related  []EvidenceRow `json:"related_evidence,omitempty"`
}

func (r Report) findings() []finding {
	rows := func(seqs []int64) []EvidenceRow {
		out := []EvidenceRow{}
		for _, s := range seqs {
			if e, ok := r.Evidence[s]; ok {
				out = append(out, row(e))
			}
		}
		return out
	}
	out := []finding{}
	for _, f := range r.Result.Findings {
		out = append(out, finding{Finding: f, Evidence: rows(f.Events), Related: rows(f.Related)})
	}
	return out
}

// WriteJSON writes the machine-readable report. It leaves out the canary seed: the bundle's
// manifest has it, and a report is the thing people pass around.
func (r Report) WriteJSON(w io.Writer) error {
	m := r.Manifest
	doc := map[string]any{
		"schema_version":   1,
		"run_id":           m.RunID,
		"parent_run":       m.ParentRun,
		"created_at":       m.CreatedAt,
		"status":           r.Status,
		"note":             r.Note,
		"replayed":         r.Replayed,
		"duration_seconds": int64(r.Duration.Seconds()),
		"verdict":          r.Result.Verdict,
		"artifact":         m.Artifact,
		"guest":            m.Guest,
		"model":            m.Model,
		"profile":          m.Profile,
		"scenarios":        m.Scenarios,
		"network_mode":     m.Policy.NetworkMode,
		"manifest_digest":  m.Digest(),
		"findings":         r.findings(),
		"coverage":         r.Result.Coverage,
		"capabilities":     r.Result.Capabilities,
		"static":           r.Static,
		"inference_usage":  r.Usage,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

type view struct {
	investigation
	Report
	Findings     []finding
	VerdictClass string
	Spend        string
	DurationText string
	CoverageText string
	Clean        bool
	Digest       string
}

//go:embed report.html
var pageHTML string

// The brand fonts travel inside the report: it is read offline and may not load anything.
var (
	//go:embed fonts/Geist-latin.woff2
	geistSans []byte
	//go:embed fonts/GeistMono-latin.woff2
	geistMono []byte

	fontFaces = template.CSS(fontFace("Geist", geistSans) + fontFace("Geist Mono", geistMono))
)

// fontFace declares one variable-weight latin font as a data: URL. Other scripts fall back
// to the system fonts named after it in the stack.
func fontFace(family string, woff2 []byte) string {
	return fmt.Sprintf("@font-face{font-family:%q;font-style:normal;font-weight:100 900;font-display:swap;"+
		"src:url(data:font/woff2;base64,%s) format(\"woff2\");"+
		"unicode-range:U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD}\n",
		family, base64.StdEncoding.EncodeToString(woff2))
}

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"inc":       func(i int) int { return i + 1 },
	"fontfaces": func() template.CSS { return fontFaces },
}).Parse(pageHTML))

// WriteHTML writes the human-readable report.
func (r Report) WriteHTML(w io.Writer) error {
	c := r.Result.Coverage
	v := view{Report: r, Findings: r.findings(), Spend: fmt.Sprintf("$%.4f", r.Usage.SpendUSD),
		DurationText: r.Duration.Round(time.Second).String(), Digest: r.Manifest.Digest(),
		Clean:        r.Result.Verdict == detect.VerdictClean,
		CoverageText: fmt.Sprintf("%d of %d scenarios", c.ScenariosRun, c.ScenariosPlanned)}
	switch r.Result.Verdict {
	case detect.VerdictMalicious:
		v.VerdictClass = "bad"
	case detect.VerdictSuspicious:
		v.VerdictClass = "warn"
	case detect.VerdictClean:
		v.VerdictClass = "ok"
	default:
		v.VerdictClass = "unknown"
	}
	v.investigation = r.investigate(v.Findings)
	return page.Execute(w, v)
}
