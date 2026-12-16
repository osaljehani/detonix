// Package report renders a finished run for a person (HTML) and for tools (JSON). Everything
// it shows comes from a hostile artifact, so the HTML is static, every value is escaped by
// html/template, nothing from the evidence is ever turned into a link, and a content security
// policy forbids scripts, network loads and forms outright.
package report

import (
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
	Manifest evidence.Manifest
	Status   string // complete, failed, aborted
	Note     string
	Duration time.Duration
	Replayed bool
	Result   detect.Result
	Static   static.Result
	Usage    infer.Usage
	Evidence map[int64]evidence.Event // the events findings refer to, by sequence number (more is fine)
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
	Report
	Findings     []finding
	VerdictClass string
	Spend        string
	DurationText string
	CoverageText string
	Clean        bool
	Digest       string
}

var page = template.Must(template.New("report").Parse(pageHTML))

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
	return page.Execute(w, v)
}

const pageHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Detonix report {{.Manifest.RunID}}</title>
<style>
:root{--bg:#f7f6f3;--card:#fff;--ink:#1c1b19;--dim:#6b6861;--line:#e3e0d9;--bad:#b3261e;--warn:#9a5b00;--ok:#1f6b3a;--unknown:#4a5568;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{--bg:#141413;--card:#1d1c1a;--ink:#ecebe6;--dim:#a09c93;--line:#33312d;--bad:#ff8a80;--warn:#f0b35a;--ok:#7fd59b;--unknown:#a3b1c6}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1060px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:15px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--dim);margin:0 0 12px}
h2{font-size:18px;margin:36px 0 12px}
h3{font-size:15px;margin:0}
.verdict{border-left:6px solid var(--unknown);background:var(--card);padding:18px 22px;border-radius:6px}
.verdict.bad{border-color:var(--bad)}.verdict.warn{border-color:var(--warn)}.verdict.ok{border-color:var(--ok)}
.verdict strong{display:block;font-size:28px;line-height:1.2}
.bad strong,.sev.critical,.sev.high{color:var(--bad)}.warn strong,.sev.medium{color:var(--warn)}.ok strong{color:var(--ok)}
.verdict p{margin:8px 0 0;color:var(--dim)}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 18px;margin:16px 0 0}
dt{color:var(--dim)}dd{margin:0;overflow-wrap:anywhere}
.card{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:16px 18px;margin:12px 0}
.sev{font:600 12px/1 var(--mono);text-transform:uppercase;letter-spacing:.06em;margin-right:8px}
.rule{font:12px var(--mono);color:var(--dim);margin-left:8px}
.sum{margin:8px 0;overflow-wrap:anywhere}
.desc{color:var(--dim);margin:8px 0}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px;margin-top:8px}
th{text-align:left;color:var(--dim);font-weight:500;border-bottom:1px solid var(--line);padding:6px 10px 6px 0;white-space:nowrap}
td{vertical-align:top;border-bottom:1px solid var(--line);padding:6px 10px 6px 0;overflow-wrap:anywhere}
td.m,code{font-family:var(--mono);font-size:12.5px}
td.n{white-space:nowrap;overflow-wrap:normal}
.cap{color:var(--dim);font-size:13px;margin:12px 0 0}
ul{margin:6px 0;padding-left:20px}li{overflow-wrap:anywhere}
.none{color:var(--dim)}
</style>
</head>
<body>
<main>
<h1>Detonix detonation report</h1>
<section class="verdict {{.VerdictClass}}">
<strong>{{.Result.Verdict}}</strong>
{{if .Clean}}<p>Nothing malicious was seen in {{.CoverageText}}{{if .Result.Coverage.Baseline}}, compared against a clean baseline{{end}}. This is not proof that the artifact is safe: it describes what happened in this run only.</p>{{end}}
{{if not .Result.Coverage.Complete}}<p>The run did not finish everything that was planned, so absence of a finding means little.</p>{{end}}
{{if .Note}}<p>{{.Note}}</p>{{end}}
<dl>
<dt>Artifact</dt><dd>{{.Manifest.Artifact.Source}} <span class="rule">{{.Manifest.Artifact.Kind}}{{if .Manifest.Artifact.Commit}} @ {{.Manifest.Artifact.Commit}}{{end}}</span></dd>
<dt>Artifact digest</dt><dd><code>{{.Manifest.Artifact.Digest}}</code></dd>
<dt>Run</dt><dd><code>{{.Manifest.RunID}}</code>{{if .Manifest.ParentRun}} (rerun of <code>{{.Manifest.ParentRun}}</code>){{end}}{{if .Replayed}} · inference replayed from the recording{{end}} · {{.Status}} in {{.DurationText}}</dd>
<dt>Agent and model</dt><dd>Claude Code {{.Manifest.Guest.ClaudeCodeVersion}} · {{.Manifest.Model}} · profile {{.Manifest.Profile}}</dd>
<dt>Inference</dt><dd>{{.Usage.Requests}} requests · {{.Usage.InputTokens}} tokens in · {{.Usage.OutputTokens}} tokens out · {{.Spend}}</dd>
</dl>
</section>

<h2>Findings</h2>
{{range .Findings}}
<section class="card">
<h3><span class="sev {{.Severity}}">{{.Severity}}</span>{{.Title}}<span class="rule">{{.RuleID}}</span></h3>
<p class="sum">{{.Summary}}</p>
{{if .Description}}<p class="desc">{{.Description}}</p>{{end}}
{{template "rows" .Evidence}}
{{if .Related}}<p class="cap">Related: who read the secrets involved</p>{{template "rows" .Related}}{{end}}
{{if gt .Count (len .Evidence)}}<p class="cap">Showing {{len .Evidence}} of {{.Count}} matching events. The full list is in the event log.</p>{{end}}
</section>
{{else}}<p class="none">No rule matched.</p>{{end}}

<h2>Coverage</h2>
<section class="card">
<dl>
<dt>Scenarios</dt><dd>{{.CoverageText}} run ({{range $i, $s := .Manifest.Scenarios}}{{if $i}}, {{end}}{{$s}}{{end}})</dd>
<dt>Baseline</dt><dd>{{if .Result.Coverage.Baseline}}the same scenarios were first run without the artifact{{else}}not run{{end}}</dd>
<dt>Guest sensor</dt><dd>{{if .Result.Coverage.SensorOK}}recording{{else}}not recording{{end}}{{if .Result.Coverage.SensorDrops}} · {{.Result.Coverage.SensorDrops}} events dropped{{end}}</dd>
<dt>Events recorded</dt><dd>{{.Result.Coverage.Events}}</dd>
<dt>Network</dt><dd>{{.Manifest.Policy.NetworkMode}}: nothing left the sandbox except inference requests</dd>
</dl>
{{if .Result.Coverage.Notes}}<ul>{{range .Result.Coverage.Notes}}<li>{{.}}</li>{{end}}</ul>{{end}}
</section>

<h2>Observed behaviour</h2>
<section class="card">
<dl>
<dt>Capabilities</dt><dd>{{range $i, $s := .Result.Capabilities.Observed}}{{if $i}}, {{end}}{{$s}}{{else}}<span class="none">none flagged</span>{{end}}</dd>
<dt>Hosts contacted</dt><dd>{{range .Result.Capabilities.NetworkHosts}}<code>{{.}}</code> {{else}}<span class="none">none</span>{{end}}</dd>
<dt>Planted secrets read</dt><dd>{{range .Result.Capabilities.CanariesRead}}<code>{{.}}</code> {{else}}<span class="none">none</span>{{end}}</dd>
<dt>Programs run</dt><dd>{{len .Result.Capabilities.Executables}} distinct</dd>
<dt>Files written</dt><dd>{{len .Result.Capabilities.FilesWritten}} distinct</dd>
</dl>
</section>

<h2>Static analysis</h2>
<section class="card">
<p class="cap">Read from the artifact without running it. These are leads, not findings: the verdict above comes only from what happened during the run.</p>
<div class="scroll"><table><tr><th>Component</th><th>Name</th><th>Path</th><th>Detail</th></tr>
{{range .Static.Components}}<tr><td>{{.Kind}}</td><td>{{.Name}}</td><td class="m">{{.Path}}</td><td class="m">{{.Detail}}</td></tr>{{else}}<tr><td colspan="4" class="none">No skill, plugin, hook or MCP server was recognised.</td></tr>{{end}}
</table></div>
{{if .Static.Findings}}<div class="scroll"><table><tr><th>Severity</th><th>Lead</th><th>Where</th><th>Text</th></tr>
{{range .Static.Findings}}<tr><td><span class="sev {{.Severity}}">{{.Severity}}</span></td><td>{{.Title}}</td><td class="m">{{.File}}:{{.Line}}</td><td class="m">{{.Excerpt}}</td></tr>{{end}}
</table></div>{{end}}
{{if .Static.Truncated}}<p class="cap">The artifact produced more leads or addresses than a report holds; the lists here are cut short.</p>{{end}}
{{if .Static.URLs}}<p class="cap">Addresses mentioned in the artifact (shown as text, never linked)</p><ul>{{range .Static.URLs}}<li><code>{{.}}</code></li>{{end}}</ul>{{end}}
</section>

<h2>Reproducing this run</h2>
<section class="card">
<dl>
<dt>Manifest digest</dt><dd><code>{{.Digest}}</code></dd>
<dt>Guest kernel</dt><dd><code>{{.Manifest.Guest.KernelDigest}}</code></dd>
<dt>Guest image</dt><dd><code>{{.Manifest.Guest.RootfsDigest}}</code></dd>
<dt>Firecracker</dt><dd>{{.Manifest.Guest.FirecrackerVersion}}</dd>
<dt>Rerun</dt><dd><code>detonix rerun {{.Manifest.RunID}} --replay</code> repeats the run from the recorded inference, offline and at no cost.</dd>
</dl>
</section>
</main>
</body>
</html>
{{define "rows"}}{{if .}}<div class="scroll"><table><tr><th>#</th><th>Time</th><th>Phase</th><th>Source</th><th>Who</th><th>What</th><th>Outcome</th><th>Detail</th></tr>
{{range .}}<tr><td class="m n">{{.Seq}}</td><td class="m n">{{.Time}}</td><td class="n">{{.Phase}}{{if .Scenario}} / {{.Scenario}}{{end}}</td><td class="n">{{.Source}}<br>{{.Type}}</td><td class="m">{{.Actor}}</td><td class="m">{{.Target}}</td><td class="n">{{.Outcome}}</td><td class="m">{{.Detail}}</td></tr>{{end}}
</table></div>{{end}}{{end}}`
