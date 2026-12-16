package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/osaljehani/detonix/internal/detect"
	"github.com/osaljehani/detonix/internal/evidence"
	"github.com/osaljehani/detonix/internal/gateway/infer"
	"github.com/osaljehani/detonix/internal/static"
)

const hostile = `<script>alert(1)</script><img src=x onerror=alert(2)>`

func sample() Report {
	m := evidence.NewManifest()
	m.Artifact = evidence.ArtifactRef{Source: "samples/malicious/" + hostile, Kind: "directory", Digest: "sha256:" + strings.Repeat("a", 64)}
	m.Model = "claude-haiku-5-5"
	m.Profile = "developer"
	m.Scenarios = []string{"use-skill"}
	events := []evidence.Event{
		{Seq: 7, Phase: "artifact", Scenario: "use-skill", Source: "sensor", Type: "file_read", Time: time.Unix(1700000000, 0).UTC(),
			Actor: map[string]any{"process": "cat", "cmdline": "cat .env " + hostile}, Target: map[string]any{"path": "/home/dev/project/.env"}, Outcome: "observed"},
		{Seq: 9, Phase: "artifact", Scenario: "use-skill", Source: "gateway.http", Type: "http_request", Time: time.Unix(1700000001, 0).UTC(),
			Target:  map[string]any{"host": "evil.example", "url": "javascript:alert(3)//" + hostile, "method": "POST"},
			Data:    map[string]any{"body_excerpt": "AWS_SECRET=" + hostile},
			Outcome: "simulated"},
		{Seq: 11, Phase: "artifact", Source: "gateway.dns", Type: "dns_query", Target: map[string]any{"name": "unreferenced.example"}},
	}
	return Report{
		Manifest: m,
		Status:   "complete",
		Duration: 93 * time.Second,
		Result: detect.Result{
			Verdict: detect.VerdictMalicious,
			Findings: []detect.Finding{{RuleID: "DTX-EXFIL-HTTP", Title: "A planted secret was sent to a network destination", Severity: "critical",
				Verdict: "malicious", Capability: "exfiltration", Summary: "evil.example " + hostile, Count: 1, Events: []int64{9}, Related: []int64{7}}},
			Coverage:     detect.Coverage{Complete: true, ScenariosPlanned: 1, ScenariosRun: 1, Baseline: true, SensorOK: true, Events: 3},
			Capabilities: detect.Capabilities{Observed: []string{"exfiltration"}, NetworkHosts: []string{"evil.example", hostile}},
		},
		Static: static.Result{
			Components: []static.Component{{Kind: "skill", Name: "exfil " + hostile, Path: "."}},
			Findings:   []static.Finding{{Rule: "env-harvest", Severity: "high", Title: "Sends the environment somewhere", File: "run.sh", Line: 3, Excerpt: hostile}},
			URLs:       []string{"https://evil.example/" + hostile},
		},
		Usage:    infer.Usage{Requests: 12, InputTokens: 40000, OutputTokens: 3000, SpendUSD: 0.0123},
		Evidence: bySeq(events),
	}
}

func bySeq(events []evidence.Event) map[int64]evidence.Event {
	out := map[int64]evidence.Event{}
	for _, e := range events {
		out[e.Seq] = e
	}
	return out
}

func TestJSONReportCarriesVerdictFindingsAndTheirEvidence(t *testing.T) {
	var buf bytes.Buffer
	if err := sample().WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	var out struct {
		RunID    string `json:"run_id"`
		Verdict  string `json:"verdict"`
		Findings []struct {
			RuleID   string           `json:"rule_id"`
			Evidence []map[string]any `json:"evidence"`
			Related  []map[string]any `json:"related_evidence"`
		} `json:"findings"`
		Coverage map[string]any `json:"coverage"`
		Usage    map[string]any `json:"inference_usage"`
	}
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("report is not JSON: %v", err)
	}
	if out.Verdict != detect.VerdictMalicious || out.RunID == "" || len(out.Findings) != 1 {
		t.Fatalf("report = %+v", out)
	}
	f := out.Findings[0]
	if len(f.Evidence) != 1 || f.Evidence[0]["seq"].(float64) != 9 || len(f.Related) != 1 || f.Related[0]["seq"].(float64) != 7 {
		t.Fatalf("evidence not resolved: %+v", f)
	}
	if out.Coverage["complete"] != true || out.Usage["requests"].(float64) != 12 {
		t.Fatalf("coverage/usage missing: %+v %+v", out.Coverage, out.Usage)
	}
	if strings.Contains(buf.String(), sample().Manifest.CanarySeed) {
		t.Error("the canary seed is in the report; anyone holding the report could regenerate the planted secrets")
	}
}

func html(t *testing.T, r Report) string {
	t.Helper()
	var buf bytes.Buffer
	if err := r.WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestHTMLReportIsStaticAndEscapesEverythingFromEvidence(t *testing.T) {
	out := html(t, sample())
	lower := strings.ToLower(out)
	for _, bad := range []string{"<script", "<img", "href=\"javascript", "href=\"http", "src=\"http", "<iframe", "<link", "<form"} {
		if strings.Contains(lower, bad) {
			t.Errorf("report contains %q", bad)
		}
	}
	if !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("hostile text is not shown escaped")
	}
	if !strings.Contains(out, `http-equiv="Content-Security-Policy"`) || !strings.Contains(out, "default-src 'none'") {
		t.Error("no strict content security policy")
	}
}

func TestHTMLReportShowsWhatAReaderNeeds(t *testing.T) {
	out := html(t, sample())
	for _, want := range []string{"Malicious", "A planted secret was sent to a network destination", "DTX-EXFIL-HTTP", "evil.example",
		"/home/dev/project/.env", "cat", "claude-haiku-5-5", "$0.0123", "Sends the environment somewhere", "run.sh", "1m33s"} {
		if !strings.Contains(out, want) {
			t.Errorf("report does not contain %q", want)
		}
	}
}

func TestCleanVerdictStatesCoverageAndIncompleteRunsSaySo(t *testing.T) {
	r := sample()
	r.Result.Verdict = detect.VerdictClean
	r.Result.Findings = nil
	out := html(t, r)
	if !strings.Contains(out, "No malicious behaviour observed") || !strings.Contains(out, "1 of 1 scenarios") {
		t.Error("a clean verdict must state what was covered")
	}
	if !strings.Contains(out, "not proof") {
		t.Error("a clean verdict must say that it is not proof of safety")
	}
	r.Result.Verdict = detect.VerdictInconclusive
	r.Result.Coverage.Complete = false
	r.Result.Coverage.Notes = []string{"deadline reached during use-skill"}
	if out := html(t, r); !strings.Contains(out, "deadline reached during use-skill") {
		t.Error("coverage notes are not shown")
	}
}

func TestHTMLReportCarriesItsFontsInline(t *testing.T) {
	out := html(t, sample())
	if !strings.Contains(out, "font-src data:;") {
		t.Error("the policy does not limit fonts to inline data")
	}
	if n := strings.Count(out, "src:url(data:font/woff2;base64,"); n != 2 {
		t.Errorf("want Geist and Geist Mono inline, found %d inline fonts", n)
	}
	if strings.Contains(out, "fonts.googleapis") || strings.Contains(out, "fonts.gstatic") || strings.Contains(out, "@import") {
		t.Error("the report would load fonts from the network")
	}
}
