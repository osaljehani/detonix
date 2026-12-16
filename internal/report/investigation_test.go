package report

import (
	"bytes"
	"strings"
	"testing"

	dom "golang.org/x/net/html"

	"github.com/osaljehani/detonix/internal/detect"
	"github.com/osaljehani/detonix/internal/evidence"
	"github.com/osaljehani/detonix/internal/static"
)

// Check the parsed document, including duplicate IDs and links into hidden panels.
func checkLinks(t *testing.T, out string) {
	t.Helper()
	doc, err := dom.Parse(strings.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	var links []string
	for n := range doc.Descendants() {
		if n.Type != dom.ElementNode {
			continue
		}
		switch n.Data {
		case "script", "iframe", "img", "object", "form", "base", "svg":
			t.Errorf("unexpected active element %s", n.Data)
		}
		for _, a := range n.Attr {
			switch a.Key {
			case "id":
				if ids[a.Val] {
					t.Errorf("duplicate ID %q", a.Val)
				}
				ids[a.Val] = true
			case "href":
				links = append(links, a.Val)
			case "src", "onerror", "onclick":
				t.Errorf("unexpected attribute %q", a.Key)
			}
		}
	}
	for _, href := range links {
		if !strings.HasPrefix(href, "#") || !ids[href[1:]] {
			t.Errorf("invalid internal link %q", href)
		}
	}
}

func TestInvestigationLinks(t *testing.T) {
	r := sample()
	r.Static.Previews = []static.Preview{
		{Path: "run.sh", Lines: []string{"#!/bin/sh", "unique-preview-text", hostile}},
		{Path: "SKILL.md", Lines: []string{"# Skill"}},
		{Path: hostile, Lines: []string{"</bdi></code></pre>" + hostile}},
	}
	r.Static.Findings = append(r.Static.Findings, static.Finding{File: "run.sh", Line: 99}, static.Finding{File: "absent.md", Line: 1})
	r.SourceRoots = map[string]string{"/installed": "."}
	r.Evidence[7].Actor["cmdline"] = "sh /installed/run.sh"
	r.Result.Findings = append(r.Result.Findings, detect.Finding{RuleID: "second", Events: []int64{7}})
	r.Observe(r.Evidence[7])
	r.Observe(r.Evidence[9])
	out := html(t, r)
	checkLinks(t, out)
	for _, want := range []string{
		`href="#finding-0"`, `href="#event-9"`, `href="#proof-7"`, `href="#file-1"`,
		`href="#file-1-L3">run.sh:3`, `href="#lead-0"`, `href="#file-2">Source`,
		`href="#finding-0">DTX-EXFIL-HTTP (related)`, `href="#finding-1">second`,
		"outside preview", "unique-preview-text", "absent.md:1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Count(out, `id="proof-7"`) != 1 || strings.Contains(out, `href="#file-1-L99"`) {
		t.Fatal("bad evidence or source target")
	}
	var buf bytes.Buffer
	if err := r.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "unique-preview-text") {
		t.Fatal("preview leaked into JSON")
	}
}

func TestBoundedTimelineKeepsLateCitations(t *testing.T) {
	var r Report
	for i := 1; i <= timelineLimit+2; i++ {
		r.Observe(evidence.Event{Seq: int64(i)})
	}
	const last = timelineLimit + 2
	r.Evidence = bySeq([]evidence.Event{{Seq: last}, {Seq: 2}})
	r.Result.Findings = []detect.Finding{{Events: []int64{last}, Related: []int64{2}}}
	v := r.investigate(r.findings())
	if len(v.Events) != timelineLimit+1 || v.Events[timelineLimit].Seq != last || len(v.Proofs) != 2 || v.Proofs[0].Seq != 2 {
		t.Fatal("missing, repeated or unsorted citations")
	}
}

func TestSourceMatchUsesInstallationPathsOnly(t *testing.T) {
	r := Report{SourceRoots: map[string]string{"/skills/demo": "nested"}}
	e := evidence.Event{Source: "sensor", Phase: "artifact", Target: map[string]any{"path": "/skills/demo/run.sh"}}
	if got := r.archivePath(e); got != "nested/run.sh" {
		t.Fatalf("archive path = %q", got)
	}
	for _, p := range []string{"/skills/other/run.sh", "/skills/demo2/run.sh", "run.sh", "/skills/demo/../run.sh"} {
		e.Target["path"] = p
		if r.archivePath(e) != "" {
			t.Errorf("unexpected source for %q", p)
		}
	}
	e.Phase = "baseline"
	e.Target["path"] = "/skills/demo/run.sh"
	if r.archivePath(e) != "" {
		t.Fatal("matched a baseline path")
	}
}

func TestTimelineWithoutFindings(t *testing.T) {
	var r Report
	r.Observe(evidence.Event{Seq: 1, Source: "gateway.dns", Type: "dns_query"})
	out := html(t, r)
	checkLinks(t, out)
	if !strings.Contains(out, `id="event-1"`) || strings.Contains(out, `href="#proof-1"`) {
		t.Fatal("bad clean timeline")
	}
}
