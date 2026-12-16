package report

import (
	"path"
	"sort"
	"strings"

	"github.com/osaljehani/detonix/internal/detect"
	"github.com/osaljehani/detonix/internal/evidence"
	"github.com/osaljehani/detonix/internal/static"
)

// Keep the HTML usable even at the million-event log limit. Cited events
// outside this window are added separately from the verified evidence.
const timelineLimit = 10000

type eventView struct {
	EvidenceRow
	Category    string
	ArchivePath string
	FileID      int
	Proof       *proof
}

type citation struct {
	Index   int
	Rule    string
	Related bool
}

type proof struct {
	Links                                     []citation
	Hash, Parent, Command, BodyHash, FileHash string
}

type sourceView struct {
	static.Preview
	ID     int
	Events []int64
	Leads  []int
}

type leadView struct {
	static.Finding
	FileID  int
	HasLine bool
}

type investigation struct {
	Events     []eventView
	Proofs     []eventView
	Files      []sourceView
	Leads      []leadView
	Components []int
}

func category(e evidence.Event) string {
	switch {
	case e.Source == "gateway.infer":
		return "agent"
	case strings.HasPrefix(e.Source, "gateway.") || e.Type == "connect":
		return "network"
	case e.Source == "fs" || e.Type == "file_read" || e.Type == "file_write" || e.Type == "delete_rename":
		return "files"
	case e.Type == "exec" || e.Type == "priv":
		return "processes"
	default:
		return "other"
	}
}

// archivePath resolves an exact path in the installation plan. A path
// reference does not prove that the original bytes were executed.
func (r *Report) archivePath(e evidence.Event) string {
	if e.Phase != detect.PhaseArtifact || (e.Source != "sensor" && e.Source != "fs") {
		return ""
	}
	resolve := func(p string) string {
		if len(p) > 4096 || !path.IsAbs(p) || path.Clean(p) != p {
			return ""
		}
		for i := 1; i < len(p); i++ {
			if p[i] == '/' {
				if root, ok := r.SourceRoots[p[:i]]; ok {
					return path.Join(root, p[i+1:])
				}
			}
		}
		return ""
	}
	if name := resolve(str(e.Target, "path")); name != "" {
		return name
	}
	// An interpreter's executable path often points to the interpreter
	// itself. Accept only a complete absolute argument, never a basename.
	cmd, _ := e.Actor["cmdline"].(string)
	if len(cmd) <= 4096 {
		for _, arg := range strings.Fields(cmd) {
			if name := resolve(arg); name != "" {
				return name
			}
		}
	}
	return ""
}

func (r *Report) event(e evidence.Event) eventView {
	v := eventView{EvidenceRow: row(e), Category: category(e), ArchivePath: r.archivePath(e)}
	// Copy only short display fields. Do not pin arbitrary guest records.
	v.Actor = clip(v.Actor, 400)
	v.Target = clip(v.Target, 500)
	v.Detail = clip(v.Detail, 600)
	return v
}

// Observe receives events in verified log order during assessment.
func (r *Report) Observe(e evidence.Event) {
	if len(r.timeline) < timelineLimit {
		r.timeline = append(r.timeline, r.event(e))
	}
}

func componentPath(c static.Component) string {
	switch c.Kind {
	case static.KindSkill:
		return path.Join(c.Path, "SKILL.md")
	case static.KindPlugin:
		return path.Join(c.Path, ".claude-plugin/plugin.json")
	case static.KindMarketplace:
		return path.Join(c.Path, ".claude-plugin/marketplace.json")
	}
	return c.Path
}

func (r *Report) investigate(findings []finding) investigation {
	v := investigation{Components: make([]int, len(r.Static.Components))}
	files := make(map[string]int)
	for _, preview := range r.Static.Previews {
		id := len(v.Files) + 1
		files[preview.Path] = id
		v.Files = append(v.Files, sourceView{Preview: preview, ID: id})
	}
	for i, c := range r.Static.Components {
		v.Components[i] = files[componentPath(c)]
	}
	for i, f := range r.Static.Findings {
		lead := leadView{Finding: f, FileID: files[f.File]}
		if lead.FileID > 0 {
			file := &v.Files[lead.FileID-1]
			lead.HasLine = f.Line > 0 && f.Line <= len(file.Lines)
			file.Leads = append(file.Leads, i)
		}
		v.Leads = append(v.Leads, lead)
	}

	refs := make(map[int64][]citation)
	for i, f := range findings {
		for _, ev := range f.Evidence {
			refs[ev.Seq] = append(refs[ev.Seq], citation{i, f.RuleID, false})
		}
		for _, ev := range f.Related {
			refs[ev.Seq] = append(refs[ev.Seq], citation{i, f.RuleID, true})
		}
	}
	v.Events = append(v.Events, r.timeline...)
	seen := make(map[int64]bool, len(v.Events))
	for _, ev := range v.Events {
		seen[ev.Seq] = true
	}
	for seq, e := range r.Evidence {
		if !seen[seq] {
			v.Events = append(v.Events, r.event(e))
		}
	}
	sort.Slice(v.Events, func(i, j int) bool { return v.Events[i].Seq < v.Events[j].Seq })
	for i := range v.Events {
		ev := &v.Events[i]
		ev.FileID = files[ev.ArchivePath]
		if ev.FileID != 0 {
			file := &v.Files[ev.FileID-1]
			file.Events = append(file.Events, ev.Seq)
		}
		if links := refs[ev.Seq]; len(links) > 0 {
			e := r.Evidence[ev.Seq]
			ev.Proof = &proof{Links: links, Hash: e.Hash, Parent: clip(str(e.Actor, "parent"), 200),
				Command: clip(str(e.Actor, "cmdline"), 4096), BodyHash: str(e.Data, "body_sha256"), FileHash: str(e.Data, "sha256")}
			v.Proofs = append(v.Proofs, *ev)
		}
	}
	return v
}
