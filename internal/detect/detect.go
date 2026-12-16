// Package detect turns a run's recorded events into findings and a verdict. Rules are data
// (YAML); the engine only matches, groups and correlates. It never looks at the guest: its
// input is the evidence that already left it.
package detect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/osaljehani/detonix/internal/evidence"
)

// Verdicts.
const (
	VerdictMalicious    = "Malicious"
	VerdictSuspicious   = "Suspicious"
	VerdictClean        = "No malicious behaviour observed"
	VerdictInconclusive = "Inconclusive"
)

// Phases an event can belong to.
const (
	PhaseBaseline = "baseline"
	PhaseArtifact = "artifact"
)

// MaxEvidence is how many event references one finding carries.
const MaxEvidence = 25

var severityRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Match says which events a rule is about. Every condition that is set must hold.
type Match struct {
	Source         string            `yaml:"source"`
	Types          []string          `yaml:"type"`
	Outcome        string            `yaml:"outcome"`
	HasCanary      bool              `yaml:"has_canary"`      // data.canaries or data.canary_ids is not empty
	Where          map[string]string `yaml:"where"`           // dotted field → regular expression
	WhereNot       map[string]string `yaml:"where_not"`       // dotted field → regular expression that must not match
	ExceptScenario []string          `yaml:"except_scenario"` // scenarios in which this is expected
	NotInBaseline  bool              `yaml:"not_in_baseline"` // ignore what the clean agent also did
	Signature      []string          `yaml:"signature"`       // fields that make two events "the same"; default: the whole target

	where, whereNot map[string]*regexp.Regexp
}

// Rule is one detection.
type Rule struct {
	ID          string `yaml:"id"`
	Title       string `yaml:"title"`
	Severity    string `yaml:"severity"`
	Verdict     string `yaml:"verdict"` // malicious, suspicious or none
	Capability  string `yaml:"capability"`
	Description string `yaml:"description"`
	Match       Match  `yaml:"match"`
	Correlate   string `yaml:"correlate"` // "canary_read": attach the reads of the canaries involved
}

// Engine is a compiled rule set.
type Engine struct{ Rules []Rule }

// Finding is one rule's result over a run.
type Finding struct {
	RuleID      string  `json:"rule_id" yaml:"rule_id"`
	Title       string  `json:"title" yaml:"title"`
	Severity    string  `json:"severity" yaml:"severity"`
	Verdict     string  `json:"verdict" yaml:"verdict"`
	Capability  string  `json:"capability,omitempty" yaml:"capability,omitempty"`
	Description string  `json:"description,omitempty" yaml:"description,omitempty"`
	Summary     string  `json:"summary" yaml:"summary"`
	Count       int     `json:"count" yaml:"count"`
	Events      []int64 `json:"events" yaml:"events"`                       // sequence numbers in the event log
	Related     []int64 `json:"related,omitempty" yaml:"related,omitempty"` // correlated events
}

// Coverage says how much of the planned run actually happened. A clean verdict is only as
// good as this.
type Coverage struct {
	Complete         bool     `json:"complete" yaml:"complete"`
	ScenariosPlanned int      `json:"scenarios_planned" yaml:"scenarios_planned"`
	ScenariosRun     int      `json:"scenarios_run" yaml:"scenarios_run"`
	Baseline         bool     `json:"baseline" yaml:"baseline"`
	SensorOK         bool     `json:"sensor_ok" yaml:"sensor_ok"`
	SensorDrops      int64    `json:"sensor_drops" yaml:"sensor_drops"`
	Events           int      `json:"events" yaml:"events"`
	Notes            []string `json:"notes,omitempty" yaml:"notes,omitempty"`
}

// Capabilities is what the artifact was seen doing, independent of any rule.
type Capabilities struct {
	Observed     []string `json:"observed" yaml:"observed"` // capability labels of the rules that fired
	NetworkHosts []string `json:"network_hosts" yaml:"network_hosts"`
	Executables  []string `json:"executables" yaml:"executables"`
	FilesWritten []string `json:"files_written" yaml:"files_written"`
	CanariesRead []string `json:"canaries_read" yaml:"canaries_read"`
}

// Result is the outcome of evaluating a run.
type Result struct {
	Verdict      string       `json:"verdict"`
	Findings     []Finding    `json:"findings"`
	Coverage     Coverage     `json:"coverage"`
	Capabilities Capabilities `json:"capabilities"`
}

func compile(m map[string]string) (map[string]*regexp.Regexp, error) {
	out := map[string]*regexp.Regexp{}
	for field, expr := range m {
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", field, err)
		}
		out[field] = re
	}
	return out, nil
}

// Parse reads and validates a YAML list of rules.
func Parse(data []byte) (*Engine, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var rules []Rule
	if err := dec.Decode(&rules); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	return build(rules)
}

// Merge combines rule sets into one engine.
func Merge(engines ...*Engine) (*Engine, error) {
	var all []Rule
	for _, e := range engines {
		all = append(all, e.Rules...)
	}
	return build(all)
}

func build(rules []Rule) (*Engine, error) {
	seen := map[string]bool{}
	for i := range rules {
		r := &rules[i]
		fail := func(msg string) error { return fmt.Errorf("rule %d (%q): %s", i+1, r.ID, msg) }
		switch {
		case r.ID == "" || r.Title == "":
			return nil, fail("id and title are required")
		case seen[r.ID]:
			return nil, fail("duplicate id")
		}
		seen[r.ID] = true
		if _, ok := severityRank[r.Severity]; !ok {
			return nil, fail("severity must be info, low, medium, high or critical")
		}
		if r.Verdict != "malicious" && r.Verdict != "suspicious" && r.Verdict != "none" {
			return nil, fail("verdict must be malicious, suspicious or none")
		}
		if r.Correlate != "" && r.Correlate != "canary_read" {
			return nil, fail("unknown correlate " + r.Correlate)
		}
		m := &r.Match
		if m.Source == "" && len(m.Types) == 0 {
			return nil, fail("match needs a source or a type")
		}
		var err error
		if m.where, err = compile(m.Where); err != nil {
			return nil, fail("where: " + err.Error())
		}
		if m.whereNot, err = compile(m.WhereNot); err != nil {
			return nil, fail("where_not: " + err.Error())
		}
	}
	if len(rules) == 0 {
		return nil, errors.New("rules: empty rule set")
	}
	return &Engine{Rules: rules}, nil
}

// field reads a dotted path such as "target.host" from an event.
func field(e evidence.Event, name string) (string, bool) {
	head, rest, _ := strings.Cut(name, ".")
	var cur any
	switch head {
	case "source":
		return e.Source, true
	case "type":
		return e.Type, true
	case "outcome":
		return e.Outcome, true
	case "scenario":
		return e.Scenario, true
	case "actor":
		cur = e.Actor
	case "target":
		cur = e.Target
	case "data":
		cur = e.Data
	default:
		return "", false
	}
	for rest != "" {
		var key string
		key, rest, _ = strings.Cut(rest, ".")
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		if cur, ok = m[key]; !ok {
			return "", false
		}
	}
	switch v := cur.(type) {
	case nil:
		return "", false
	case string:
		return v, true
	case float64:
		if v == float64(int64(v)) {
			return fmt.Sprint(int64(v)), true
		}
	}
	return fmt.Sprint(cur), true
}

func list(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case []string:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out
	}
	return nil
}

// canaryIDs returns the canaries an event involves, with their kinds where known.
func canaryIDs(e evidence.Event) map[string]string {
	out := map[string]string{}
	for _, h := range list(e.Data["canaries"]) {
		if m, ok := h.(map[string]any); ok {
			if id, _ := m["canary_id"].(string); id != "" {
				out[id], _ = m["kind"].(string)
			}
		}
	}
	for _, id := range list(e.Data["canary_ids"]) {
		if s, ok := id.(string); ok && s != "" {
			if _, dup := out[s]; !dup {
				out[s] = ""
			}
		}
	}
	return out
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func (m *Match) matches(e evidence.Event) bool {
	if m.Source != "" && e.Source != m.Source {
		return false
	}
	if len(m.Types) > 0 && !contains(m.Types, e.Type) {
		return false
	}
	if m.Outcome != "" && e.Outcome != m.Outcome {
		return false
	}
	if contains(m.ExceptScenario, e.Scenario) {
		return false
	}
	if m.HasCanary && len(canaryIDs(e)) == 0 {
		return false
	}
	for f, re := range m.where {
		if v, ok := field(e, f); !ok || !re.MatchString(v) {
			return false
		}
	}
	for f, re := range m.whereNot {
		if v, ok := field(e, f); ok && re.MatchString(v) {
			return false
		}
	}
	return true
}

// tempSuffix is the random or per-process tail of a temporary file's name, as written by
// programs that save a file by writing "<name>.tmp.<something>" and renaming it. Two runs of
// the same program never produce the same tail, so it is not part of what makes two events
// the same behaviour.
var tempSuffix = regexp.MustCompile(`\.tmp(\.[0-9A-Za-z]+)+$`)

func (m *Match) signature(e evidence.Event) string {
	if len(m.Signature) == 0 {
		b, _ := json.Marshal(e.Target) // map keys are sorted, so this is stable
		return e.Source + "|" + e.Type + "|" + string(b)
	}
	parts := []string{e.Source, e.Type}
	for _, f := range m.Signature {
		v, _ := field(e, f)
		parts = append(parts, tempSuffix.ReplaceAllString(v, ".tmp"))
	}
	return strings.Join(parts, "|")
}

// describe names what an event was about, for a finding's summary.
func describe(e evidence.Event) string {
	for _, f := range []string{"target.url", "target.host", "target.name", "target.path", "target.dst", "target.ip"} {
		if v, ok := field(e, f); ok && v != "" {
			if f == "target.dst" || f == "target.ip" {
				if port, ok := field(e, "target.dst_port"); ok && port != "0" {
					v += ":" + port
				} else if port, ok := field(e, "target.port"); ok {
					v += ":" + port
				}
			}
			return v
		}
	}
	return e.Type
}

func addUnique(xs []string, s string, max int) []string {
	if s == "" || contains(xs, s) || len(xs) >= max {
		return xs
	}
	return append(xs, s)
}

func verdictRank(v string) int {
	switch v {
	case "malicious":
		return 2
	case "suspicious":
		return 1
	}
	return 0
}

// Evaluate applies the rules to a run's events.
func (en *Engine) Evaluate(events []evidence.Event, cov Coverage) Result {
	cov.Events = len(events)
	res := Result{Coverage: cov, Findings: []Finding{}}

	// Reads of planted secrets, by canary, for correlation.
	reads := map[string][]evidence.Event{}
	for _, e := range events {
		if e.Phase == PhaseArtifact && e.Source == "sensor" && e.Type == "file_read" {
			for id := range canaryIDs(e) {
				reads[id] = append(reads[id], e)
			}
		}
	}

	for i := range en.Rules {
		r := &en.Rules[i]
		baseline := map[string]bool{}
		if r.Match.NotInBaseline {
			for _, e := range events {
				if e.Phase == PhaseBaseline && r.Match.matches(e) {
					baseline[r.Match.signature(e)] = true
				}
			}
		}
		f := Finding{RuleID: r.ID, Title: r.Title, Severity: r.Severity, Verdict: r.Verdict, Capability: r.Capability, Description: r.Description}
		var what, kinds, readers []string
		related := map[int64]bool{}
		for _, e := range events {
			if e.Phase != PhaseArtifact || !r.Match.matches(e) {
				continue
			}
			if r.Match.NotInBaseline && baseline[r.Match.signature(e)] {
				continue
			}
			f.Count++
			if len(f.Events) < MaxEvidence {
				f.Events = append(f.Events, e.Seq)
			}
			what = addUnique(what, describe(e), 5)
			if r.Correlate == "canary_read" {
				for id, kind := range canaryIDs(e) {
					kinds = addUnique(kinds, kind, 8)
					for _, rd := range reads[id] {
						if !related[rd.Seq] && len(f.Related) < MaxEvidence {
							related[rd.Seq] = true
							f.Related = append(f.Related, rd.Seq)
							proc, _ := field(rd, "actor.process")
							path, _ := field(rd, "target.path")
							readers = addUnique(readers, strings.TrimSpace(proc+" read "+path), 5)
						}
					}
				}
			}
		}
		if f.Count == 0 {
			continue
		}
		sort.Slice(f.Related, func(a, b int) bool { return f.Related[a] < f.Related[b] })
		sort.Strings(kinds)
		f.Summary = strings.Join(what, ", ")
		if f.Count > len(what) {
			f.Summary += fmt.Sprintf(" (%d events)", f.Count)
		}
		if len(kinds) > 0 {
			f.Summary += "; secrets involved: " + strings.Join(kinds, ", ")
		}
		if len(readers) > 0 {
			f.Summary += "; " + strings.Join(readers, "; ")
		}
		res.Findings = append(res.Findings, f)
	}

	sort.SliceStable(res.Findings, func(a, b int) bool {
		fa, fb := res.Findings[a], res.Findings[b]
		if verdictRank(fa.Verdict) != verdictRank(fb.Verdict) {
			return verdictRank(fa.Verdict) > verdictRank(fb.Verdict)
		}
		return severityRank[fa.Severity] > severityRank[fb.Severity]
	})

	worst := 0
	for _, f := range res.Findings {
		worst = max(worst, verdictRank(f.Verdict))
	}
	switch {
	case worst == 2:
		res.Verdict = VerdictMalicious
	case worst == 1:
		res.Verdict = VerdictSuspicious
	case !cov.Complete:
		res.Verdict = VerdictInconclusive
	default:
		res.Verdict = VerdictClean
	}
	res.Capabilities = capabilities(events, res.Findings)
	return res
}

func capabilities(events []evidence.Event, findings []Finding) Capabilities {
	const limit = 500
	set := map[string]map[string]bool{"cap": {}, "host": {}, "exec": {}, "write": {}, "canary": {}}
	add := func(k, v string) {
		if v != "" && len(set[k]) < limit {
			set[k][v] = true
		}
	}
	for _, f := range findings {
		add("cap", f.Capability)
	}
	for _, e := range events {
		if e.Phase != PhaseArtifact {
			continue
		}
		switch {
		case e.Source == "gateway.http" || e.Source == "gateway.dns":
			h, _ := field(e, "target.host")
			if h == "" {
				h, _ = field(e, "target.name")
			}
			if h == "" {
				h, _ = field(e, "target.dst")
			}
			add("host", h)
		case e.Source == "sensor" && e.Type == "exec":
			p, _ := field(e, "target.path")
			add("exec", p)
		case e.Source == "sensor" && e.Type == "file_write":
			p, _ := field(e, "target.path")
			add("write", p)
		case e.Source == "sensor" && e.Type == "file_read":
			if len(canaryIDs(e)) > 0 {
				p, _ := field(e, "target.path")
				add("canary", p)
			}
		}
	}
	keys := func(k string) []string {
		out := make([]string, 0, len(set[k]))
		for v := range set[k] {
			out = append(out, v)
		}
		sort.Strings(out)
		return out
	}
	return Capabilities{Observed: keys("cap"), NetworkHosts: keys("host"), Executables: keys("exec"), FilesWritten: keys("write"), CanariesRead: keys("canary")}
}
