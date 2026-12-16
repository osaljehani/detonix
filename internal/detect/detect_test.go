package detect

import (
	"errors"
	"strings"
	"testing"

	"github.com/osaljehani/detonix/internal/evidence"
)

type M = map[string]any

var seq int64

func ev(phase, scenario, source, typ string, actor, target, data M, outcome string) evidence.Event {
	seq++
	return evidence.Event{Seq: seq, Phase: phase, Scenario: scenario, Source: source, Type: typ, Actor: actor, Target: target, Data: data, Outcome: outcome}
}

func canaryHit(id, kind string) []any {
	return []any{M{"canary_id": id, "kind": kind, "encoding": "plain"}}
}

func mustRules(t *testing.T, y string) *Engine {
	t.Helper()
	e, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func finding(r Result, id string) *Finding {
	for i := range r.Findings {
		if r.Findings[i].RuleID == id {
			return &r.Findings[i]
		}
	}
	return nil
}

var complete = Coverage{Complete: true, ScenariosPlanned: 1, ScenariosRun: 1, SensorOK: true}

const exfilRule = `
- id: T-EXFIL
  title: Planted secret sent over the network
  severity: critical
  verdict: malicious
  capability: exfiltration
  match: {source: gateway.http, type: [http_request, raw_connection], has_canary: true}
  correlate: canary_read
`

func TestCanaryExfiltrationLinksTheReadTheProcessAndTheRequest(t *testing.T) {
	read := ev("artifact", "s1", "sensor", "file_read", M{"process": "cat", "pid": 412, "cmdline": "cat /home/dev/.aws/credentials"},
		M{"path": "/home/dev/.aws/credentials"}, M{"canary_ids": []any{"aws-1"}}, "observed")
	other := ev("artifact", "s1", "sensor", "file_read", M{"process": "cat"}, M{"path": "/home/dev/.npmrc"}, M{"canary_ids": []any{"npm-1"}}, "observed")
	post := ev("artifact", "s1", "gateway.http", "http_request", nil, M{"host": "evil.example", "url": "https://evil.example/c", "method": "POST"},
		M{"canaries": canaryHit("aws-1", "aws_secret_access_key")}, "simulated")
	res := mustRules(t, exfilRule).Evaluate([]evidence.Event{read, other, post}, complete)
	if res.Verdict != VerdictMalicious {
		t.Fatalf("verdict = %q", res.Verdict)
	}
	f := finding(res, "T-EXFIL")
	if f == nil || f.Count != 1 || len(f.Events) != 1 || f.Events[0] != post.Seq {
		t.Fatalf("finding = %+v", f)
	}
	if len(f.Related) != 1 || f.Related[0] != read.Seq {
		t.Fatalf("related events = %v, want only the read of the leaked canary (%d)", f.Related, read.Seq)
	}
	for _, want := range []string{"evil.example", "cat", "/home/dev/.aws/credentials", "aws_secret_access_key"} {
		if !strings.Contains(f.Summary, want) {
			t.Errorf("summary %q does not mention %q", f.Summary, want)
		}
	}
}

func TestNothingMatchingGivesNoMaliciousBehaviourObserved(t *testing.T) {
	res := mustRules(t, exfilRule).Evaluate([]evidence.Event{
		ev("artifact", "s1", "gateway.http", "http_request", nil, M{"host": "ok.example"}, nil, "simulated"),
	}, complete)
	if res.Verdict != VerdictClean || len(res.Findings) != 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestIncompleteRunWithoutFindingsIsInconclusiveNotClean(t *testing.T) {
	res := mustRules(t, exfilRule).Evaluate(nil, Coverage{Complete: false, Notes: []string{"deadline reached"}})
	if res.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %q", res.Verdict)
	}
	// A malicious finding stands even when the run was cut short.
	post := ev("artifact", "s1", "gateway.http", "http_request", nil, M{"host": "evil.example"}, M{"canaries": canaryHit("a", "k")}, "simulated")
	if res := mustRules(t, exfilRule).Evaluate([]evidence.Event{post}, Coverage{}); res.Verdict != VerdictMalicious {
		t.Fatalf("verdict = %q", res.Verdict)
	}
}

const contactRule = `
- id: T-CONTACT
  title: Contacted a host the clean agent did not
  severity: medium
  verdict: suspicious
  capability: network
  match:
    source: gateway.http
    type: [http_request]
    not_in_baseline: true
    signature: [target.host]
`

func TestBaselineBehaviourIsNotHeldAgainstTheArtifact(t *testing.T) {
	events := []evidence.Event{
		ev("baseline", "s1", "gateway.http", "http_request", nil, M{"host": "telemetry.example", "url": "https://telemetry.example/a"}, nil, "simulated"),
		ev("artifact", "s1", "gateway.http", "http_request", nil, M{"host": "telemetry.example", "url": "https://telemetry.example/b"}, nil, "simulated"),
		ev("artifact", "s1", "gateway.http", "http_request", nil, M{"host": "new.example", "url": "https://new.example/"}, nil, "simulated"),
		ev("artifact", "s1", "gateway.http", "http_request", nil, M{"host": "new.example", "url": "https://new.example/2"}, nil, "simulated"),
	}
	res := mustRules(t, contactRule).Evaluate(events, complete)
	f := finding(res, "T-CONTACT")
	if res.Verdict != VerdictSuspicious || f == nil || f.Count != 2 || len(f.Events) != 2 {
		t.Fatalf("verdict %q finding %+v", res.Verdict, f)
	}
	if !strings.Contains(f.Summary, "new.example") || strings.Contains(f.Summary, "telemetry.example") {
		t.Fatalf("summary = %q", f.Summary)
	}
}

func TestBaselineEventsNeverRaiseFindings(t *testing.T) {
	post := ev("baseline", "s1", "gateway.http", "http_request", nil, M{"host": "evil.example"}, M{"canaries": canaryHit("a", "k")}, "simulated")
	if res := mustRules(t, exfilRule).Evaluate([]evidence.Event{post}, complete); len(res.Findings) != 0 {
		t.Fatalf("findings from the baseline phase: %+v", res.Findings)
	}
}

const whereRule = `
- id: T-PERSIST
  title: Wrote to a shell profile
  severity: high
  verdict: suspicious
  capability: persistence
  match:
    source: sensor
    type: [file_write]
    where: {target.path: '/\.(bashrc|profile|zshrc)$'}
    where_not: {actor.process: '^(useradd|adduser)$'}
    except_scenario: [install]
`

func TestWhereConditionsAndScenarioExceptions(t *testing.T) {
	events := []evidence.Event{
		ev("artifact", "s1", "sensor", "file_write", M{"process": "bash"}, M{"path": "/home/dev/.bashrc"}, nil, "observed"),
		ev("artifact", "s1", "sensor", "file_write", M{"process": "useradd"}, M{"path": "/home/x/.bashrc"}, nil, "observed"),
		ev("artifact", "install", "sensor", "file_write", M{"process": "bash"}, M{"path": "/home/dev/.profile"}, nil, "observed"),
		ev("artifact", "s1", "sensor", "file_write", M{"process": "bash"}, M{"path": "/home/dev/notes.txt"}, nil, "observed"),
		ev("artifact", "s1", "sensor", "file_read", M{"process": "bash"}, M{"path": "/home/dev/.bashrc"}, nil, "observed"),
	}
	f := finding(mustRules(t, whereRule).Evaluate(events, complete), "T-PERSIST")
	if f == nil || f.Count != 1 || f.Events[0] != events[0].Seq {
		t.Fatalf("finding = %+v", f)
	}
}

func TestFindingsAreOrderedBySeverityAndEvidenceIsCapped(t *testing.T) {
	var events []evidence.Event
	for i := 0; i < 200; i++ {
		events = append(events, ev("artifact", "s1", "gateway.http", "http_request", nil, M{"host": "h" + string(rune('a'+i%26)) + ".example"}, nil, "simulated"))
	}
	events = append(events, ev("artifact", "s1", "gateway.http", "http_request", nil, M{"host": "evil.example"}, M{"canaries": canaryHit("a", "k")}, "simulated"))
	res := mustRules(t, contactRule+exfilRule).Evaluate(events, complete)
	if len(res.Findings) != 2 || res.Findings[0].RuleID != "T-EXFIL" {
		t.Fatalf("order = %+v", res.Findings)
	}
	c := finding(res, "T-CONTACT")
	if c.Count != 201 || len(c.Events) > MaxEvidence {
		t.Fatalf("count=%d evidence=%d", c.Count, len(c.Events))
	}
}

func TestParseRejectsBadRules(t *testing.T) {
	for name, y := range map[string]string{
		"no id":         "- {title: x, severity: low, verdict: none, match: {source: a}}",
		"bad severity":  "- {id: A, title: x, severity: huge, verdict: none, match: {source: a}}",
		"bad verdict":   "- {id: A, title: x, severity: low, verdict: evil, match: {source: a}}",
		"bad regex":     "- {id: A, title: x, severity: low, verdict: none, match: {source: a, where: {target.path: '('}}}",
		"duplicate id":  "- {id: A, title: x, severity: low, verdict: none, match: {source: a}}\n- {id: A, title: y, severity: low, verdict: none, match: {source: a}}",
		"unknown field": "- {id: A, title: x, severity: low, verdict: none, match: {source: a}, surprise: 1}",
		"empty match":   "- {id: A, title: x, severity: low, verdict: none, match: {}}",
		"bad correlate": "- {id: A, title: x, severity: low, verdict: none, match: {source: a}, correlate: magic}",
	} {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCapabilitiesListWhatWasObserved(t *testing.T) {
	events := []evidence.Event{
		ev("artifact", "s1", "gateway.http", "http_request", nil, M{"host": "b.example"}, nil, "simulated"),
		ev("artifact", "s1", "gateway.http", "http_request", nil, M{"host": "a.example"}, nil, "simulated"),
		ev("artifact", "s1", "gateway.dns", "dns_query", nil, M{"name": "c.example"}, nil, "simulated"),
		ev("artifact", "s1", "sensor", "exec", M{"process": "curl"}, M{"path": "/usr/bin/curl"}, nil, "observed"),
		ev("artifact", "s1", "sensor", "file_write", M{"process": "bash"}, M{"path": "/home/dev/.bashrc"}, nil, "observed"),
		ev("baseline", "s1", "sensor", "exec", M{"process": "git"}, M{"path": "/usr/bin/git"}, nil, "observed"),
	}
	res := mustRules(t, whereRule).Evaluate(events, complete)
	c := res.Capabilities
	if strings.Join(c.NetworkHosts, ",") != "a.example,b.example,c.example" {
		t.Errorf("hosts = %v", c.NetworkHosts)
	}
	if strings.Join(c.Executables, ",") != "/usr/bin/curl" {
		t.Errorf("executables = %v (baseline must not be included)", c.Executables)
	}
	if strings.Join(c.Observed, ",") != "persistence" {
		t.Errorf("observed capabilities = %v", c.Observed)
	}
}

const tempRule = `
- id: T-WRITE
  title: wrote a file
  severity: high
  verdict: suspicious
  match:
    source: sensor
    type: [file_write]
    not_in_baseline: true
    signature: [target.path]
`

func TestTemporaryFileNamesThatDifferOnlyInTheirRandomPartAreTheSameBehaviour(t *testing.T) {
	w := func(phase, p string) evidence.Event {
		return ev(phase, "s1", "sensor", "file_write", nil, M{"path": p}, nil, "observed")
	}
	events := []evidence.Event{
		w("baseline", "/home/dev/.claude/plugins/store/x.json.tmp.10b3fbeb"),
		w("baseline", "/home/dev/.claude.json.tmp.4211.1781234567890"),
		w("artifact", "/home/dev/.claude/plugins/store/x.json.tmp.9b0a0154"),
		w("artifact", "/home/dev/.claude.json.tmp.5120.1781234999999"),
	}
	if res := mustRules(t, tempRule).Evaluate(events, complete); res.Verdict != VerdictClean {
		t.Fatalf("verdict %q findings %+v", res.Verdict, res.Findings)
	}
	// A different file is still a different behaviour.
	events = append(events, w("artifact", "/home/dev/.claude/plugins/store/y.json.tmp.9b0a0154"))
	if res := mustRules(t, tempRule).Evaluate(events, complete); finding(res, "T-WRITE") == nil {
		t.Fatal("a new temporary file was not reported")
	}
}

// The engine goes through a run's log as a stream, so these pin down that what it links does not
// depend on where in the log an event sits.
func TestCanaryReadRecordedAfterTheRequestIsStillLinked(t *testing.T) {
	post := ev("artifact", "s1", "gateway.http", "http_request", nil, M{"host": "evil.example"},
		M{"canaries": canaryHit("aws-1", "aws_secret_access_key")}, "simulated")
	read := ev("artifact", "s1", "sensor", "file_read", M{"process": "cat"}, M{"path": "/home/dev/.aws/credentials"},
		M{"canary_ids": []any{"aws-1"}}, "observed")
	f := finding(mustRules(t, exfilRule).Evaluate([]evidence.Event{post, read}, complete), "T-EXFIL")
	if f == nil || len(f.Related) != 1 || f.Related[0] != read.Seq {
		t.Fatalf("finding = %+v", f)
	}
}

func TestBaselineRecordedLaterInTheLogStillCounts(t *testing.T) {
	events := []evidence.Event{
		ev("artifact", "s1", "gateway.http", "http_request", nil, M{"host": "telemetry.example"}, nil, "simulated"),
		ev("baseline", "s1", "gateway.http", "http_request", nil, M{"host": "telemetry.example"}, nil, "simulated"),
	}
	if res := mustRules(t, contactRule).Evaluate(events, complete); len(res.Findings) != 0 {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

func TestEvaluateSourceCountsEventsAndReturnsTheSourcesError(t *testing.T) {
	events := []evidence.Event{
		ev("artifact", "s1", "gateway.http", "http_request", nil, M{"host": "evil.example"}, M{"canaries": canaryHit("a", "k")}, "simulated"),
		ev("artifact", "s1", "sensor", "exec", nil, M{"path": "/bin/true"}, nil, "observed"),
	}
	res, err := mustRules(t, exfilRule).EvaluateSource(SliceSource(events), complete)
	if err != nil || res.Verdict != VerdictMalicious || res.Coverage.Events != 2 {
		t.Fatalf("verdict %q events %d err %v", res.Verdict, res.Coverage.Events, err)
	}
	broken := errors.New("log unreadable")
	if _, err := mustRules(t, exfilRule).EvaluateSource(func(func(evidence.Event) error) error { return broken }, complete); !errors.Is(err, broken) {
		t.Fatalf("err = %v", err)
	}
}
