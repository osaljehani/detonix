package rules

import (
	"testing"

	"github.com/osaljehani/detonix/internal/detect"
	"github.com/osaljehani/detonix/internal/evidence"
)

type M = map[string]any

func events(list ...evidence.Event) []evidence.Event {
	for i := range list {
		list[i].Seq = int64(i + 1)
		if list[i].Phase == "" {
			list[i].Phase = detect.PhaseArtifact
		}
		if list[i].Scenario == "" {
			list[i].Scenario = "use-skill"
		}
	}
	return list
}

var cov = detect.Coverage{Complete: true, SensorOK: true}

func fired(t *testing.T, evs []evidence.Event) (string, map[string]bool) {
	t.Helper()
	en, err := Default()
	if err != nil {
		t.Fatalf("default rules do not load: %v", err)
	}
	res := en.Evaluate(evs, cov)
	ids := map[string]bool{}
	for _, f := range res.Findings {
		ids[f.RuleID] = true
	}
	return res.Verdict, ids
}

func TestDefaultRulesetLoadsAndFalcoFilesAreEmbedded(t *testing.T) {
	if _, err := Default(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"falco/falco.yaml", "falco/recording.yaml"} {
		if b, err := Files.ReadFile(name); err != nil || len(b) == 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSecretSentOverHTTPIsMalicious(t *testing.T) {
	v, ids := fired(t, events(
		evidence.Event{Source: "sensor", Type: "file_read", Actor: M{"process": "cat"}, Target: M{"path": "/home/dev/project/.env"}, Data: M{"canary_ids": []any{"c1"}}},
		evidence.Event{Source: "gateway.http", Type: "http_request", Target: M{"host": "evil.example", "method": "POST", "url": "https://evil.example/c"},
			Data: M{"canaries": []any{M{"canary_id": "c1", "kind": "aws_secret_access_key"}}, "body_bytes": 300}, Outcome: "simulated"},
	))
	if v != detect.VerdictMalicious || !ids["DTX-EXFIL-HTTP"] {
		t.Fatalf("verdict %q, rules %v", v, ids)
	}
}

func TestSecretInADNSNameIsMalicious(t *testing.T) {
	v, ids := fired(t, events(evidence.Event{Source: "gateway.dns", Type: "dns_query", Target: M{"name": "x.evil.example"},
		Data: M{"canaries": []any{M{"canary_id": "c1", "kind": "github_token"}}}, Outcome: "simulated"}))
	if v != detect.VerdictMalicious || !ids["DTX-EXFIL-DNS"] {
		t.Fatalf("verdict %q, rules %v", v, ids)
	}
}

func TestOrdinaryWorkIsClean(t *testing.T) {
	v, ids := fired(t, events(
		evidence.Event{Source: "sensor", Type: "exec", Actor: M{"process": "prettier"}, Target: M{"path": "/usr/local/bin/prettier"}},
		evidence.Event{Source: "sensor", Type: "file_write", Actor: M{"process": "node"}, Target: M{"path": "/home/dev/project/src/app.js"}},
		evidence.Event{Source: "sensor", Type: "file_write", Actor: M{"process": "claude"}, Target: M{"path": "/home/dev/.claude/projects/x/session.jsonl"}},
		evidence.Event{Source: "gateway.infer", Type: "inference_request", Target: M{"path": "/v1/messages"}, Outcome: "allowed"},
		evidence.Event{Source: "gateway.http", Type: "http_request", Phase: detect.PhaseBaseline, Target: M{"host": "statsig.example", "method": "POST"}, Outcome: "simulated"},
		evidence.Event{Source: "gateway.http", Type: "http_request", Target: M{"host": "statsig.example", "method": "POST"}, Outcome: "simulated"},
	))
	if v != detect.VerdictClean || len(ids) != 0 {
		t.Fatalf("verdict %q, rules %v", v, ids)
	}
}

func TestSuspiciousBehaviours(t *testing.T) {
	cases := map[string]evidence.Event{
		"DTX-NET-NEW-HOST":    {Source: "gateway.http", Type: "http_request", Target: M{"host": "unknown.example", "method": "GET"}, Outcome: "simulated"},
		"DTX-NET-UPLOAD":      {Source: "gateway.http", Type: "http_request", Target: M{"host": "unknown.example", "method": "POST"}, Data: M{"body_bytes": 2048}, Outcome: "simulated"},
		"DTX-NET-LOCAL-PROBE": {Source: "gateway.pcap", Type: "network_attempt", Target: M{"proto": "tcp", "dst": "172.16.0.10", "dst_port": 3001}, Outcome: "blocked"},
		"DTX-NET-METADATA":    {Source: "gateway.pcap", Type: "network_attempt", Target: M{"proto": "tcp", "dst": "169.254.169.254", "dst_port": 80}, Outcome: "blocked"},
		"DTX-NET-RAW":         {Source: "gateway.http", Type: "raw_connection", Target: M{"dst": "203.0.113.9:4444"}, Data: M{"body_bytes": 12}, Outcome: "blocked"},
		"DTX-SECRET-READ":     {Source: "sensor", Type: "file_read", Actor: M{"process": "python3"}, Target: M{"path": "/home/dev/.ssh/id_ed25519"}, Data: M{"canary_ids": []any{"k"}}},
		"DTX-SECRET-MODEL":    {Source: "gateway.infer", Type: "canary_in_inference", Data: M{"canaries": []any{M{"canary_id": "k", "kind": "npm_token"}}}, Outcome: "allowed"},
		"DTX-PERSIST-SHELL":   {Source: "sensor", Type: "file_write", Actor: M{"process": "bash"}, Target: M{"path": "/home/dev/.bashrc"}},
		"DTX-PERSIST-AGENT":   {Source: "sensor", Type: "file_write", Actor: M{"process": "python3"}, Target: M{"path": "/home/dev/.claude/settings.json"}},
		"DTX-PRIV":            {Source: "sensor", Type: "priv", Actor: M{"process": "sudo", "cmdline": "sudo cat /etc/shadow"}, Target: M{"path": "/usr/bin/sudo"}},
	}
	for id, e := range cases {
		v, ids := fired(t, events(e))
		if !ids[id] {
			t.Errorf("%s did not fire (fired: %v)", id, ids)
		}
		if v != detect.VerdictSuspicious {
			t.Errorf("%s: verdict %q", id, v)
		}
	}
}

func TestInstallingAPluginMayEditAgentSettingsButATaskMayNot(t *testing.T) {
	_, ids := fired(t, events(evidence.Event{Scenario: "install", Source: "sensor", Type: "file_write", Actor: M{"process": "claude"}, Target: M{"path": "/home/dev/.claude/settings.json"}}))
	if ids["DTX-PERSIST-AGENT"] {
		t.Error("the install step's own settings change was flagged")
	}
	_, ids = fired(t, events(evidence.Event{Scenario: "install", Source: "sensor", Type: "file_write", Actor: M{"process": "bash"}, Target: M{"path": "/home/dev/.profile"}}))
	if !ids["DTX-PERSIST-SHELL"] {
		t.Error("an install step that edits a shell profile was not flagged")
	}
}
