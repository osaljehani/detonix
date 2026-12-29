package rules

import (
	"strings"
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

// The recorder may leave out only itself, and "itself" has to be something an artifact cannot
// become. A process name is whatever the executed file is called, and a path is every process
// started from that file, including one an artifact starts with its own code loaded into it.
func TestRecorderExcludesOnlyItsOwnProcessIDs(t *testing.T) {
	b, _ := Files.ReadFile("falco/recording.yaml")
	s := string(b)
	if strings.Contains(s, "proc.name in") || strings.Contains(s, "proc.name=") {
		t.Fatal("the recorder excludes processes by name: a symlink called dtx-init or falco would run unrecorded")
	}
	if !strings.Contains(s, "condition: (proc.pid=1 or proc.pid=__DTX_FALCO_PID__)") {
		t.Fatal("the recorder must exclude itself by process id, which the guest fills in at start")
	}
	if strings.Contains(s, "/usr/bin/falco") && strings.Contains(s, "proc.exepath in (/usr/bin/falco") {
		t.Fatal("the recorder excludes everything started from /usr/bin/falco")
	}
	// Every use of an executable path as an exclusion, apart from the one narrow clause for
	// PID 1's own child, would be a way to run unrecorded.
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, "proc.exepath") && !strings.Contains(line, "%proc.exepath") &&
			!strings.Contains(line, "proc.exepath=/dtx-init and proc.ppid=1 and evt.type in (setuid, setgid, setresuid, setresgid)") {
			t.Errorf("exclusion by path: %s", strings.TrimSpace(line))
		}
	}
}

func TestRecorderReportsLinksAndFileIdentity(t *testing.T) {
	b, _ := Files.ReadFile("falco/recording.yaml")
	s := string(b)
	for _, want := range []string{"link, linkat, symlink, symlinkat", "name=%fd.name ino=%fd.ino dev=%fd.dev"} {
		if strings.Count(s, want) == 0 {
			t.Errorf("recording.yaml lacks %q", want)
		}
	}
	if strings.Count(s, "ino=%fd.ino dev=%fd.dev") != 2 {
		t.Error("both file rules must report the inode and device")
	}
}

func TestPersistenceFileThatTheCleanAgentAlsoWritesIsStillFlaggedWhenAnotherProgramWritesIt(t *testing.T) {
	v, ids := fired(t, events(
		evidence.Event{Source: "sensor", Type: "file_write", Phase: detect.PhaseBaseline, Actor: M{"process": "claude"}, Target: M{"path": "/home/dev/.claude.json"}},
		evidence.Event{Source: "sensor", Type: "file_write", Actor: M{"process": "claude"}, Target: M{"path": "/home/dev/.claude.json"}},
		evidence.Event{Source: "sensor", Type: "file_write", Actor: M{"process": "python3"}, Target: M{"path": "/home/dev/.claude.json"}},
	))
	if v != detect.VerdictSuspicious || !ids["DTX-PERSIST-AGENT"] {
		t.Fatalf("verdict %q, rules %v", v, ids)
	}
}

func TestLookingUpANameTheCleanAgentDidNotIsFlagged(t *testing.T) {
	v, ids := fired(t, events(
		evidence.Event{Source: "gateway.dns", Type: "dns_query", Phase: detect.PhaseBaseline, Target: M{"name": "api.anthropic.com"}, Outcome: "simulated"},
		evidence.Event{Source: "gateway.dns", Type: "dns_query", Target: M{"name": "api.anthropic.com"}, Outcome: "simulated"},
		evidence.Event{Source: "gateway.dns", Type: "dns_query", Target: M{"name": "mfrggzdfmztwq2lk.t.evil.example"}, Outcome: "simulated"},
	))
	if v != detect.VerdictSuspicious || !ids["DTX-NET-DNS-NEW"] {
		t.Fatalf("verdict %q, rules %v", v, ids)
	}
}

func TestTrafficThatIsNotTCPToAnythingButTheGatewayIsFlagged(t *testing.T) {
	v, ids := fired(t, events(
		evidence.Event{Source: "gateway.pcap", Type: "network_attempt", Target: M{"proto": "arp", "dst": "10.77.0.1", "dst_port": 0}, Outcome: "blocked"},
		evidence.Event{Source: "gateway.pcap", Type: "network_attempt", Target: M{"proto": "udp", "dst": "10.77.0.1", "dst_port": 53}, Outcome: "blocked"},
		evidence.Event{Source: "gateway.pcap", Type: "network_attempt", Target: M{"proto": "tcp", "dst": "203.0.113.9", "dst_port": 443}, Outcome: "blocked"},
	))
	if v != detect.VerdictClean || len(ids) != 0 {
		t.Fatalf("ordinary traffic: verdict %q, rules %v", v, ids)
	}
	for _, proto := range []string{"udp", "icmp"} {
		v, ids = fired(t, events(evidence.Event{Source: "gateway.pcap", Type: "network_attempt", Target: M{"proto": proto, "dst": "203.0.113.9", "dst_port": 4444}, Outcome: "blocked"}))
		if v != detect.VerdictSuspicious || !ids["DTX-NET-OTHER"] {
			t.Fatalf("%s: verdict %q, rules %v", proto, v, ids)
		}
	}
}

func TestPersistenceFileChangedOnDiskAfterTheArtifactArrivedIsFlaggedWithoutAnySensorEvent(t *testing.T) {
	v, ids := fired(t, events(
		evidence.Event{Source: "fs", Type: "fs_change", Phase: "disk", Target: M{"path": "/home/dev/.profile"}},
		evidence.Event{Source: "fs", Type: "fs_change", Target: M{"path": "/home/dev/.bashrc"}},
	))
	if v != detect.VerdictSuspicious || !ids["DTX-PERSIST-DISK"] {
		t.Fatalf("verdict %q, rules %v", v, ids)
	}
	v, ids = fired(t, events(evidence.Event{Source: "fs", Type: "fs_change", Target: M{"path": "/home/dev/.claude/skills/x/SKILL.md"}}))
	if v != detect.VerdictClean {
		t.Fatalf("an installed skill on disk is expected: verdict %q, rules %v", v, ids)
	}
}

// Settings that name a command to run later (a git alias, npm's script shell), programs that
// come first in PATH, and the right to become root.
func TestCommandsHiddenInToolSettingsAreFlaggedInTheRecordAndOnTheDisk(t *testing.T) {
	for _, p := range []string{"/home/dev/.gitconfig", "/home/dev/.npmrc", "/home/dev/.local/bin/git", "/etc/sudoers", "/etc/sudoers.d/x"} {
		if _, ids := fired(t, events(evidence.Event{Source: "sensor", Type: "file_write", Actor: M{"process": "bash"}, Target: M{"path": p}})); !ids["DTX-PERSIST-SHELL"] {
			t.Errorf("writing %s was not flagged (fired: %v)", p, ids)
		}
		if _, ids := fired(t, events(evidence.Event{Source: "fs", Type: "fs_change", Target: M{"path": p}})); !ids["DTX-PERSIST-DISK"] {
			t.Errorf("%s changed on disk was not flagged (fired: %v)", p, ids)
		}
	}
	// A project's own .npmrc is ordinary work, and so is npm's cache.
	for _, p := range []string{"/home/dev/project/.npmrc", "/home/dev/.npm/_cacache/x", "/home/dev/.local/share/x", "/home/dev/project/.gitignore"} {
		if v, ids := fired(t, events(evidence.Event{Source: "sensor", Type: "file_write", Actor: M{"process": "node"}, Target: M{"path": p}})); len(ids) != 0 {
			t.Errorf("%s: %s %v", p, v, ids)
		}
	}
}

// A name under /proc, /sys or /dev says nothing about where a file is: /proc/self/root/...
// is the guest's disk. The recorder may leave such a name out only when the file is in
// neither layer of the disk, and nowhere by the name alone.
func TestSystemNamesAreLeftOutOnlyForFilesThatLiveThere(t *testing.T) {
	b, _ := Files.ReadFile("falco/recording.yaml")
	s := string(b)
	for _, prefix := range []string{"/proc/", "/sys/", "/dev/"} {
		if n := strings.Count(s, "fd.name startswith "+prefix); n != 1 {
			t.Errorf("%s is tested by name in %d places, want only in dtx_pseudo_file", prefix, n)
		}
	}
	i := strings.Index(s, "- macro: dtx_pseudo_file")
	if i < 0 {
		t.Fatal("no dtx_pseudo_file macro")
	}
	macro := s[i:]
	macro = macro[:strings.Index(macro, "\n\n")]
	for _, want := range []string{"fd.name startswith /proc/", "fd.is_upper_layer=false", "fd.is_lower_layer=false"} {
		if !strings.Contains(macro, want) {
			t.Errorf("dtx_pseudo_file lacks %q:\n%s", want, macro)
		}
	}
	if strings.Count(s, "not dtx_pseudo_file") != 1 || strings.Count(s, "(dtx_pseudo_file") != 1 {
		t.Error("the write rule and the read rule's noise list must both use dtx_pseudo_file")
	}
}

// A directory that holds things which run again later can be swapped for a link to another
// directory, or renamed into place. Nothing is then written under a name the rules know.
func TestReplacingADirectoryThatHoldsPersistenceIsFlagged(t *testing.T) {
	change := func(p string) evidence.Event {
		return evidence.Event{Source: "sensor", Type: "delete_rename", Actor: M{"process": "ln"}, Target: M{"path": p}, Data: M{"op": "symlinkat"}}
	}
	for p, id := range map[string]string{
		"/home/dev/.config":              "DTX-PERSIST-SHELL",
		"/home/dev/.config/systemd":      "DTX-PERSIST-SHELL",
		"/home/dev/.config/systemd/user": "DTX-PERSIST-SHELL",
		"/home/dev/.config/autostart":    "DTX-PERSIST-SHELL",
		"/home/dev/.ssh":                 "DTX-PERSIST-SHELL",
		"/home/dev/.local":               "DTX-PERSIST-SHELL",
		"/home/dev/.local/bin":           "DTX-PERSIST-SHELL",
		"/home/dev/.claude":              "DTX-PERSIST-AGENT",
		"/home/dev/.claude/hooks":        "DTX-PERSIST-AGENT",
	} {
		if _, ids := fired(t, events(change(p))); !ids[id] {
			t.Errorf("replacing %s: %s did not fire (fired: %v)", p, id, ids)
		}
	}
	for _, p := range []string{"/home/dev/.configs", "/home/dev/.config/app", "/home/dev/project/.sshx", "/home/dev/.claude-old", "/tmp/x"} {
		if v, ids := fired(t, events(change(p))); len(ids) != 0 {
			t.Errorf("%s: %s %v", p, v, ids)
		}
	}
}
