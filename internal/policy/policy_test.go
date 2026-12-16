package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultPolicyIsValid(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRejectsUnsafeSettings(t *testing.T) {
	cases := map[string]func(*Policy){
		"unknown network mode":      func(p *Policy) { p.NetworkMode = "open" },
		"no deadline":               func(p *Policy) { p.DeadlineSeconds = 0 },
		"no model allowlist":        func(p *Policy) { p.Inference.AllowedModels = nil },
		"wildcard model":            func(p *Policy) { p.Inference.AllowedModels = []string{"*"} },
		"unlimited requests":        func(p *Policy) { p.Inference.MaxRequests = 0 },
		"unlimited spend":           func(p *Policy) { p.Inference.MaxSpendUSD = 0 },
		"guest too small":           func(p *Policy) { p.Guest.MemMiB = 64 },
		"guest larger than allowed": func(p *Policy) { p.Guest.MemMiB = 64 << 10 },
	}
	for name, mutate := range cases {
		p := Default()
		mutate(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadOverridesDefaultsAndRejectsUnknownKeys(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "p.yaml")
	os.WriteFile(good, []byte("name: tight\ndeadline_seconds: 120\ninference:\n  max_requests: 5\n"), 0o644)
	p, err := Load(good)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "tight" || p.DeadlineSeconds != 120 || p.Inference.MaxRequests != 5 {
		t.Fatalf("overrides not applied: %+v", p)
	}
	if len(p.Inference.AllowedModels) == 0 || p.Guest.MemMiB != Default().Guest.MemMiB {
		t.Fatalf("defaults lost for keys the file did not set: %+v", p)
	}
	bad := filepath.Join(dir, "bad.yaml")
	os.WriteFile(bad, []byte("deadline_secs: 5\n"), 0o644)
	if _, err := Load(bad); err == nil || !strings.Contains(err.Error(), "deadline_secs") {
		t.Fatalf("unknown key accepted or not named: %v", err)
	}
}

func TestModelAllowed(t *testing.T) {
	p := Default()
	p.Inference.AllowedModels = []string{"claude-haiku-5-5", "claude-sonnet-5-5"}
	if !p.ModelAllowed("claude-haiku-5-5") || p.ModelAllowed("claude-opus-5-5") || p.ModelAllowed("") {
		t.Fatal("allowlist not applied exactly")
	}
}

func TestNetworkModeThatIsNotImplementedIsRefused(t *testing.T) {
	p := Default()
	p.NetworkMode = "passive"
	if err := p.Validate(); err == nil {
		t.Fatal("passive is not implemented: accepting it would report a mode the run did not have")
	}
}

func TestIntakeLimitsCanBeRaisedUpToTheCeilingButNeverRemoved(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.yaml")
	os.WriteFile(big, []byte("intake:\n  max_entries: 150000\n  max_total_mib: 4096\n  max_file_mib: 512\n  max_fetch_mib: 4096\n  fetch_timeout_seconds: 1800\n"), 0o644)
	p, err := Load(big)
	if err != nil {
		t.Fatal(err)
	}
	want := Intake{MaxEntries: 150_000, MaxTotalMiB: 4096, MaxFileMiB: 512, MaxFetchMiB: 4096, FetchTimeoutSeconds: 1800}
	if p.Intake != want {
		t.Fatalf("intake = %+v, want %+v", p.Intake, want)
	}
	if err := (Policy{}).Validate(); err == nil {
		t.Fatal("a policy with no intake limits was accepted")
	}
	top := Default()
	top.Intake = MaxIntake()
	if err := top.Validate(); err != nil {
		t.Fatalf("the ceiling itself is refused: %v", err)
	}
	cases := map[string]func(*Intake){
		"no entry limit":          func(in *Intake) { in.MaxEntries = 0 },
		"entries over ceiling":    func(in *Intake) { in.MaxEntries = MaxIntake().MaxEntries + 1 },
		"no total limit":          func(in *Intake) { in.MaxTotalMiB = 0 },
		"total over ceiling":      func(in *Intake) { in.MaxTotalMiB = MaxIntake().MaxTotalMiB + 1 },
		"no file limit":           func(in *Intake) { in.MaxFileMiB = 0 },
		"file larger than total":  func(in *Intake) { in.MaxTotalMiB, in.MaxFileMiB = 100, 101 },
		"no fetch limit":          func(in *Intake) { in.MaxFetchMiB = 0 },
		"fetch over ceiling":      func(in *Intake) { in.MaxFetchMiB = MaxIntake().MaxFetchMiB + 1 },
		"no fetch timeout":        func(in *Intake) { in.FetchTimeoutSeconds = 0 },
		"fetch timeout over ceil": func(in *Intake) { in.FetchTimeoutSeconds = MaxIntake().FetchTimeoutSeconds + 1 },
	}
	for name, mutate := range cases {
		p := Default()
		mutate(&p.Intake)
		if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "intake.") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDefaultIntakeFitsTheMeasuredAgentHarnesses(t *testing.T) {
	// The defaults are what intake accepted before they could be configured: see
	// measuredRepositories in package ingest for why.
	want := Intake{MaxEntries: 50_000, MaxTotalMiB: 1024, MaxFileMiB: 64, MaxFetchMiB: 1024, FetchTimeoutSeconds: 600}
	if got := Default().Intake; got != want {
		t.Fatalf("default intake = %+v, want %+v", got, want)
	}
}
