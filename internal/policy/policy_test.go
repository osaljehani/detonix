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
