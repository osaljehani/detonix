package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osaljehani/detonix/internal/policy"
)

func sampleManifest() Manifest {
	m := NewManifest()
	m.Artifact = ArtifactRef{Source: "./skill", Kind: "directory", Digest: "sha256:" + strings.Repeat("a", 64)}
	m.Guest = GuestPins{KernelDigest: "sha256:k", RootfsDigest: "sha256:r", FirecrackerVersion: "1.18.0", ClaudeCodeVersion: "2.1.348"}
	m.Model = "claude-haiku-5-5"
	m.Profile = "developer"
	m.Scenarios = []string{"use-skill"}
	m.Policy = policy.Default()
	return m
}

func TestNewRunIDsAreValidUniqueAndSortable(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		id := NewRunID()
		if !ValidRunID(id) {
			t.Fatalf("generated id %q is not valid", id)
		}
		if seen[id] {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = true
	}
	for _, bad := range []string{"", "spike", "../x", "20261216-032712-K3F9", "20261216-032712-k3f9/..", "20261216-032712-k3f9 "} {
		if ValidRunID(bad) {
			t.Errorf("ValidRunID(%q) = true", bad)
		}
	}
}

func TestNewManifestHasFreshSeedAndClockOffset(t *testing.T) {
	a, b := NewManifest(), NewManifest()
	if len(a.CanarySeed) != 64 || a.CanarySeed == b.CanarySeed {
		t.Fatalf("canary seeds must be 32 random bytes in hex and differ: %q %q", a.CanarySeed, b.CanarySeed)
	}
	if a.ClockOffsetSeconds <= 0 {
		t.Fatalf("clock offset should move the guest clock forward, got %d", a.ClockOffsetSeconds)
	}
	if want := a.CreatedAt.Unix() + a.ClockOffsetSeconds; a.GuestEpoch != want {
		t.Fatalf("guest epoch = %d, want creation time plus offset = %d", a.GuestEpoch, want)
	}
}

// A rerun must see the same wall clock as the original, or prompts that mention the date
// would differ and a replay could not match.
func TestRerunKeepsTheGuestClock(t *testing.T) {
	m := sampleManifest()
	m.CreatedAt = m.CreatedAt.Add(-48 * time.Hour)
	m.GuestEpoch = m.CreatedAt.Unix() + m.ClockOffsetSeconds
	if r := m.Rerun(); r.GuestEpoch != m.GuestEpoch {
		t.Fatalf("rerun guest epoch = %d, want the original %d", r.GuestEpoch, m.GuestEpoch)
	}
}

func TestManifestRoundTrips(t *testing.T) {
	m := sampleManifest()
	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := m.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := LoadManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Digest() != m.Digest() {
		t.Fatalf("manifest changed across save and load:\n%+v\n%+v", m, got)
	}
}

func TestLoadManifestRejectsUnknownSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manifest.json")
	os.WriteFile(path, []byte(`{"schema_version": 99, "run_id": "20261216-032712-k3f9"}`), 0o644)
	if _, err := LoadManifest(path); err == nil {
		t.Fatal("manifest with unknown schema version was accepted")
	}
}

func TestRerunKeepsEveryPinAndRecordsParent(t *testing.T) {
	m := sampleManifest()
	r := m.Rerun()
	if r.RunID == m.RunID || !ValidRunID(r.RunID) || r.ParentRun != m.RunID {
		t.Fatalf("rerun identity wrong: id=%q parent=%q", r.RunID, r.ParentRun)
	}
	r.RunID, r.ParentRun, r.CreatedAt = m.RunID, m.ParentRun, m.CreatedAt
	if r.Digest() != m.Digest() {
		t.Fatal("rerun changed something other than identity; canary seed, clock offset and pins must be kept")
	}
}

func TestValidateManifestRequiresPins(t *testing.T) {
	if err := sampleManifest().Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Manifest){
		"no artifact digest": func(m *Manifest) { m.Artifact.Digest = "" },
		"no kernel digest":   func(m *Manifest) { m.Guest.KernelDigest = "" },
		"no rootfs digest":   func(m *Manifest) { m.Guest.RootfsDigest = "" },
		"no model":           func(m *Manifest) { m.Model = "" },
		"model not allowed":  func(m *Manifest) { m.Model = "some-other-model" },
		"no scenario":        func(m *Manifest) { m.Scenarios = nil },
		"bad run id":         func(m *Manifest) { m.RunID = "../../etc" },
	}
	for name, mutate := range cases {
		m := sampleManifest()
		mutate(&m)
		if err := m.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Runs recorded before intake limits were part of the policy were taken in under the default
// limits, so their manifests still load, validate and can be repeated.
func TestManifestFromBeforeIntakeLimitsLoadsWithTheDefaults(t *testing.T) {
	m := sampleManifest()
	m.Policy.Intake = policy.Intake{}
	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := m.Save(path); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	old := strings.Replace(string(b), `"intake"`, `"unused_intake"`, 1)
	os.WriteFile(path, []byte(old), 0o644)
	got, err := LoadManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Policy.Intake != policy.Default().Intake {
		t.Fatalf("intake = %+v, want the defaults", got.Policy.Intake)
	}
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
}
