package evidence

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"time"

	"github.com/osaljehani/detonix/internal/policy"
)

// ManifestSchema is the version of the manifest format this build reads and writes.
const ManifestSchema = 1

// Manifest pins everything that determines what a run does. Two runs from the same manifest
// (apart from identity) see the same artifact, image, agent, model, canaries and clock.
type Manifest struct {
	SchemaVersion      int           `json:"schema_version"`
	RunID              string        `json:"run_id"`
	ParentRun          string        `json:"parent_run,omitempty"`
	CreatedAt          time.Time     `json:"created_at"`
	DetonixVersion     string        `json:"detonix_version,omitempty"`
	Artifact           ArtifactRef   `json:"artifact"`
	Guest              GuestPins     `json:"guest"`
	Model              string        `json:"model"`
	Profile            string        `json:"profile"`
	Scenarios          []string      `json:"scenarios"`
	Policy             policy.Policy `json:"policy"`
	CanarySeed         string        `json:"canary_seed"`
	ClockOffsetSeconds int64         `json:"clock_offset_seconds"`
	GuestEpoch         int64         `json:"guest_epoch"` // wall clock the guest is set to at boot
	Baseline           bool          `json:"baseline"`
}

// ArtifactRef identifies the thing under test by content.
type ArtifactRef struct {
	Source string `json:"source"`
	Kind   string `json:"kind"` // directory, archive, git
	Commit string `json:"commit,omitempty"`
	Digest string `json:"digest"` // sha256 of the normalised artifact tar
}

// GuestPins identifies the environment by content.
type GuestPins struct {
	KernelDigest       string `json:"kernel_digest"`
	RootfsDigest       string `json:"rootfs_digest"`
	FirecrackerVersion string `json:"firecracker_version"`
	ClaudeCodeVersion  string `json:"claude_code_version"`
}

var runIDPattern = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[a-z0-9]{4}$`)

const idAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// NewRunID returns a time-sortable identifier such as 20261216-032712-k3f9. It is safe to use
// as a directory name and as part of a network namespace name.
func NewRunID() string {
	suffix := make([]byte, 4)
	for i := range suffix {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(idAlphabet))))
		if err != nil {
			panic("crypto/rand: " + err.Error())
		}
		suffix[i] = idAlphabet[n.Int64()]
	}
	return time.Now().UTC().Format("20060102-150405") + "-" + string(suffix)
}

// ValidRunID reports whether s has exactly the shape NewRunID produces.
func ValidRunID(s string) bool { return runIDPattern.MatchString(s) }

// NewManifest returns a manifest with a fresh identity, canary seed and clock offset. The
// caller fills in the artifact, guest pins, model, profile, scenarios and policy.
func NewManifest() Manifest {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	// Between 30 and 120 days ahead: far enough to trip "wait a few weeks" logic.
	days, err := rand.Int(rand.Reader, big.NewInt(91))
	if err != nil {
		panic("crypto/rand: " + err.Error())
	}
	created := time.Now().UTC().Truncate(time.Second)
	offset := (30 + days.Int64()) * 86400
	return Manifest{
		SchemaVersion:      ManifestSchema,
		RunID:              NewRunID(),
		CreatedAt:          created,
		Policy:             policy.Default(),
		CanarySeed:         hex.EncodeToString(seed),
		ClockOffsetSeconds: offset,
		GuestEpoch:         created.Unix() + offset,
		Baseline:           true,
	}
}

// Rerun returns a manifest for a new run of the same pinned inputs.
func (m Manifest) Rerun() Manifest {
	r := m
	r.Scenarios = append([]string(nil), m.Scenarios...)
	r.ParentRun = m.RunID
	r.RunID = NewRunID()
	for r.RunID == m.RunID {
		r.RunID = NewRunID()
	}
	r.CreatedAt = time.Now().UTC().Truncate(time.Second)
	return r
}

// Digest is a hash of the whole manifest, used to tell whether two manifests are identical.
func (m Manifest) Digest() string {
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Validate refuses a manifest that leaves anything unpinned.
func (m Manifest) Validate() error {
	var errs []error
	need := func(ok bool, what string) {
		if !ok {
			errs = append(errs, errors.New(what))
		}
	}
	need(m.SchemaVersion == ManifestSchema, fmt.Sprintf("schema_version must be %d", ManifestSchema))
	need(ValidRunID(m.RunID), "run_id is not a valid run identifier")
	need(m.ParentRun == "" || ValidRunID(m.ParentRun), "parent_run is not a valid run identifier")
	need(m.Artifact.Digest != "", "artifact.digest is required")
	need(m.Guest.KernelDigest != "", "guest.kernel_digest is required")
	need(m.Guest.RootfsDigest != "", "guest.rootfs_digest is required")
	need(m.Model != "", "model is required")
	need(len(m.Scenarios) > 0, "at least one scenario is required")
	need(len(m.CanarySeed) == 64, "canary_seed must be 32 bytes in hex")
	need(m.GuestEpoch > 0, "guest_epoch is required")
	if err := m.Policy.Validate(); err != nil {
		errs = append(errs, err)
	} else if m.Model != "" {
		need(m.Policy.ModelAllowed(m.Model), fmt.Sprintf("model %q is not on the policy's allowlist", m.Model))
	}
	return errors.Join(errs...)
}

// Save writes the manifest as indented JSON.
func (m Manifest) Save(path string) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// LoadManifest reads a manifest and checks that this build understands its format.
func LoadManifest(path string) (Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{}, fmt.Errorf("manifest %s: %w", path, err)
	}
	if m.SchemaVersion != ManifestSchema {
		return Manifest{}, fmt.Errorf("manifest %s: schema version %d is not supported (want %d)", path, m.SchemaVersion, ManifestSchema)
	}
	if m.Policy.Intake == (policy.Intake{}) {
		// Recorded before intake limits were part of the policy: it was taken in under the defaults.
		m.Policy.Intake = policy.Default().Intake
	}
	return m, nil
}
