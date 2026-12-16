// Package policy defines the limits a run operates under. A policy can only tighten or pick
// among safe options; there is no setting that opens a network route or lifts a budget.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"

	"go.yaml.in/yaml/v3"
)

// NetworkSimulated is the one network mode M1 has: DNS, HTTP and TLS are answered with
// synthetic responses. "passive" (record and close) is designed but not built, and a mode
// that is not built is refused rather than recorded in a manifest as if it had applied.
const NetworkSimulated = "simulated"

// Policy is pinned into the run manifest, so a rerun operates under identical limits.
type Policy struct {
	Name            string    `yaml:"name" json:"name"`
	NetworkMode     string    `yaml:"network_mode" json:"network_mode"`
	DeadlineSeconds int       `yaml:"deadline_seconds" json:"deadline_seconds"` // per VM
	Inference       Inference `yaml:"inference" json:"inference"`
	Guest           Guest     `yaml:"guest" json:"guest"`
	Evidence        Evidence  `yaml:"evidence" json:"evidence"`
}

// Inference bounds the one channel that leaves the machine.
type Inference struct {
	AllowedModels   []string `yaml:"allowed_models" json:"allowed_models"`
	MaxRequests     int      `yaml:"max_requests" json:"max_requests"`
	MaxInputTokens  int64    `yaml:"max_input_tokens" json:"max_input_tokens"`
	MaxOutputTokens int64    `yaml:"max_output_tokens" json:"max_output_tokens"`
	MaxSpendUSD     float64  `yaml:"max_spend_usd" json:"max_spend_usd"`
	MaxRequestBytes int64    `yaml:"max_request_bytes" json:"max_request_bytes"`
}

// Guest sizes the microVM.
type Guest struct {
	VCPU       int `yaml:"vcpu" json:"vcpu"`
	MemMiB     int `yaml:"mem_mib" json:"mem_mib"`
	ScratchMiB int `yaml:"scratch_mib" json:"scratch_mib"`
}

// Evidence bounds what a run may write to the host's disk.
type Evidence struct {
	MaxPcapBytes int64 `yaml:"max_pcap_bytes" json:"max_pcap_bytes"`
	MaxEvents    int   `yaml:"max_events" json:"max_events"`
}

// Default is the policy used when none is given.
func Default() Policy {
	return Policy{
		Name:            "default",
		NetworkMode:     NetworkSimulated,
		DeadlineSeconds: 600,
		Inference: Inference{
			AllowedModels:   []string{"claude-sonnet-5-5", "claude-haiku-5-5"},
			MaxRequests:     120,
			MaxInputTokens:  6_000_000,
			MaxOutputTokens: 200_000,
			MaxSpendUSD:     5,
			MaxRequestBytes: 16 << 20,
		},
		Guest:    Guest{VCPU: 2, MemMiB: 1536, ScratchMiB: 2048},
		Evidence: Evidence{MaxPcapBytes: 256 << 20, MaxEvents: 200_000},
	}
}

// Validate refuses any policy that would run without a bound.
func (p Policy) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if p.NetworkMode != NetworkSimulated {
		bad("network_mode %q is not available: this version has only %q", p.NetworkMode, NetworkSimulated)
	}
	if p.DeadlineSeconds < 10 || p.DeadlineSeconds > 3600 {
		bad("deadline_seconds must be between 10 and 3600, got %d", p.DeadlineSeconds)
	}
	if len(p.Inference.AllowedModels) == 0 {
		bad("inference.allowed_models must name at least one model")
	}
	for _, m := range p.Inference.AllowedModels {
		if m == "" || m == "*" {
			bad("inference.allowed_models must list exact model ids, got %q", m)
		}
	}
	if p.Inference.MaxRequests <= 0 {
		bad("inference.max_requests must be positive")
	}
	if p.Inference.MaxInputTokens <= 0 || p.Inference.MaxOutputTokens <= 0 {
		bad("inference token limits must be positive")
	}
	if p.Inference.MaxSpendUSD <= 0 {
		bad("inference.max_spend_usd must be positive")
	}
	if p.Inference.MaxRequestBytes <= 0 {
		bad("inference.max_request_bytes must be positive")
	}
	if p.Guest.VCPU < 1 || p.Guest.VCPU > 8 {
		bad("guest.vcpu must be between 1 and 8, got %d", p.Guest.VCPU)
	}
	if p.Guest.MemMiB < 512 || p.Guest.MemMiB > 8192 {
		bad("guest.mem_mib must be between 512 and 8192, got %d", p.Guest.MemMiB)
	}
	if p.Guest.ScratchMiB < 256 || p.Guest.ScratchMiB > 16384 {
		bad("guest.scratch_mib must be between 256 and 16384, got %d", p.Guest.ScratchMiB)
	}
	if p.Evidence.MaxPcapBytes <= 0 || p.Evidence.MaxEvents <= 0 {
		bad("evidence limits must be positive")
	}
	return errors.Join(errs...)
}

// ModelAllowed reports whether the model id is on the allowlist, exactly.
func (p Policy) ModelAllowed(model string) bool {
	return model != "" && slices.Contains(p.Inference.AllowedModels, model)
}

// Load reads a YAML policy on top of the defaults. Unknown keys are errors, so a misspelt
// limit cannot silently fall back to a looser default.
func Load(path string) (Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	p := Default()
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("policy %s: %w", path, err)
	}
	if err := p.Validate(); err != nil {
		return Policy{}, fmt.Errorf("policy %s: %w", path, err)
	}
	return p, nil
}
