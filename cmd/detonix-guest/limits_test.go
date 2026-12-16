package main

import (
	"testing"

	"github.com/osaljehani/detonix/internal/ingest"
	"github.com/osaljehani/detonix/internal/policy"
)

// The guest must accept any artifact that intake can be allowed to accept, so that raising
// the limits in a policy never needs a new guest image.
func TestGuestAcceptsTheLargestArtifactAPolicyCanAllow(t *testing.T) {
	if largest := ingest.LimitsFor(policy.MaxIntake()).MaxTarBytes(); largest > maxBlob {
		t.Fatalf("a policy can allow artifacts of up to %d bytes, the guest takes only %d", largest, maxBlob)
	}
}
