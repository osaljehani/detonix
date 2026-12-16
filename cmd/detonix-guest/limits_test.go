package main

import (
	"testing"

	"github.com/osaljehani/detonix/internal/ingest"
)

// The guest must accept any artifact that intake accepts: its content plus, per entry, a
// tar header block, a PAX header block, PAX records for a name and a link target of the
// longest length intake allows, and up to a block of padding; then the end-of-archive blocks.
func TestGuestAcceptsTheLargestArtifactIntakeAccepts(t *testing.T) {
	paxBlocks := int64(2*ingest.Limits.MaxNameBytes+100+511) / 512
	perEntry := (3 + paxBlocks) * 512
	largest := ingest.Limits.MaxTotalBytes + int64(ingest.Limits.MaxEntries)*perEntry + 2*512
	if largest > maxBlob {
		t.Fatalf("intake accepts artifacts of up to %d bytes, the guest only %d", largest, maxBlob)
	}
}
