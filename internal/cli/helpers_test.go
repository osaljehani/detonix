package cli

import "github.com/osaljehani/detonix/internal/evidence"

func writeIntegrityForTest(dir string) error { return evidence.WriteIntegrity(dir) }
