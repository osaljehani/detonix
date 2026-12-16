// Package rules carries the rule files that ship inside the binary: the detection rules the
// host applies to recorded events, and the Falco configuration and recording ruleset that are
// sent to the guest.
package rules

import (
	"embed"
	"io/fs"
	"sort"

	"github.com/osaljehani/detonix/internal/detect"
)

//go:embed detect/*.yaml falco/*.yaml
var Files embed.FS

// Default loads every detection rule file.
func Default() (*detect.Engine, error) {
	names, err := fs.Glob(Files, "detect/*.yaml")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var engines []*detect.Engine
	for _, n := range names {
		b, err := Files.ReadFile(n)
		if err != nil {
			return nil, err
		}
		e, err := detect.Parse(b)
		if err != nil {
			return nil, err
		}
		engines = append(engines, e)
	}
	return detect.Merge(engines...)
}
