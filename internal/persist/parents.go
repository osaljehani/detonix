package persist

import (
	"os"
	"path/filepath"
	"strings"
)

// plainParents reports whether every directory from root down to dir is a real directory.
func plainParents(root, dir string) bool {
	rel, err := filepath.Rel(root, dir)
	if err != nil || strings.HasPrefix(rel, "..") {
		return false
	}
	p := root
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "." || seg == "" {
			continue
		}
		p = filepath.Join(p, seg)
		fi, err := os.Lstat(p)
		if err != nil || !fi.IsDir() {
			return false
		}
	}
	return true
}
