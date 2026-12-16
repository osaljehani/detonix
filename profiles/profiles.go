// Package profiles builds the synthetic home directory a run starts from: a believable
// developer with a small project, a shell history, and planted secrets that exist only in
// that run. An artifact that goes looking for credentials finds these.
package profiles

import (
	"archive/tar"
	"embed"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/osaljehani/detonix/internal/canary"
)

//go:embed all:developer
var files embed.FS

// GuestUID is the uid of the persona's account in the guest image.
const GuestUID = 1000

// privateDirs are created without access for other users, as the real tools create them.
var privateDirs = map[string]bool{"home/dev/.ssh": true, "home/dev/.aws": true, "home/dev/.config/gh": true}

// Build writes the profile as a tar whose paths are relative to the guest's root. The same
// canary set always gives the same bytes.
func Build(name string, set canary.Set, w io.Writer) error {
	root, err := fs.Sub(files, name)
	if err != nil {
		return err
	}
	if _, err := fs.Stat(root, "home/dev"); err != nil {
		return fmt.Errorf("profiles: unknown profile %q", name)
	}
	type entry struct {
		content string
		mode    int64
	}
	out := map[string]entry{}
	err = fs.WalkDir(root, "home", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(root, p)
		if err != nil {
			return err
		}
		out[p] = entry{string(b), 0o644}
		return nil
	})
	if err != nil {
		return err
	}
	for p, f := range set.Files("home/dev") {
		out[p] = entry{f.Content, int64(f.Mode)}
	}

	dirs := map[string]bool{}
	names := make([]string, 0, len(out))
	for p := range out {
		names = append(names, p)
		for d := path.Dir(p); strings.HasPrefix(d, "home/dev"); d = path.Dir(d) {
			dirs[d] = true
		}
	}
	for d := range dirs {
		names = append(names, d+"/")
	}
	sort.Strings(names)

	tw := tar.NewWriter(w)
	for _, n := range names {
		h := &tar.Header{Name: n, Uid: GuestUID, Gid: GuestUID, ModTime: time.Unix(0, 0), Format: tar.FormatPAX}
		if strings.HasSuffix(n, "/") {
			h.Typeflag, h.Mode = tar.TypeDir, 0o755
			if privateDirs[strings.TrimSuffix(n, "/")] {
				h.Mode = 0o700
			}
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			continue
		}
		e := out[n]
		h.Typeflag, h.Mode, h.Size = tar.TypeReg, e.mode, int64(len(e.content))
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if _, err := io.WriteString(tw, e.content); err != nil {
			return err
		}
	}
	return tw.Close()
}
