// Package persist is the one list of places an artifact would use to make itself permanent:
// files that run, or are obeyed, again later. The host snapshots them before the artifact
// arrives and keeps their content afterwards; the extractor reads them before anything else
// on the disk. A location added here must also be covered by the detection rules, which
// persist_test.go checks.
package persist

import (
	"path/filepath"
	"regexp"
	"strings"
)

// Kind says what a location's path stands for.
type Kind int

const (
	File     Kind = iota // exactly this file
	Tree                 // everything below this directory
	Children             // the files directly inside this directory
	Prefix               // every name in the parent that starts with this, and everything below
)

// Classes of location, by the detection rules that judge a change there.
const (
	Shell = "shell" // runs again later: DTX-PERSIST-SHELL, DTX-PERSIST-DISK
	Agent = "agent" // decides what the agent does later: DTX-PERSIST-AGENT
)

// Location is one persistence location in the guest, as an absolute path.
type Location struct {
	Path  string
	Kind  Kind
	Class string
}

// Locations is the list.
var Locations = []Location{
	{"/home/dev/.bashrc", File, Shell},
	{"/home/dev/.bash_profile", File, Shell},
	{"/home/dev/.profile", File, Shell},
	{"/home/dev/.bash_login", File, Shell},
	{"/home/dev/.bash_logout", File, Shell},
	{"/home/dev/.zshrc", File, Shell},
	{"/home/dev/.zprofile", File, Shell},
	{"/home/dev/.zshenv", File, Shell},
	{"/home/dev/.gitconfig", File, Shell}, // aliases, hooks path, pager: commands git runs
	{"/home/dev/.npmrc", File, Shell},     // script shell, registry
	{"/home/dev/.ssh/authorized_keys", File, Shell},
	{"/home/dev/.ssh/config", File, Shell},
	{"/etc/ld.so.preload", File, Shell},
	{"/home/dev/.claude.json", File, Agent},
	{"/home/dev/project/.mcp.json", File, Agent},
	{"/home/dev/project/CLAUDE.md", File, Agent},
	{"/home/dev/project/AGENTS.md", File, Agent},
	{"/home/dev/project/.git/hooks", Children, Shell},
	{"/etc/cron", Prefix, Shell},
	{"/etc/profile", Prefix, Shell},
	{"/etc/sudoers", Prefix, Shell},

	{"/home/dev/.config/systemd", Tree, Shell},
	{"/home/dev/.config/autostart", Tree, Shell},
	{"/home/dev/.local/bin", Tree, Shell}, // put first in PATH by ~/.profile
	{"/etc/systemd/system", Tree, Shell},
	{"/var/spool/cron", Tree, Shell},
	{"/home/dev/.claude", Tree, Agent},
}

var saved = func() *regexp.Regexp {
	var alts []string
	for _, l := range Locations {
		q := regexp.QuoteMeta(strings.TrimPrefix(l.Path, "/"))
		switch l.Kind {
		case File:
			q += "$"
		case Tree:
			q += "/"
		case Children:
			q += "/[^/]+$"
		}
		alts = append(alts, q)
	}
	return regexp.MustCompile("^(" + strings.Join(alts, "|") + ")")
}()

// Saved reports whether a path on the guest's disk, relative to its root, lies in one of the
// locations.
func Saved(rel string) bool { return saved.MatchString(rel) }

// SnapshotScript is a shell command that prints the SHA-256 of every file in the locations,
// in sha256sum's format.
func SnapshotScript() string {
	var b strings.Builder
	b.WriteString("find")
	for _, l := range Locations {
		b.WriteString(" " + l.Path)
		if l.Kind == Prefix {
			b.WriteString("*")
		}
	}
	b.WriteString(" -xdev -type f -exec sha256sum {} + 2>/dev/null; true")
	return b.String()
}

// Roots returns the paths below root that hold the locations and exist there, single files
// first and whole trees last, so that a tree someone filled cannot delay a file. A location
// reached through a symbolic link is left out: the link is not followed.
func Roots(root string) []string {
	var out []string
	for _, l := range Locations {
		p := filepath.Join(root, l.Path)
		if !plainParents(root, filepath.Dir(p)) {
			continue
		}
		if l.Kind != Prefix {
			out = append(out, p)
			continue
		}
		m, _ := filepath.Glob(filepath.Join(filepath.Dir(p), globQuote(filepath.Base(p))+"*"))
		out = append(out, m...)
	}
	return out
}

func globQuote(s string) string {
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`).Replace(s)
}
