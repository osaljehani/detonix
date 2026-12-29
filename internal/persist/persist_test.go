package persist

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// A second, independent statement of the list, by the names files have on the guest's disk.
func TestSavedMatchesTheListedDiskPaths(t *testing.T) {
	want := regexp.MustCompile(`^(home/dev/(\.claude/|\.claude\.json$|\.(bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zprofile|zshenv|gitconfig|npmrc)$|\.local/bin/|\.config/systemd/|\.config/autostart/|\.ssh/(authorized_keys|config)$|project/(\.git/hooks/[^/]+$|\.mcp\.json$|CLAUDE\.md$|AGENTS\.md$))|etc/(cron|systemd/system/|profile|sudoers|ld\.so\.preload)|var/spool/cron/)`)
	for _, p := range []string{
		"home/dev/.bashrc", "home/dev/.bashrc.bak", "home/dev/.claude/settings.json", "home/dev/.claude", "home/dev/.claude.json",
		"home/dev/.config/systemd/user/x.service", "home/dev/.config/autostart/a.desktop", "home/dev/.ssh/authorized_keys",
		"home/dev/.ssh/id_ed25519", "home/dev/project/.git/hooks/pre-commit", "home/dev/project/.git/hooks/a/b",
		"home/dev/project/.mcp.json", "home/dev/project/CLAUDE.md", "home/dev/project/src/CLAUDE.md", "etc/cron.d/x", "etc/crontab",
		"etc/systemd/system/x.service", "etc/profile", "etc/profile.d/x.sh", "etc/ld.so.preload", "etc/passwd", "tmp/home/dev/.bashrc",
		"home/dev/.zprofile", "home/dev/.zshenv", "home/dev/.bash_login", "home/dev/.bash_logout", "var/spool/cron/crontabs/dev", "var/spool/mail/dev",
		"home/dev/.gitconfig", "home/dev/.gitconfig.lock", "home/dev/project/.gitconfig", "home/dev/.npmrc", "home/dev/.npm/x",
		"home/dev/.local/bin/git", "home/dev/.local/share/x", "etc/sudoers", "etc/sudoers.d/x", "etc/sudo.conf",
		"home/dev/.zshrc", "home/dev/.profile", "home/dev/.bash_profile", "home/dev/project/AGENTS.md",
	} {
		if Saved(p) != want.MatchString(p) {
			t.Errorf("%s: Saved = %v, want %v", p, Saved(p), want.MatchString(p))
		}
	}
}

// example is a file a change to which the rules must flag.
func example(l Location) string {
	switch l.Kind {
	case File:
		return l.Path
	case Prefix:
		return l.Path + ".d/x"
	case Children:
		return l.Path + "/pre-commit"
	}
	switch l.Path {
	case "/home/dev/.config/systemd":
		return l.Path + "/user/x.service"
	case "/home/dev/.claude":
		return l.Path + "/settings.json"
	}
	return l.Path + "/x"
}

func TestEveryLocationIsCoveredByADetectionRule(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "rules", "detect", "default.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var rules []struct {
		ID    string `yaml:"id"`
		Match struct {
			Where map[string]string `yaml:"where"`
		} `yaml:"match"`
	}
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatal(err)
	}
	pat := map[string]*regexp.Regexp{}
	for _, r := range rules {
		if strings.HasPrefix(r.ID, "DTX-PERSIST-") {
			pat[r.ID] = regexp.MustCompile(r.Match.Where["target.path"])
		}
	}
	need := map[string][]string{Shell: {"DTX-PERSIST-SHELL", "DTX-PERSIST-DISK"}, Agent: {"DTX-PERSIST-AGENT"}}
	for _, l := range Locations {
		ids := need[l.Class]
		if len(ids) == 0 {
			t.Errorf("%s has class %q, which no rule judges", l.Path, l.Class)
		}
		for _, id := range ids {
			if pat[id] == nil {
				t.Fatalf("rule %s not found in default.yaml", id)
			}
			if ex := example(l); !pat[id].MatchString(ex) {
				t.Errorf("%s does not match %s (tried %s)", l.Path, id, ex)
			}
		}
	}
}

func TestSnapshotScriptNamesEveryLocation(t *testing.T) {
	s := SnapshotScript()
	for _, l := range Locations {
		if !strings.Contains(s, " "+l.Path) {
			t.Errorf("script lacks %s", l.Path)
		}
	}
	if !strings.Contains(s, " /etc/cron* ") || !strings.HasSuffix(s, "-exec sha256sum {} + 2>/dev/null; true") {
		t.Fatalf("script = %s", s)
	}
}

func TestRootsPutFilesBeforeTreesAndDoNotFollowLinks(t *testing.T) {
	root := t.TempDir()
	mk := func(p string) {
		os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte("x"), 0o644)
	}
	mk("home/dev/.bashrc")
	mk("home/dev/.claude/a")
	mk("etc/cron.d/job")
	mk("etc/crontab")
	// .config is a link to somewhere else: nothing is looked up through it.
	elsewhere := t.TempDir()
	os.MkdirAll(filepath.Join(elsewhere, "systemd"), 0o755)
	os.Symlink(elsewhere, filepath.Join(root, "home/dev/.config"))
	got := Roots(root)
	idx := func(p string) int {
		for i, g := range got {
			if g == filepath.Join(root, p) {
				return i
			}
		}
		return -1
	}
	if idx("home/dev/.bashrc") < 0 || idx("home/dev/.claude") < idx("home/dev/.bashrc") {
		t.Fatalf("roots = %v", got)
	}
	if idx("etc/cron.d") < 0 || idx("etc/crontab") < 0 {
		t.Fatalf("prefix locations were not expanded: %v", got)
	}
	if idx("home/dev/.config/systemd") >= 0 {
		t.Fatalf("a location behind a symbolic link was listed: %v", got)
	}
}
