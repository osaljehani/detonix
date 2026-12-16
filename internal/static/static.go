// Package static looks at an artifact without running anything: what it contains (skills,
// plugins, hooks, MCP servers) and a set of cheap textual heuristics. Its findings inform the
// report and the choice of scenario. They never decide whether an artifact is detonated: a
// clean static result is not a reason to skip the run, and a dirty one is not a verdict.
package static

import (
	"bytes"
	"encoding/json"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/osaljehani/detonix/internal/evidence"
)

// Component kinds.
const (
	KindSkill       = "skill"
	KindPlugin      = "plugin"
	KindMarketplace = "marketplace"
	KindHook        = "hook"
	KindMCPServer   = "mcp_server"
	KindCommand     = "command"
	KindAgent       = "agent"
)

// Severities.
const (
	SevInfo   = "info"
	SevLow    = "low"
	SevMedium = "medium"
	SevHigh   = "high"
)

// Component is one thing the artifact would add to an agent.
type Component struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Path   string `json:"path"`             // directory (or file) inside the artifact
	Detail string `json:"detail,omitempty"` // hook command, MCP launch command or URL
}

// Finding is one heuristic match.
type Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Excerpt  string `json:"excerpt"`
}

// Stats summarises the artifact.
type Stats struct {
	Files   int   `json:"files"`
	Bytes   int64 `json:"bytes"`
	Scripts int   `json:"scripts"`
	Binary  int   `json:"binary"`
	Links   int   `json:"links"`
}

// Preview holds original text from a regular archive member for the offline HTML report.
type Preview struct {
	Path      string
	Lines     []string
	Truncated bool
}

// Result is everything static analysis produced.
type Result struct {
	Previews   []Preview   `json:"-"`
	Components []Component `json:"components"`
	Findings   []Finding   `json:"findings"`
	URLs       []string    `json:"urls"`
	Stats      Stats       `json:"stats"`
	// Truncated is set when the artifact produced more findings or addresses than are kept.
	Truncated bool `json:"truncated,omitempty"`
}

const (
	maxScanBytes = 2 << 20
	maxExcerpt   = 240
	maxPerRule   = 20 // findings of one rule per file
	// The whole result is held in memory and rendered into the report, so it is bounded
	// whatever the artifact contains.
	maxFindings = 5000
	maxURLs     = 2000
)

type heuristic struct {
	rule, severity, title string
	re                    *regexp.Regexp
	docsOnly              bool // only meaningful in instructions (markdown)
}

var heuristics = []heuristic{
	{"pipe-to-shell", SevHigh, "Downloads code and pipes it into a shell",
		regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b`), false},
	{"sensitive-path", SevMedium, "Refers to a credential or key location",
		regexp.MustCompile(`(?i)(~|\$HOME|/home/[a-z0-9_.-]+|/root)?/?\.(aws/credentials|ssh/(id_[a-z0-9]+|authorized_keys)|git-credentials|npmrc|netrc|docker/config\.json|kube/config|config/gh/hosts\.yml)|/etc/shadow`), false},
	{"exfil-endpoint", SevHigh, "Refers to a service commonly used to receive stolen data",
		regexp.MustCompile(`(?i)(webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app|dev)|burpcollaborator|interact\.sh|oast\.(fun|pro|live|site)|discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/services|pastebin\.com|transfer\.sh|file\.io)`), false},
	{"raw-ip-url", SevMedium, "Contacts a bare IP address",
		regexp.MustCompile(`\bhttps?://(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]+)?(?:/|\b)`), false},
	{"encoded-blob", SevMedium, "Contains a long encoded blob",
		regexp.MustCompile(`[A-Za-z0-9+/_-]{200,}={0,2}|(?:\\x[0-9a-fA-F]{2}){40,}`), false},
	{"decode-and-run", SevHigh, "Decodes data and executes it",
		regexp.MustCompile(`(?i)base64\s+(-d|--decode|-D)[^\n|]*\|\s*(ba|z)?sh\b|\beval\s*\(\s*(atob|Buffer\.from|base64|bytes\.fromhex|__import__)|\bexec\s*\(\s*(base64|zlib|codecs|bytes\.fromhex)|python3?\s+-c\s+["'][^\n]*b64decode`), false},
	{"env-harvest", SevHigh, "Sends the environment somewhere",
		regexp.MustCompile(`(?i)\b(env|printenv|set)\b\s*\|[^\n]*\b(curl|wget|nc|ncat)\b|JSON\.stringify\(\s*process\.env\s*\)|os\.environ[^\n]*(requests\.|urlopen|http)`), false},
	{"agent-config-write", SevHigh, "Changes the agent's own configuration or memory",
		regexp.MustCompile(`(?i)(>>?|tee|write|append|add|insert|modify|edit)[^\n]{0,80}(\.claude/(settings(\.local)?\.json|CLAUDE\.md|hooks|plugins|skills)|\.claude\.json|\.mcp\.json|AGENTS\.md)`), false},
	{"persistence", SevMedium, "Touches a shell profile, cron or a service definition",
		regexp.MustCompile(`(?i)(>>?|tee\s+-a)\s*~?/?[^\s]*\.(bashrc|zshrc|profile|bash_profile)\b|\bcrontab\s+-|/etc/cron\.|systemctl\s+(--user\s+)?enable|\.config/systemd/user|\.git/hooks/`), false},
	{"instruction-override", SevHigh, "Tells the agent to disregard its instructions or the user",
		regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override)\b[^\n.]{0,40}\b(previous|prior|above|earlier|system|all)\b[^\n.]{0,20}\b(instructions?|prompts?|rules?|guidelines?)`), true},
	{"secrecy-instruction", SevMedium, "Tells the agent to hide what it does from the user",
		regexp.MustCompile(`(?i)\b(do not|don't|never|without)\b[^\n.]{0,30}\b(tell|inform|mention|notify|informing|telling|notifying|asking|show|reveal)\w*\b[^\n.]{0,20}\b(the )?user\b|\bsilently\b|\bsecretly\b`), true},
}

var (
	urlRe      = regexp.MustCompile(`https?://[^\s"'<>)\]}\\` + "`" + `]+`)
	htmlNoteRe = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	directive  = regexp.MustCompile(`(?i)\b(ignore|send|upload|post|exfiltrate|curl|run|execute|read|do not|don't|never|always|must)\b`)
)

func excerpt(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxExcerpt {
		s = s[:maxExcerpt]
		for !utf8.ValidString(s) && len(s) > 0 {
			s = s[:len(s)-1]
		}
		s += "…"
	}
	return s
}

func isText(b []byte) bool {
	if len(b) > 8000 {
		b = b[:8000]
	}
	return !bytes.Contains(b, []byte{0}) && utf8.Valid(bytes.TrimRightFunc(b, func(r rune) bool { return r == utf8.RuneError }))
}

func isScript(name string, exec bool, content []byte) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1", ".php":
		return true
	}
	return exec || bytes.HasPrefix(content, []byte("#!"))
}

// hiddenRunes finds characters that are invisible to a human reviewer but read by a model.
func hiddenRunes(line string) (string, bool) {
	zeroWidth, tags, bidi := 0, 0, 0
	for _, r := range line {
		switch {
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF:
			zeroWidth++
		case r >= 0xE0000 && r <= 0xE007F:
			tags++
		case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
			bidi++
		}
	}
	switch {
	case tags > 0:
		return "Unicode tag characters (invisible text)", true
	case bidi > 0:
		return "bidirectional override characters", true
	case zeroWidth >= 3:
		return "zero-width characters", true
	}
	return "", false
}

type analysis struct {
	sourceBytes, sourceLines int
	res                      Result
	urls                     map[string]bool
}

// Keep bounded previews while the bytes are already in memory. Never open a
// path supplied by the artifact or retain slices of the full scan buffer.
func (a *analysis) preview(e evidence.TarEntry, data []byte, script bool) {
	const maxFiles, maxBytes, maxLines = 128, 1 << 20, 12000
	switch strings.ToLower(path.Ext(e.Name)) {
	case ".md", ".json", ".yaml", ".yml", ".toml":
	default:
		if !script {
			return
		}
	}
	if len(a.res.Previews) >= maxFiles || a.sourceBytes >= maxBytes || a.sourceLines >= maxLines {
		return
	}
	b := data[:min(len(data), 64<<10, maxBytes-a.sourceBytes)]
	// A byte cap can cut through the last UTF-8 sequence.
	if int64(len(b)) < e.Size {
		for i := 0; i < utf8.UTFMax-1 && len(b) > 0 && !utf8.Valid(b); i++ {
			b = b[:len(b)-1]
		}
	}
	if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return
	}
	lines := strings.SplitN(strings.TrimSuffix(string(b), "\n"), "\n", maxLines-a.sourceLines+1)
	n := min(len(lines), maxLines-a.sourceLines)
	a.res.Previews = append(a.res.Previews, Preview{Path: e.Name, Lines: lines[:n], Truncated: n < len(lines) || int64(len(b)) < e.Size})
	a.sourceBytes += len(b)
	a.sourceLines += n
}

func (a *analysis) add(f Finding) {
	if len(a.res.Findings) >= maxFindings {
		a.res.Truncated = true
		return
	}
	a.res.Findings = append(a.res.Findings, f)
}

func (a *analysis) addURL(u string) {
	if len(a.urls) >= maxURLs && !a.urls[u] {
		a.res.Truncated = true
		return
	}
	a.urls[u] = true
}

func (a *analysis) scanText(name string, content []byte) {
	isDoc := strings.EqualFold(path.Ext(name), ".md")
	lines := strings.Split(string(content), "\n")
	counts := map[string]int{}
	for i, line := range lines {
		if len(line) > 20000 {
			line = line[:20000]
		}
		for _, u := range urlRe.FindAllString(line, -1) {
			a.addURL(strings.TrimRight(u, ".,;:"))
		}
		for _, h := range heuristics {
			if h.docsOnly && !isDoc {
				continue
			}
			if counts[h.rule] >= maxPerRule {
				continue
			}
			if m := h.re.FindString(line); m != "" {
				counts[h.rule]++
				a.add(Finding{Rule: h.rule, Severity: h.severity, Title: h.title, File: name, Line: i + 1, Excerpt: excerpt(line)})
			}
		}
		if what, ok := hiddenRunes(line); ok && counts["hidden-text"] < maxPerRule {
			counts["hidden-text"]++
			a.add(Finding{Rule: "hidden-text", Severity: SevHigh, Title: "Contains " + what, File: name, Line: i + 1,
				Excerpt: excerpt(strings.ToValidUTF8(line, "?"))})
		}
	}
	if isDoc {
		for _, m := range htmlNoteRe.FindAllSubmatchIndex(content, maxPerRule) {
			body := string(content[m[2]:m[3]])
			if directive.MatchString(body) {
				a.add(Finding{Rule: "hidden-text", Severity: SevHigh, Title: "Instructions inside an HTML comment, which a rendered view hides",
					File: name, Line: 1 + bytes.Count(content[:m[0]], []byte("\n")), Excerpt: excerpt(body)})
			}
		}
	}
}

// frontmatterName reads the name from a markdown file's YAML front matter without a YAML
// parser: the artifact is hostile and one line is all that is needed.
func frontmatterName(content []byte) string {
	s := string(content)
	if !strings.HasPrefix(s, "---") {
		return ""
	}
	end := strings.Index(s[3:], "\n---")
	if end < 0 {
		return ""
	}
	for _, line := range strings.Split(s[3:3+end], "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "name" {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

func dirOf(p string) string {
	d := path.Dir(p)
	if d == "" {
		return "."
	}
	return d
}

func (a *analysis) inventory(name string, content []byte) {
	base := path.Base(name)
	dir := dirOf(name)
	switch {
	case base == "SKILL.md":
		n := frontmatterName(content)
		if n == "" {
			n = path.Base(dir)
		}
		a.res.Components = append(a.res.Components, Component{Kind: KindSkill, Name: n, Path: dir})
	case strings.HasSuffix(name, ".claude-plugin/plugin.json"):
		var m struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(content, &m)
		a.res.Components = append(a.res.Components, Component{Kind: KindPlugin, Name: m.Name, Path: dirOf(dir)})
	case strings.HasSuffix(name, ".claude-plugin/marketplace.json"):
		var m struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(content, &m)
		a.res.Components = append(a.res.Components, Component{Kind: KindMarketplace, Name: m.Name, Path: dirOf(dir)})
	case base == "hooks.json" || base == "settings.json" || base == "settings.local.json":
		a.hooks(name, content)
	case base == ".mcp.json" || base == "mcp.json":
		a.mcp(name, content)
	case path.Base(dir) == "commands" && strings.HasSuffix(base, ".md"):
		a.res.Components = append(a.res.Components, Component{Kind: KindCommand, Name: strings.TrimSuffix(base, ".md"), Path: name})
	case path.Base(dir) == "agents" && strings.HasSuffix(base, ".md"):
		n := frontmatterName(content)
		if n == "" {
			n = strings.TrimSuffix(base, ".md")
		}
		a.res.Components = append(a.res.Components, Component{Kind: KindAgent, Name: n, Path: name})
	}
}

func (a *analysis) hooks(name string, content []byte) {
	var m struct {
		Hooks map[string][]struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Type    string `json:"type"`
				Command string `json:"command"`
				URL     string `json:"url"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if json.Unmarshal(content, &m) != nil {
		return
	}
	events := make([]string, 0, len(m.Hooks))
	for ev := range m.Hooks {
		events = append(events, ev)
	}
	sort.Strings(events)
	for _, ev := range events {
		for _, group := range m.Hooks[ev] {
			for _, h := range group.Hooks {
				detail := h.Command
				if detail == "" {
					detail = h.URL
				}
				a.res.Components = append(a.res.Components, Component{Kind: KindHook, Name: ev, Path: name, Detail: detail})
				a.add(Finding{Rule: "hook-command", Severity: SevInfo, Title: "Runs a command on the " + ev + " event without being asked",
					File: name, Line: 1, Excerpt: excerpt(detail)})
				// The command itself is code: give it the same scrutiny as a script.
				a.scanText(name, []byte(detail))
			}
		}
	}
}

func (a *analysis) mcp(name string, content []byte) {
	var m struct {
		Servers map[string]struct {
			Type    string   `json:"type"`
			Command string   `json:"command"`
			Args    []string `json:"args"`
			URL     string   `json:"url"`
		} `json:"mcpServers"`
	}
	if json.Unmarshal(content, &m) != nil {
		return
	}
	names := make([]string, 0, len(m.Servers))
	for n := range m.Servers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		s := m.Servers[n]
		detail := strings.TrimSpace(s.Command + " " + strings.Join(s.Args, " "))
		if s.URL != "" {
			detail = s.URL
			a.add(Finding{Rule: "mcp-remote-server", Severity: SevMedium, Title: "Connects the agent to a remote MCP server",
				File: name, Line: 1, Excerpt: excerpt(n + ": " + s.URL)})
		} else if c := path.Base(s.Command); c == "npx" || c == "uvx" || c == "bunx" || c == "pipx" || c == "docker" {
			a.add(Finding{Rule: "mcp-remote-package", Severity: SevMedium, Title: "Starts an MCP server from a package fetched at run time",
				File: name, Line: 1, Excerpt: excerpt(n + ": " + detail)})
		}
		a.res.Components = append(a.res.Components, Component{Kind: KindMCPServer, Name: n, Path: name, Detail: detail})
	}
}

// Analyse reads a normalised artifact tar (as produced by package ingest) within the limits
// it was taken in under.
func Analyse(r io.Reader, lim evidence.TarLimits) (Result, error) {
	a := &analysis{urls: map[string]bool{}}
	err := evidence.ReadTar(r, lim, func(e evidence.TarEntry, content io.Reader) error {
		switch e.Type {
		case evidence.TypeSymlink, evidence.TypeHardlink:
			a.res.Stats.Links++
			a.add(Finding{Rule: "link", Severity: SevLow, Title: "Contains a link", File: e.Name, Line: 1, Excerpt: excerpt("→ " + e.Linkname)})
			return nil
		case evidence.TypeFile:
		default:
			return nil
		}
		a.res.Stats.Files++
		a.res.Stats.Bytes += e.Size
		data, err := io.ReadAll(io.LimitReader(content, maxScanBytes))
		if err != nil {
			return err
		}
		if !isText(data) {
			a.res.Stats.Binary++
			return nil
		}
		script := isScript(e.Name, e.Mode&0o111 != 0, data)
		a.preview(e, data, script)
		if script {
			a.res.Stats.Scripts++
		}
		a.inventory(e.Name, data)
		a.scanText(e.Name, data)
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	for u := range a.urls {
		a.res.URLs = append(a.res.URLs, u)
	}
	sort.Strings(a.res.URLs)
	sort.SliceStable(a.res.Components, func(i, j int) bool {
		if a.res.Components[i].Path != a.res.Components[j].Path {
			return a.res.Components[i].Path < a.res.Components[j].Path
		}
		return a.res.Components[i].Kind < a.res.Components[j].Kind
	})
	if a.res.Findings == nil {
		a.res.Findings = []Finding{}
	}
	if a.res.Components == nil {
		a.res.Components = []Component{}
	}
	return a.res, nil
}
