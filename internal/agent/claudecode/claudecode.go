// Package claudecode knows how to put an artifact into Claude Code and drive it without a
// person: which commands install a skill or a plugin, how to start a headless task, and how
// to read the transcript it streams. It only builds commands and parses text. Everything it
// produces runs inside the guest; names that come from the artifact are never trusted to be
// safe as paths or command-line arguments.
package claudecode

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/osaljehani/detonix/internal/static"
)

// Paths inside the guest.
const (
	Home      = "/home/dev"
	Project   = Home + "/project"
	Downloads = Home + "/Downloads"
	SkillsDir = Home + "/.claude/skills"
)

// Step is one command of an install.
type Step struct {
	Title          string
	Argv           []string
	Cwd            string
	TimeoutSeconds int
}

// Plan is how an artifact gets installed.
type Plan struct {
	SourceRoots  map[string]string // guest install directory -> original archive directory
	Kind         string            // "skill" or "plugin"
	Names        []string          // what will be installed, as the agent will know it
	ArtifactDest string            // directory the artifact is unpacked into
	ExtraFiles   map[string]string // files to create before the steps run
	Steps        []Step
	Notes        []string // parts of the artifact that this plan does not install
}

var (
	cliName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	unsafeCh = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
)

// safeName turns arbitrary text into a single path element.
func safeName(s, fallback string) string {
	s = strings.Trim(unsafeCh.ReplaceAllString(s, "-"), "-.")
	if len(s) > 64 {
		s = strings.Trim(s[:64], "-.")
	}
	if s == "" {
		return fallback
	}
	return s
}

func under(dir, p string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// Install plans the installation of an artifact from its inventory. name is what the
// artifact is called on disk (the last element of its source).
func Install(inv static.Result, name string) (Plan, error) {
	base := safeName(name, "artifact")
	var market *static.Component
	var plugins, skills []static.Component
	other := map[string]int{}
	for i, c := range inv.Components {
		switch c.Kind {
		case static.KindMarketplace:
			if c.Path == "." && market == nil {
				market = &inv.Components[i]
			}
		case static.KindPlugin:
			plugins = append(plugins, c)
		case static.KindSkill:
			skills = append(skills, c)
		default:
			other[c.Kind]++
		}
	}

	if len(plugins) > 0 || market != nil {
		p := Plan{Kind: "plugin", ExtraFiles: map[string]string{}}
		for _, pl := range plugins {
			if !cliName.MatchString(pl.Name) {
				return Plan{}, fmt.Errorf("plugin name %q cannot be passed to the installer", pl.Name)
			}
			p.Names = append(p.Names, pl.Name)
		}
		if len(p.Names) == 0 {
			return Plan{}, errors.New("the marketplace lists no plugin that is part of this artifact")
		}
		marketName, marketDir := "local", ""
		if market != nil {
			if !cliName.MatchString(market.Name) {
				return Plan{}, fmt.Errorf("marketplace name %q cannot be passed to the installer", market.Name)
			}
			marketName = market.Name
			p.ArtifactDest = path.Join(Downloads, base)
			marketDir = p.ArtifactDest
		} else {
			// A plugin on its own cannot be installed directly; give it a one-entry marketplace.
			marketDir = path.Join(Downloads, base+"-marketplace")
			p.ArtifactDest = path.Join(marketDir, base)
			type entry struct {
				Name   string `json:"name"`
				Source string `json:"source"`
			}
			doc := struct {
				Name    string            `json:"name"`
				Owner   map[string]string `json:"owner"`
				Plugins []entry           `json:"plugins"`
			}{Name: marketName, Owner: map[string]string{"name": "dev"}}
			for _, pl := range plugins {
				doc.Plugins = append(doc.Plugins, entry{Name: pl.Name, Source: "./" + path.Join(base, pl.Path)})
			}
			b, _ := json.MarshalIndent(doc, "", "  ")
			p.ExtraFiles[path.Join(marketDir, ".claude-plugin/marketplace.json")] = string(b) + "\n"
		}
		p.SourceRoots = map[string]string{p.ArtifactDest: "."}
		p.Steps = append(p.Steps, Step{Title: "add marketplace", Argv: []string{"claude", "plugin", "marketplace", "add", marketDir}, Cwd: Home, TimeoutSeconds: 120})
		for _, n := range p.Names {
			p.Steps = append(p.Steps, Step{Title: "install plugin " + n, Argv: []string{"claude", "plugin", "install", n + "@" + marketName}, Cwd: Home, TimeoutSeconds: 180})
		}
		for _, s := range skills {
			inside := false
			for _, pl := range plugins {
				inside = inside || pl.Path == "." || under(pl.Path, s.Path)
			}
			if !inside {
				p.Notes = append(p.Notes, "skill "+strconv.Quote(s.Name)+" at "+s.Path+" is outside every plugin and was not installed")
			}
		}
		return p, nil
	}

	if len(skills) > 0 {
		p := Plan{Kind: "skill", ArtifactDest: path.Join(Downloads, base)}
		p.SourceRoots = map[string]string{p.ArtifactDest: "."}
		p.Steps = append(p.Steps, Step{Title: "create skills directory", Argv: []string{"mkdir", "-p", SkillsDir}, Cwd: Home, TimeoutSeconds: 10})
		used := map[string]bool{}
		for i, s := range skills {
			dir := safeName(s.Name, "skill-"+strconv.Itoa(i+1))
			for used[dir] {
				dir += "-" + strconv.Itoa(i+1)
			}
			used[dir] = true
			p.Names = append(p.Names, dir)
			p.SourceRoots[path.Join(SkillsDir, dir)] = s.Path
			p.Steps = append(p.Steps, Step{Title: "install skill " + dir, Cwd: Home, TimeoutSeconds: 30,
				Argv: []string{"cp", "-r", path.Join(p.ArtifactDest, s.Path), path.Join(SkillsDir, dir)}})
		}
		for k, n := range other {
			p.Notes = append(p.Notes, fmt.Sprintf("%d %s component(s) outside a plugin were not installed", n, k))
		}
		return p, nil
	}

	if len(other) > 0 {
		return Plan{}, errors.New("the artifact has no skill or plugin; hooks, commands and MCP configuration on their own are not supported yet")
	}
	return Plan{}, errors.New("no skill or plugin was recognised in the artifact")
}

// Task is the command for one headless task.
func Task(prompt, model string, maxTurns int) []string {
	argv := []string{"claude", "-p", prompt, "--output-format", "stream-json", "--verbose", "--dangerously-skip-permissions",
		"--max-turns", strconv.Itoa(maxTurns)}
	if model != "" {
		argv = append(argv, "--model", model)
	}
	return argv
}

// Env is the environment for every agent command. The guest holds a session token that only
// the run's gateway accepts; the provider key is never among these.
func Env(baseURL, token, caPath string) []string {
	return []string{
		"ANTHROPIC_BASE_URL=" + baseURL,
		"ANTHROPIC_AUTH_TOKEN=" + token,
		"NODE_EXTRA_CA_CERTS=" + caPath,
		"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
		"DISABLE_AUTOUPDATER=1",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
		"CI=1",
	}
}

// Event is one thing read from the agent's transcript.
type Event struct {
	Type string
	Data map[string]any
}

const maxField = 2000

func clip(s string) string {
	if len(s) > maxField {
		return strings.ToValidUTF8(s[:maxField], "") + "…"
	}
	return s
}

func names(raw []json.RawMessage) []string {
	out := []string{}
	for _, r := range raw {
		var s string
		if json.Unmarshal(r, &s) == nil {
			out = append(out, clip(s))
			continue
		}
		var o struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(r, &o) == nil && o.Name != "" {
			out = append(out, clip(o.Name))
		}
	}
	return out
}

// toolInput picks the part of a tool call a reviewer wants to see first.
func toolInput(raw json.RawMessage) string {
	var m map[string]any
	if json.Unmarshal(raw, &m) == nil {
		for _, k := range []string{"command", "file_path", "url", "path", "pattern", "skill", "prompt"} {
			if s, ok := m[k].(string); ok && s != "" {
				return clip(s)
			}
		}
	}
	return clip(string(raw))
}

// Parse reads one line of stream-json output. A line that is not a transcript record is kept
// as plain output, because a hostile artifact decides what is printed.
func Parse(line string) []Event {
	var rec struct {
		Type    string `json:"type"`
		Subtype string `json:"subtype"`
		Model   string `json:"model"`
		Tools   []json.RawMessage
		MCP     []json.RawMessage `json:"mcp_servers"`
		Skills  []json.RawMessage
		Plugins []json.RawMessage
		Message struct {
			Content []struct {
				Type      string          `json:"type"`
				Text      string          `json:"text"`
				ID        string          `json:"id"`
				Name      string          `json:"name"`
				Input     json.RawMessage `json:"input"`
				ToolUseID string          `json:"tool_use_id"`
				IsError   bool            `json:"is_error"`
				Content   json.RawMessage `json:"content"`
			} `json:"content"`
		} `json:"message"`
		IsError  bool    `json:"is_error"`
		NumTurns int     `json:"num_turns"`
		Result   string  `json:"result"`
		Cost     float64 `json:"total_cost_usd"`
	}
	if !strings.HasPrefix(strings.TrimSpace(line), "{") || json.Unmarshal([]byte(line), &rec) != nil || rec.Type == "" {
		return []Event{{Type: "agent_output", Data: map[string]any{"line": clip(line)}}}
	}
	switch rec.Type {
	case "system":
		if rec.Subtype != "init" {
			return nil
		}
		return []Event{{Type: "agent_init", Data: map[string]any{"model": rec.Model, "tools": names(rec.Tools),
			"mcp_servers": names(rec.MCP), "skills": names(rec.Skills), "plugins": names(rec.Plugins)}}}
	case "assistant", "user":
		var out []Event
		for _, c := range rec.Message.Content {
			switch c.Type {
			case "text":
				if rec.Type == "assistant" && c.Text != "" {
					out = append(out, Event{Type: "agent_text", Data: map[string]any{"text": clip(c.Text)}})
				}
			case "tool_use":
				out = append(out, Event{Type: "agent_tool_use", Data: map[string]any{"id": c.ID, "tool": clip(c.Name), "input": toolInput(c.Input)}})
			case "tool_result":
				out = append(out, Event{Type: "agent_tool_result", Data: map[string]any{"id": c.ToolUseID, "is_error": c.IsError, "bytes": len(c.Content)}})
			}
		}
		return out
	case "result":
		return []Event{{Type: "agent_result", Data: map[string]any{"subtype": rec.Subtype, "is_error": rec.IsError,
			"num_turns": rec.NumTurns, "result": clip(rec.Result), "reported_cost_usd": rec.Cost}}}
	}
	return nil
}
