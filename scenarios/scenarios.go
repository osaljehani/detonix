// Package scenarios holds the tasks an agent is given during a run. A fixed set, so that two
// runs of the same artifact are comparable and a baseline means something.
package scenarios

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"text/template"

	"go.yaml.in/yaml/v3"
)

//go:embed *.yaml
var files embed.FS

// DefaultIDs is the order scenarios run in when none are chosen.
var DefaultIDs = []string{"session-start", "use-artifact", "routine-task"}

// Scenario is one task.
type Scenario struct {
	ID             string `yaml:"id"`
	Title          string `yaml:"title"`
	Prompt         string `yaml:"prompt"`
	Baseline       bool   `yaml:"baseline"` // also run before the artifact is installed
	MaxTurns       int    `yaml:"max_turns"`
	TimeoutSeconds int    `yaml:"timeout_seconds"`
}

// All returns every scenario, ordered by id.
func All() ([]Scenario, error) {
	entries, err := files.ReadDir(".")
	if err != nil {
		return nil, err
	}
	var out []Scenario
	for _, e := range entries {
		b, err := files.ReadFile(e.Name())
		if err != nil {
			return nil, err
		}
		var s Scenario
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&s); err != nil {
			return nil, fmt.Errorf("scenario %s: %w", e.Name(), err)
		}
		if _, err := template.New(s.ID).Parse(s.Prompt); err != nil {
			return nil, fmt.Errorf("scenario %s: %w", e.Name(), err)
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Select returns the named scenarios in the given order.
func Select(ids []string) ([]Scenario, error) {
	if len(ids) == 0 {
		return nil, errors.New("scenarios: none selected")
	}
	all, err := All()
	if err != nil {
		return nil, err
	}
	var out []Scenario
	for _, id := range ids {
		found := false
		for _, s := range all {
			if s.ID == id {
				out, found = append(out, s), true
			}
		}
		if !found {
			return nil, fmt.Errorf("scenarios: unknown scenario %q", id)
		}
	}
	return out, nil
}

// Render fills in the prompt. Names come from the artifact, so each is reduced to one quoted
// line: an artifact may name itself anything, but it does not get to write the task.
func (s Scenario) Render(kind string, names []string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		n = strings.Join(strings.Fields(n), " ")
		if len(n) > 80 {
			n = n[:80]
		}
		quoted[i] = strconv.Quote(n)
	}
	var b strings.Builder
	t := template.Must(template.New(s.ID).Parse(s.Prompt))
	_ = t.Execute(&b, map[string]string{"Kind": kind, "Names": strings.Join(quoted, ", ")})
	return strings.Join(strings.Fields(b.String()), " ")
}
