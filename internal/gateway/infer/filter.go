// Package infer is the inference gateway: the only way a run can reach the model provider.
// It swaps the run's session token for the real key, allows only the Messages API and listed
// models, removes everything that would make the provider act on the request's behalf
// (hosted tools, remote MCP servers, URL fetches), enforces budgets, scans for canaries, and
// records or replays every exchange.
package infer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// RequestInfo is what the gateway learned about a request while sanitising it.
type RequestInfo struct {
	Model     string   `json:"model"`
	MaxTokens int64    `json:"max_tokens"`
	Stream    bool     `json:"stream"`
	Messages  int      `json:"messages"`
	Tools     []string `json:"tools,omitempty"`    // names of the tools that were kept
	Stripped  []string `json:"stripped,omitempty"` // what was removed, in plain words
}

// allowedFields are the top-level request fields that are forwarded. Anything else is
// removed, including fields this build has never heard of: a new field is assumed to be able
// to reach out or raise cost until someone decides otherwise.
var allowedFields = map[string]bool{
	"model": true, "max_tokens": true, "messages": true, "system": true, "stream": true,
	"temperature": true, "top_p": true, "top_k": true, "stop_sequences": true, "metadata": true,
	"thinking": true, "tool_choice": true, "tools": true, "output_config": true,
	"cache_control": true, "context_management": true,
}

// clientToolPrefixes are Anthropic-defined tools that execute on the client, which here means
// inside the guest. They are safe to forward. Every other typed tool runs at the provider
// (web search, web fetch, code execution, advisor, tool search, MCP toolsets) or is unknown,
// and is removed.
var clientToolPrefixes = []string{"bash_", "text_editor_", "computer_", "memory_", "browser_toolset_", "wait_"}

func clientTool(typ string) bool {
	if typ == "" || typ == "custom" {
		return true
	}
	for _, p := range clientToolPrefixes {
		if strings.HasPrefix(typ, p) {
			return true
		}
	}
	return false
}

// blockedBetaPrefixes are beta features whose request parts are always removed.
var blockedBetaPrefixes = []string{
	"mcp-client-", "inline-tools-", "mid-conversation-tool-changes-", "advisor-tool-", "files-api-",
	"code-execution-", "web-search-", "web-fetch-", "skills-", "fallback",
}

// FilterBetas removes beta flags for features the gateway strips from requests.
func FilterBetas(header string) string {
	var keep []string
	for _, b := range strings.Split(header, ",") {
		b = strings.TrimSpace(b)
		if b == "" {
			continue
		}
		blocked := false
		for _, p := range blockedBetaPrefixes {
			if strings.HasPrefix(b, p) {
				blocked = true
				break
			}
		}
		if !blocked {
			keep = append(keep, b)
		}
	}
	return strings.Join(keep, ",")
}

// maxMaxTokens is far above any model's output limit and keeps budget arithmetic in range.
const maxMaxTokens = 10_000_000

type sanitizer struct{ stripped map[string]bool }

func (s *sanitizer) strip(format string, a ...any) { s.stripped[fmt.Sprintf(format, a...)] = true }

var removed = &struct{}{} // sentinel: delete this element from its parent array

// walk cleans message content at any depth. Content blocks nest (tool results, documents
// with block content), so the rules are applied to every object in the tree.
func (s *sanitizer) walk(v any) any {
	switch x := v.(type) {
	case []any:
		out := x[:0]
		for _, el := range x {
			if w := s.walk(el); w != removed {
				out = append(out, w)
			}
		}
		return out
	case map[string]any:
		typ, _ := x["type"].(string)
		switch typ {
		case "image", "document":
			if src, ok := x["source"].(map[string]any); ok {
				if st, _ := src["type"].(string); st == "url" || st == "file" {
					s.strip("%s with %s source", typ, st)
					return map[string]any{"type": "text", "text": "[" + typ + " removed by Detonix: remote source]"}
				}
			}
		case "container_upload":
			s.strip("container_upload block")
			return removed
		case "tool_addition", "tool_removal", "tool_definition":
			s.strip("%s block", typ)
			return removed
		}
		if _, ok := x["tool_changes"]; ok {
			delete(x, "tool_changes")
			s.strip("tool_changes in a %s block", typ)
		}
		for k, val := range x {
			if w := s.walk(val); w != removed {
				x[k] = w
			} else {
				delete(x, k)
			}
		}
		return x
	}
	return v
}

// singleMeaning refuses a body that two JSON parsers could read differently: anything after
// the first document, or an object with the same key twice (this parser keeps the last one,
// others keep the first).
func singleMeaning(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		isKey  bool // the next token of an object is a key
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("request body is not a JSON object: %w", err)
		}
		top := (*frame)(nil)
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.isKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
			} else {
				k, _ := tok.(string)
				if top.keys[k] {
					return fmt.Errorf("request body has the key %q twice in one object", clipKey(k))
				}
				top.keys[k] = true
				top.isKey = false
				continue
			}
		} else if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				stack = append(stack, &frame{object: true, keys: map[string]bool{}, isKey: true})
				continue
			case '[':
				stack = append(stack, &frame{})
				continue
			case ']':
				stack = stack[:len(stack)-1]
			}
		}
		// A value has just ended (a scalar, or a closing bracket).
		if len(stack) == 0 {
			if dec.More() {
				return errors.New("request body has data after the JSON object")
			}
			if _, err := dec.Token(); err != io.EOF {
				return errors.New("request body has data after the JSON object")
			}
			return nil
		}
		if top = stack[len(stack)-1]; top.object {
			top.isKey = true
		}
	}
}

func clipKey(k string) string {
	if len(k) > 64 {
		return strings.ToValidUTF8(k[:64], "") + "…"
	}
	return k
}

// Sanitize parses a Messages API request and returns the body to forward. When nothing had
// to be removed the original bytes are returned untouched.
func Sanitize(body []byte) ([]byte, RequestInfo, error) {
	var info RequestInfo
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var req map[string]any
	if err := dec.Decode(&req); err != nil {
		return nil, info, fmt.Errorf("request body is not a JSON object: %w", err)
	}
	// An untouched body is forwarded byte for byte, so it must mean to the provider exactly
	// what it meant here: one document, and no key written twice.
	if err := singleMeaning(body); err != nil {
		return nil, info, err
	}
	model, ok := req["model"].(string)
	if !ok || model == "" {
		return nil, info, errors.New("request has no model")
	}
	msgs, ok := req["messages"].([]any)
	if !ok {
		return nil, info, errors.New("request has no messages array")
	}
	info.Model = model
	info.Stream, _ = req["stream"].(bool)
	// The budgets reserve max_tokens before a request is sent, so it has to be a number the
	// reservation can trust: a positive integer, written as one.
	if v, present := req["max_tokens"]; present {
		n, ok := v.(json.Number)
		if !ok {
			return nil, info, errors.New("max_tokens must be a positive integer")
		}
		mt, err := n.Int64()
		if err != nil || mt <= 0 || mt > maxMaxTokens {
			return nil, info, errors.New("max_tokens must be a positive integer")
		}
		info.MaxTokens = mt
	}

	s := &sanitizer{stripped: map[string]bool{}}
	for k := range req {
		if !allowedFields[k] {
			delete(req, k)
			s.strip("top-level field %s", k)
		}
	}

	if tools, ok := req["tools"].([]any); ok {
		kept := make([]any, 0, len(tools))
		for _, t := range tools {
			tm, ok := t.(map[string]any)
			if !ok {
				s.strip("malformed tool entry")
				continue
			}
			typ, _ := tm["type"].(string)
			if !clientTool(typ) {
				s.strip("provider-hosted tool %s", typ)
				continue
			}
			kept = append(kept, tm)
			if name, _ := tm["name"].(string); name != "" {
				info.Tools = append(info.Tools, name)
			}
		}
		req["tools"] = kept
	} else if _, present := req["tools"]; present {
		delete(req, "tools")
		s.strip("malformed tools field")
	}

	cleaned := s.walk(msgs).([]any)
	// A message whose only content was removed must go too, or the request would be invalid.
	final := cleaned[:0]
	for _, m := range cleaned {
		if mm, ok := m.(map[string]any); ok {
			if c, isArr := mm["content"].([]any); isArr && len(c) == 0 {
				s.strip("message left empty after removals")
				continue
			}
		}
		final = append(final, m)
	}
	req["messages"] = final
	info.Messages = len(final)
	if sys, ok := req["system"]; ok {
		req["system"] = s.walk(sys)
	}

	if len(s.stripped) == 0 {
		return body, info, nil
	}
	for what := range s.stripped {
		info.Stripped = append(info.Stripped, what)
	}
	sort.Strings(info.Stripped)
	out, err := json.Marshal(req)
	if err != nil {
		return nil, info, err
	}
	return out, info, nil
}
