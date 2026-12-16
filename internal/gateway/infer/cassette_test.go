package infer

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func exchange(body, response string) Exchange {
	return Exchange{Method: "POST", Path: "/v1/messages", Request: json.RawMessage(body), Status: 200, ContentType: "application/json", ResponseBody: response}
}

func TestCassetteRoundTripsThroughAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cassette.jsonl")
	w, err := CreateCassette(path)
	if err != nil {
		t.Fatal(err)
	}
	w.Add(exchange(okBody, "one"))
	w.Add(exchange(okBody, "two"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	c, err := LoadCassette(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Len() != 2 {
		t.Fatalf("loaded %d exchanges", c.Len())
	}
}

func TestReplayServesRecordedResponsesInOrderWithoutAProvider(t *testing.T) {
	c := NewCassette([]Exchange{exchange(okBody, `{"n":1}`), exchange(okBody, `{"n":2}`)})
	h := newHarness(t, func(cfg *Config) { cfg.Replay = c; cfg.APIKey = ""; cfg.Upstream = "" })
	a := h.post("/v1/messages", sessionToken, okBody)
	b := h.post("/v1/messages", sessionToken, okBody)
	if a.Body.String() != `{"n":1}` || b.Body.String() != `{"n":2}` {
		t.Fatalf("replayed %q then %q", a.Body, b.Body)
	}
	if h.up.count() != 0 {
		t.Fatal("replay contacted the provider")
	}
}

func TestReplayMatchesByShapeNotByArrivalOrder(t *testing.T) {
	small := `{"model":"claude-haiku-5-5","max_tokens":10,"messages":[{"role":"user","content":"title?"}]}`
	big := `{"model":"claude-sonnet-5-5","max_tokens":10,"messages":[{"role":"user","content":"task"}],"tools":[{"name":"Bash","input_schema":{}}]}`
	c := NewCassette([]Exchange{exchange(big, "main"), exchange(small, "side")})
	h := newHarness(t, func(cfg *Config) { cfg.Replay = c })
	// The side request arrives first this time.
	if got := h.post("/v1/messages", sessionToken, small).Body.String(); got != "side" {
		t.Fatalf("side request got %q", got)
	}
	if got := h.post("/v1/messages", sessionToken, big).Body.String(); got != "main" {
		t.Fatalf("main request got %q", got)
	}
}

func TestReplayDivergenceStopsWithAnErrorAndAnEvent(t *testing.T) {
	c := NewCassette([]Exchange{exchange(okBody, "one")})
	h := newHarness(t, func(cfg *Config) { cfg.Replay = c })
	h.post("/v1/messages", sessionToken, okBody)
	rec := h.post("/v1/messages", sessionToken, okBody) // nothing left to serve
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), "replay diverged") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if h.event("replay_diverged") == nil || h.up.count() != 0 {
		t.Fatalf("events %v, upstream calls %d", h.eventTypes(), h.up.count())
	}
	if !h.gw.Diverged() {
		t.Fatal("gateway does not report divergence")
	}
}

func TestReplayReportsWhetherRequestWasIdentical(t *testing.T) {
	c := NewCassette([]Exchange{exchange(okBody, "one"), exchange(okBody, "two")})
	h := newHarness(t, func(cfg *Config) { cfg.Replay = c })
	h.post("/v1/messages", sessionToken, okBody)
	h.post("/v1/messages", sessionToken, strings.Replace(okBody, `"hi"`, `"ho"`, 1))
	var identical []bool
	for _, e := range h.events {
		if e.Type == "inference_replayed" {
			identical = append(identical, e.Identical)
		}
	}
	if len(identical) != 2 || !identical[0] || identical[1] {
		t.Fatalf("identical flags = %v, want [true false]", identical)
	}
}
