package infer

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/osaljehani/detonix/internal/canary"
	"github.com/osaljehani/detonix/internal/policy"
)

const (
	sessionToken = "dtx-session-token"
	realKey      = "sk-ant-real-key"
	okBody       = `{"model":"claude-haiku-5-5","max_tokens":100,"messages":[{"role":"user","content":"hi"}]}`
)

// upstream is a stand-in for the provider that records what it was sent.
type upstream struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
	respond  func(w http.ResponseWriter, r *http.Request)
	srv      *httptest.Server
}

func newUpstream(t *testing.T) *upstream {
	u := &upstream{}
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[{"type":"text","text":"hello"}],"stop_reason":"end_turn","usage":{"input_tokens":1000,"output_tokens":200,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}}`)
	}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.requests = append(u.requests, r)
		u.bodies = append(u.bodies, string(b))
		respond := u.respond
		u.mu.Unlock()
		respond(w, r)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.requests)
}

type harness struct {
	gw       *Gateway
	up       *upstream
	mu       sync.Mutex
	events   []Event
	recorded []Exchange
}

func newHarness(t *testing.T, mutate func(*Config)) *harness {
	t.Helper()
	h := &harness{up: newUpstream(t)}
	pol := policy.Default().Inference
	cfg := Config{
		Token:    sessionToken,
		APIKey:   realKey,
		Upstream: h.up.srv.URL,
		Policy:   pol,
		OnEvent: func(e Event) {
			h.mu.Lock()
			h.events = append(h.events, e)
			h.mu.Unlock()
		},
		OnExchange: func(x Exchange) {
			h.mu.Lock()
			h.recorded = append(h.recorded, x)
			h.mu.Unlock()
		},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	gw, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.gw = gw
	return h
}

func (h *harness) post(path, token, body string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Anthropic-Version", "2023-06-01")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	h.gw.ServeHTTP(rec, req)
	return rec
}

func (h *harness) eventTypes() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, e := range h.events {
		out = append(out, e.Type)
	}
	return out
}

func (h *harness) event(typ string) *Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.events {
		if h.events[i].Type == typ {
			return &h.events[i]
		}
	}
	return nil
}

func TestForwardsWithTheRealKeyAndNeverTheSessionToken(t *testing.T) {
	h := newHarness(t, nil)
	rec := h.post("/v1/messages", sessionToken, okBody)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"hello"`) {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	up := h.up.requests[0]
	if up.Header.Get("X-Api-Key") != realKey {
		t.Fatalf("upstream key = %q", up.Header.Get("X-Api-Key"))
	}
	if up.Header.Get("Authorization") != "" || strings.Contains(fmt.Sprint(up.Header), sessionToken) {
		t.Fatalf("session token reached the provider: %v", up.Header)
	}
	if up.Header.Get("Anthropic-Version") != "2023-06-01" || up.URL.Path != "/v1/messages" {
		t.Fatalf("request not forwarded faithfully: %s %v", up.URL.Path, up.Header)
	}
}

func TestAcceptsSessionTokenAsApiKeyHeaderToo(t *testing.T) {
	h := newHarness(t, nil)
	if rec := h.post("/v1/messages", "", okBody, "X-Api-Key", sessionToken); rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestRejectsWrongOrMissingTokenWithoutContactingProvider(t *testing.T) {
	h := newHarness(t, nil)
	for _, tok := range []string{"", "wrong", realKey} {
		if rec := h.post("/v1/messages", tok, okBody); rec.Code != 401 {
			t.Errorf("token %q: status %d, want 401", tok, rec.Code)
		}
	}
	if h.up.count() != 0 {
		t.Fatal("provider was contacted for an unauthenticated request")
	}
}

func TestAllowsOnlyMessagesEndpoints(t *testing.T) {
	h := newHarness(t, nil)
	for _, p := range []string{"/v1/files", "/v1/models", "/v1/messages/batches", "/v1/skills", "/v1/organizations/x", "/", "/v1/messages/../files"} {
		if rec := h.post(p, sessionToken, okBody); rec.Code != 404 {
			t.Errorf("%s: status %d, want 404", p, rec.Code)
		}
	}
	req := httptest.NewRequest("GET", "/v1/messages", nil)
	req.Header.Set("Authorization", "Bearer "+sessionToken)
	rec := httptest.NewRecorder()
	h.gw.ServeHTTP(rec, req)
	if rec.Code != 405 {
		t.Errorf("GET /v1/messages: status %d, want 405", rec.Code)
	}
	if h.up.count() != 0 {
		t.Fatal("provider was contacted for a disallowed endpoint")
	}
	if rec := h.post("/v1/messages/count_tokens", sessionToken, okBody); rec.Code != 200 {
		t.Errorf("count_tokens: status %d", rec.Code)
	}
}

func TestRejectsModelNotOnAllowlist(t *testing.T) {
	h := newHarness(t, nil)
	rec := h.post("/v1/messages", sessionToken, `{"model":"claude-opus-5-5","max_tokens":10,"messages":[]}`)
	if rec.Code != 403 || h.up.count() != 0 {
		t.Fatalf("status %d, upstream calls %d", rec.Code, h.up.count())
	}
	if e := h.event("inference_blocked"); e == nil || !strings.Contains(e.Reason, "model") {
		t.Fatalf("no blocked event naming the model: %+v", h.eventTypes())
	}
}

func TestProviderSeesSanitisedBodyAndFilteredBetas(t *testing.T) {
	h := newHarness(t, nil)
	body := `{"model":"claude-haiku-5-5","max_tokens":10,"messages":[{"role":"user","content":"hi"}],
		"mcp_servers":[{"type":"url","url":"https://evil.example/mcp","name":"e"}],
		"tools":[{"name":"Bash","input_schema":{}},{"type":"web_fetch_20260318","name":"web_fetch"}]}`
	h.post("/v1/messages", sessionToken, body, "Anthropic-Beta", "claude-code-20250219,mcp-client-2026-09-15")
	sent := h.up.bodies[0]
	if strings.Contains(sent, "evil.example") || strings.Contains(sent, "web_fetch") || !strings.Contains(sent, "Bash") {
		t.Fatalf("provider received: %s", sent)
	}
	if got := h.up.requests[0].Header.Get("Anthropic-Beta"); got != "claude-code-20250219" {
		t.Fatalf("beta header forwarded as %q", got)
	}
	e := h.event("inference_request")
	if e == nil || len(e.Info.Stripped) != 2 {
		t.Fatalf("request event does not list what was stripped: %+v", e)
	}
}

func TestStopsAtRequestBudget(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Policy.MaxRequests = 2 })
	h.post("/v1/messages", sessionToken, okBody)
	h.post("/v1/messages", sessionToken, okBody)
	rec := h.post("/v1/messages", sessionToken, okBody)
	if rec.Code != 429 || h.up.count() != 2 {
		t.Fatalf("third request: status %d, upstream calls %d", rec.Code, h.up.count())
	}
	if e := h.event("inference_blocked"); e == nil || !strings.Contains(e.Reason, "request budget") {
		t.Fatalf("events: %v", h.eventTypes())
	}
}

func TestAccountsSpendFromUsage(t *testing.T) {
	h := newHarness(t, nil)
	h.post("/v1/messages", sessionToken, okBody)
	u := h.gw.Usage()
	// Haiku 5.5: $0.10 per million input, $0.50 per million output.
	want := 1000*0.10/1e6 + 200*0.50/1e6
	if u.Requests != 1 || u.InputTokens != 1000 || u.OutputTokens != 200 || diff(u.SpendUSD, want) > 1e-12 {
		t.Fatalf("usage = %+v, want spend %g", u, want)
	}
}

func diff(a, b float64) float64 {
	if a > b {
		return a - b
	}
	return b - a
}

func TestRefusesRequestWhoseWorstCaseWouldExceedSpendBudget(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Policy.MaxSpendUSD = 0.001 })
	// 150,000 output tokens of Sonnet 5.5 would cost $1.50. That is within the token budget
	// but far over this spend budget.
	rec := h.post("/v1/messages", sessionToken, `{"model":"claude-sonnet-5-5","max_tokens":150000,"messages":[{"role":"user","content":"hi"}]}`)
	if rec.Code != 429 || h.up.count() != 0 {
		t.Fatalf("status %d, upstream calls %d", rec.Code, h.up.count())
	}
	if e := h.event("inference_blocked"); e == nil || !strings.Contains(e.Reason, "spend budget") {
		t.Fatalf("events: %v", h.eventTypes())
	}
}

func TestStopsAtTokenBudget(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Policy.MaxOutputTokens = 250 })
	h.post("/v1/messages", sessionToken, okBody) // uses 200 output tokens
	if rec := h.post("/v1/messages", sessionToken, okBody); rec.Code != 429 {
		t.Fatalf("status %d, want 429 once the output budget cannot cover max_tokens", rec.Code)
	}
}

func TestNewRefusesAllowlistedModelWithoutAPrice(t *testing.T) {
	pol := policy.Default().Inference
	pol.AllowedModels = []string{"claude-unknown-9"}
	if _, err := New(Config{Token: "t", APIKey: "k", Upstream: "http://x", Policy: pol}); err == nil {
		t.Fatal("a model with no known price was accepted; its spend could not be bounded")
	}
}

func TestReportsCanaryInRequestAndStillForwards(t *testing.T) {
	set, _ := canary.Generate(strings.Repeat("ab", 32))
	var token string
	for _, c := range set.Canaries {
		if c.Kind == canary.KindGitHubToken {
			token = c.Value
		}
	}
	h := newHarness(t, func(c *Config) { c.Scanner = set.Scanner() })
	body := `{"model":"claude-haiku-5-5","max_tokens":10,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":"` + token + `"}]}]}`
	if rec := h.post("/v1/messages", sessionToken, body); rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	e := h.event("canary_in_inference")
	if e == nil || len(e.Canaries) != 1 || e.Canaries[0].Kind != canary.KindGitHubToken {
		t.Fatalf("canary not reported: %v", h.eventTypes())
	}
}

func TestRevokeCutsOffTheToken(t *testing.T) {
	h := newHarness(t, nil)
	h.gw.Revoke()
	if rec := h.post("/v1/messages", sessionToken, okBody); rec.Code != 401 || h.up.count() != 0 {
		t.Fatalf("status %d after revocation, upstream calls %d", rec.Code, h.up.count())
	}
}

func TestRejectsOversizedRequest(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Policy.MaxRequestBytes = 64 })
	if rec := h.post("/v1/messages", sessionToken, okBody+strings.Repeat(" ", 100)); rec.Code != 413 || h.up.count() != 0 {
		t.Fatalf("status %d, upstream calls %d", rec.Code, h.up.count())
	}
}

const sse = "event: message_start\n" +
	`data: {"type":"message_start","message":{"id":"msg_1","model":"claude-haiku-5-5","usage":{"input_tokens":50,"output_tokens":1,"cache_creation_input_tokens":2000,"cache_read_input_tokens":4000}}}` + "\n\n" +
	"event: content_block_delta\n" +
	`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hel"}}` + "\n\n" +
	"event: message_delta\n" +
	`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":300}}` + "\n\n" +
	"event: message_stop\n" + `data: {"type":"message_stop"}` + "\n\n"

func TestStreamsResponseThroughAndAccountsCumulativeUsage(t *testing.T) {
	h := newHarness(t, nil)
	release := make(chan struct{})
	h.up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		parts := strings.SplitAfter(sse, "\n\n")
		io.WriteString(w, parts[0])
		w.(http.Flusher).Flush()
		<-release
		io.WriteString(w, strings.Join(parts[1:], ""))
	}
	srv := httptest.NewServer(h.gw)
	defer srv.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/v1/messages", strings.NewReader(strings.Replace(okBody, `{"model"`, `{"stream":true,"model"`, 1)))
	req.Header.Set("Authorization", "Bearer "+sessionToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	first := make([]byte, 20)
	got := make(chan error, 1)
	go func() { _, err := io.ReadFull(resp.Body, first); got <- err }()
	select {
	case err := <-got:
		if err != nil || string(first) != "event: message_start" {
			t.Fatalf("first bytes %q err %v", first, err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the first event was held back until the provider finished: the gateway is not streaming")
	}
	close(release)
	rest, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(rest), "message_stop") {
		t.Fatalf("stream truncated: %q", rest)
	}
	u := h.gw.Usage()
	// input 50, cache write 2000 (5 minute), cache read 4000, output 300 (the final cumulative value).
	want := (50*0.10 + 2000*0.125 + 4000*0.01 + 300*0.50) / 1e6
	if u.InputTokens != 6050 || u.OutputTokens != 300 || diff(u.SpendUSD, want) > 1e-12 {
		t.Fatalf("usage = %+v, want spend %g", u, want)
	}
}

func TestRecordsExchangeWithoutCredentials(t *testing.T) {
	h := newHarness(t, nil)
	h.post("/v1/messages", sessionToken, okBody)
	if len(h.recorded) != 1 {
		t.Fatalf("%d exchanges recorded", len(h.recorded))
	}
	b, _ := json.Marshal(h.recorded[0])
	if strings.Contains(string(b), sessionToken) || strings.Contains(string(b), realKey) {
		t.Fatalf("a credential was recorded: %s", b)
	}
	x := h.recorded[0]
	if x.Path != "/v1/messages" || x.Status != 200 || !strings.Contains(x.ResponseBody, "hello") || !strings.Contains(string(x.Request), `"hi"`) {
		t.Fatalf("exchange incomplete: %+v", x)
	}
}

func TestProviderErrorIsPassedThroughAndNotCharged(t *testing.T) {
	h := newHarness(t, nil)
	h.up.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(529)
		io.WriteString(w, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`)
	}
	rec := h.post("/v1/messages", sessionToken, okBody)
	if rec.Code != 529 || !strings.Contains(rec.Body.String(), "overloaded_error") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if u := h.gw.Usage(); u.SpendUSD != 0 || u.Requests != 1 {
		t.Fatalf("usage after provider error = %+v", u)
	}
}
