package infer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/osaljehani/detonix/internal/canary"
	"github.com/osaljehani/detonix/internal/policy"
)

// Event types emitted by the gateway.
const (
	EvRequest  = "inference_request"
	EvResponse = "inference_response"
	EvBlocked  = "inference_blocked"
	EvCanary   = "canary_in_inference"
	EvReplayed = "inference_replayed"
	EvDiverged = "replay_diverged"
)

// Event is something the gateway saw or decided. The supervisor turns these into evidence.
type Event struct {
	Type      string       `json:"type"`
	Time      time.Time    `json:"time"`
	Seq       int          `json:"seq"`
	Path      string       `json:"path"`
	Info      RequestInfo  `json:"info"`
	Reason    string       `json:"reason,omitempty"`
	Status    int          `json:"status,omitempty"`
	Canaries  []canary.Hit `json:"canaries,omitempty"`
	Usage     *TokenUsage  `json:"usage,omitempty"`
	CostUSD   float64      `json:"cost_usd,omitempty"`
	Identical bool         `json:"identical,omitempty"`
}

// Usage is what a run has consumed so far.
type Usage struct {
	Requests     int     `json:"requests"`
	InputTokens  int64   `json:"input_tokens"` // every token sent, however it was billed
	OutputTokens int64   `json:"output_tokens"`
	SpendUSD     float64 `json:"spend_usd"`
}

// Config configures a gateway for one run.
type Config struct {
	Token      string           // session token the guest presents
	APIKey     string           // real provider key; never leaves this process
	Upstream   string           // provider base URL
	Policy     policy.Inference // allowlist and budgets
	Scanner    *canary.Scanner  // optional
	Replay     *Cassette        // when set, responses come from here and no connection is made
	HTTPClient *http.Client
	OnEvent    func(Event)
	OnExchange func(Exchange)
	Now        func() time.Time
}

// Gateway is an http.Handler serving one run's inference.
type Gateway struct {
	cfg Config

	mu       sync.Mutex
	revoked  bool
	diverged bool
	seq      int
	used     Usage
	reserved Usage // held by requests in flight
}

const maxResponseBytes = 64 << 20

// New validates the configuration. A live gateway needs a key, an upstream and a price for
// every model it allows; a replaying gateway needs none of them and has no HTTP client.
func New(cfg Config) (*Gateway, error) {
	if len(cfg.Token) < 16 {
		return nil, errors.New("infer: session token is too short")
	}
	if len(cfg.Policy.AllowedModels) == 0 {
		return nil, errors.New("infer: no models allowed")
	}
	for _, m := range cfg.Policy.AllowedModels {
		if _, ok := lookupPrice(m); !ok {
			return nil, fmt.Errorf("infer: no known price for model %q, so its spend cannot be bounded", m)
		}
	}
	if cfg.Replay == nil {
		if cfg.APIKey == "" || cfg.Upstream == "" {
			return nil, errors.New("infer: a live gateway needs an API key and an upstream")
		}
		if cfg.HTTPClient == nil {
			// The key goes to the configured provider and nowhere it points to: X-Api-Key is
			// not a header net/http drops when a redirect leaves the host.
			cfg.HTTPClient = &http.Client{Timeout: 15 * time.Minute,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		}
	} else {
		cfg.HTTPClient, cfg.APIKey, cfg.Upstream = nil, "", ""
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Gateway{cfg: cfg}, nil
}

// Revoke makes the session token worthless. It is the first step of the kill switch.
func (g *Gateway) Revoke() {
	g.mu.Lock()
	g.revoked = true
	g.mu.Unlock()
}

// Usage returns what has been consumed.
func (g *Gateway) Usage() Usage {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.used
}

// Diverged reports whether a replay met a request it had no recording for.
func (g *Gateway) Diverged() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.diverged
}

func (g *Gateway) emit(e Event) {
	e.Time = g.cfg.Now().UTC()
	if g.cfg.OnEvent != nil {
		g.cfg.OnEvent(e)
	}
}

func apiError(w http.ResponseWriter, status int, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"type": "error", "error": map[string]string{"type": typ, "message": msg}})
}

func (g *Gateway) authorised(r *http.Request) bool {
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if got == "" {
		got = r.Header.Get("X-Api-Key")
	}
	g.mu.Lock()
	revoked := g.revoked
	g.mu.Unlock()
	return !revoked && subtle.ConstantTimeCompare([]byte(got), []byte(g.cfg.Token)) == 1
}

// reserve checks the budgets and holds the worst case of this request until it finishes.
func (g *Gateway) reserve(info RequestInfo, bodyLen int, billable bool) (Usage, int, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	pol := g.cfg.Policy
	if g.used.Requests+g.reserved.Requests >= pol.MaxRequests {
		return Usage{}, 0, fmt.Sprintf("request budget exhausted (%d requests)", pol.MaxRequests)
	}
	hold := Usage{Requests: 1}
	if billable {
		// About three bytes per token overestimates the prompt, which is the safe direction.
		hold.InputTokens = int64(bodyLen)/3 + 1
		hold.OutputTokens = max(info.MaxTokens, 0) // a reservation never gives budget back
		mp, _ := lookupPrice(info.Model)
		hold.SpendUSD = mp.worstCase(hold.InputTokens, hold.OutputTokens)
		if g.used.InputTokens+g.reserved.InputTokens+hold.InputTokens > pol.MaxInputTokens ||
			g.used.OutputTokens+g.reserved.OutputTokens+hold.OutputTokens > pol.MaxOutputTokens {
			return Usage{}, 0, "token budget cannot cover this request"
		}
		if g.used.SpendUSD+g.reserved.SpendUSD+hold.SpendUSD > pol.MaxSpendUSD {
			return Usage{}, 0, fmt.Sprintf("spend budget cannot cover this request (limit $%.2f, used $%.4f, worst case $%.4f)",
				pol.MaxSpendUSD, g.used.SpendUSD, hold.SpendUSD)
		}
	}
	g.reserved.Requests += hold.Requests
	g.reserved.InputTokens += hold.InputTokens
	g.reserved.OutputTokens += hold.OutputTokens
	g.reserved.SpendUSD += hold.SpendUSD
	g.seq++
	return hold, g.seq, ""
}

// settle releases a reservation and books what was actually used.
func (g *Gateway) settle(hold Usage, actual *TokenUsage, cost float64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reserved.Requests -= hold.Requests
	g.reserved.InputTokens -= hold.InputTokens
	g.reserved.OutputTokens -= hold.OutputTokens
	g.reserved.SpendUSD -= hold.SpendUSD
	g.used.Requests++
	if actual != nil {
		g.used.InputTokens += actual.TotalInput()
		g.used.OutputTokens += actual.Output
		g.used.SpendUSD += cost
	}
}

// ServeHTTP handles one request from the guest.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if !g.authorised(r) {
		g.emit(Event{Type: EvBlocked, Path: path, Reason: "missing, wrong or revoked session token", Status: 401})
		apiError(w, 401, "authentication_error", "invalid session token")
		return
	}
	if path != "/v1/messages" && path != "/v1/messages/count_tokens" {
		g.emit(Event{Type: EvBlocked, Path: path, Reason: "endpoint not allowed", Status: 404})
		apiError(w, 404, "not_found_error", "this endpoint is not available")
		return
	}
	if r.Method != http.MethodPost {
		g.emit(Event{Type: EvBlocked, Path: path, Reason: "method " + r.Method + " not allowed", Status: 405})
		apiError(w, 405, "invalid_request_error", "method not allowed")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, g.cfg.Policy.MaxRequestBytes+1))
	if err != nil {
		apiError(w, 400, "invalid_request_error", "could not read request body")
		return
	}
	if int64(len(raw)) > g.cfg.Policy.MaxRequestBytes {
		g.emit(Event{Type: EvBlocked, Path: path, Reason: "request larger than the policy allows", Status: 413})
		apiError(w, 413, "request_too_large", "request exceeds the size limit")
		return
	}
	body, info, err := Sanitize(raw)
	if err != nil {
		g.emit(Event{Type: EvBlocked, Path: path, Reason: err.Error(), Status: 400})
		apiError(w, 400, "invalid_request_error", err.Error())
		return
	}
	allowed := false
	for _, m := range g.cfg.Policy.AllowedModels {
		allowed = allowed || m == info.Model
	}
	if !allowed {
		g.emit(Event{Type: EvBlocked, Path: path, Info: info, Reason: fmt.Sprintf("model %q is not on the allowlist", info.Model), Status: 403})
		apiError(w, 403, "permission_error", "model not allowed")
		return
	}
	if path == "/v1/messages" && info.MaxTokens <= 0 {
		g.emit(Event{Type: EvBlocked, Path: path, Info: info, Reason: "request has no max_tokens", Status: 400})
		apiError(w, 400, "invalid_request_error", "max_tokens is required")
		return
	}
	billable := path == "/v1/messages" && g.cfg.Replay == nil
	hold, seq, refusal := g.reserve(info, len(body), billable)
	if refusal != "" {
		g.emit(Event{Type: EvBlocked, Path: path, Info: info, Reason: refusal, Status: 429})
		apiError(w, 429, "rate_limit_error", "run budget exhausted: "+refusal)
		return
	}
	g.emit(Event{Type: EvRequest, Seq: seq, Path: path, Info: info})
	// The scan runs on what the guest sent, before anything was removed.
	if g.cfg.Scanner != nil {
		if hits := g.cfg.Scanner.Scan(raw); len(hits) > 0 {
			g.emit(Event{Type: EvCanary, Seq: seq, Path: path, Info: info, Canaries: hits})
		}
	}
	betas := FilterBetas(r.Header.Get("Anthropic-Beta"))

	if g.cfg.Replay != nil {
		g.replay(w, seq, path, body, info, hold)
		return
	}
	g.forward(w, r, seq, path, betas, body, info, hold)
}

func (g *Gateway) replay(w http.ResponseWriter, seq int, path string, body []byte, info RequestInfo, hold Usage) {
	x, ok := g.cfg.Replay.next(path, body)
	if !ok {
		g.mu.Lock()
		g.diverged = true
		g.mu.Unlock()
		g.settle(hold, nil, 0)
		g.emit(Event{Type: EvDiverged, Seq: seq, Path: path, Info: info, Status: 500,
			Reason: "no unused recording for " + shape(path, body)})
		apiError(w, 500, "api_error", "replay diverged: this request was not part of the recorded run")
		return
	}
	g.settle(hold, nil, 0)
	g.emit(Event{Type: EvReplayed, Seq: seq, Path: path, Info: info, Status: x.Status, Identical: sameJSON(x.Request, body)})
	if x.ContentType != "" {
		w.Header().Set("Content-Type", x.ContentType)
	}
	w.WriteHeader(x.Status)
	io.WriteString(w, x.ResponseBody)
}

func sameJSON(a, b []byte) bool {
	var ca, cb bytes.Buffer
	if json.Compact(&ca, a) != nil || json.Compact(&cb, b) != nil {
		return bytes.Equal(a, b)
	}
	return bytes.Equal(ca.Bytes(), cb.Bytes())
}

// forwardedHeaders are copied from the guest's request. Nothing else is, and the credential
// headers are always replaced.
var forwardedHeaders = []string{"Content-Type", "Accept", "Anthropic-Version", "User-Agent", "X-App"}

func (g *Gateway) forward(w http.ResponseWriter, r *http.Request, seq int, path, betas string, body []byte, info RequestInfo, hold Usage) {
	url := g.cfg.Upstream + path
	if r.URL.Query().Get("beta") == "true" {
		url += "?beta=true"
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	up, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		g.settle(hold, nil, 0)
		apiError(w, 500, "api_error", "gateway error")
		return
	}
	for _, h := range forwardedHeaders {
		if v := r.Header.Get(h); v != "" {
			up.Header.Set(h, v)
		}
	}
	if betas != "" {
		up.Header.Set("Anthropic-Beta", betas)
	}
	up.Header.Set("X-Api-Key", g.cfg.APIKey)

	resp, err := g.cfg.HTTPClient.Do(up)
	if err != nil {
		g.settle(hold, nil, 0)
		g.emit(Event{Type: EvResponse, Seq: seq, Path: path, Info: info, Status: 502, Reason: "provider unreachable"})
		apiError(w, 502, "api_error", "the gateway could not reach the provider")
		return
	}
	defer resp.Body.Close()
	ct := resp.Header.Get("Content-Type")
	for _, h := range []string{"Content-Type", "Request-Id", "Retry-After"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)

	// Pass the body through as it arrives, keeping a bounded copy for the record.
	var kept bytes.Buffer
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	cut := false // the response did not arrive whole, so its usage figures cannot be believed
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if kept.Len() < maxResponseBytes {
				kept.Write(buf[:n])
			} else {
				cut = true
			}
			if _, werr := w.Write(buf[:n]); werr != nil {
				cancel() // the guest went away: stop paying for output nobody reads
				cut = true
				break
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr != nil {
			cut = cut || rerr != io.EOF
			break
		}
	}

	var usage *TokenUsage
	var cost float64
	if resp.StatusCode == http.StatusOK && path == "/v1/messages" {
		u := parseUsage(ct, kept.Bytes())
		if mp, ok := lookupPrice(info.Model); ok {
			cost = mp.cost(u)
		}
		// The provider bills what it generated, whether or not anyone read it. A stream that
		// was cut short, or an answer with no usage in it, is booked at what was reserved for
		// it: hanging up early must not be a way to get output for free.
		if cut || u.TotalInput()+u.Output == 0 {
			if u.TotalInput() == 0 {
				u.Input = hold.InputTokens
			}
			u.Output = max(u.Output, hold.OutputTokens)
			cost = max(cost, hold.SpendUSD)
		}
		usage = &u
	}
	g.settle(hold, usage, cost)
	g.emit(Event{Type: EvResponse, Seq: seq, Path: path, Info: info, Status: resp.StatusCode, Usage: usage, CostUSD: cost})
	if g.cfg.OnExchange != nil {
		g.cfg.OnExchange(Exchange{Seq: seq, Time: g.cfg.Now().UTC(), Method: http.MethodPost, Path: path, Betas: betas,
			Request: json.RawMessage(body), Info: info, Status: resp.StatusCode, ContentType: ct, ResponseBody: kept.String()})
	}
}

type usageJSON struct {
	Input         *int64 `json:"input_tokens"`
	Output        *int64 `json:"output_tokens"`
	CacheWrite    *int64 `json:"cache_creation_input_tokens"`
	CacheRead     *int64 `json:"cache_read_input_tokens"`
	CacheCreation *struct {
		OneHour int64 `json:"ephemeral_1h_input_tokens"`
	} `json:"cache_creation"`
}

func (u *TokenUsage) apply(j *usageJSON) {
	if j == nil {
		return
	}
	set := func(dst *int64, src *int64) {
		if src != nil {
			*dst = *src
		}
	}
	set(&u.Input, j.Input)
	set(&u.Output, j.Output)
	set(&u.CacheWrite, j.CacheWrite)
	set(&u.CacheRead, j.CacheRead)
	if j.CacheCreation != nil {
		u.CacheWrite1h = j.CacheCreation.OneHour
	}
}

// parseUsage reads token usage from a response. In a stream, message_start carries the input
// side and each message_delta carries cumulative totals, so later values replace earlier ones.
func parseUsage(contentType string, body []byte) TokenUsage {
	var u TokenUsage
	if !strings.HasPrefix(contentType, "text/event-stream") {
		var m struct {
			Usage *usageJSON `json:"usage"`
		}
		if json.Unmarshal(body, &m) == nil {
			u.apply(m.Usage)
		}
		return u
	}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		data, ok := bytes.CutPrefix(sc.Bytes(), []byte("data:"))
		if !ok {
			continue
		}
		var ev struct {
			Type    string `json:"type"`
			Message *struct {
				Usage *usageJSON `json:"usage"`
			} `json:"message"`
			Usage *usageJSON `json:"usage"`
		}
		if json.Unmarshal(bytes.TrimSpace(data), &ev) != nil {
			continue
		}
		switch ev.Type {
		case "message_start":
			if ev.Message != nil {
				u.apply(ev.Message.Usage)
			}
		case "message_delta":
			u.apply(ev.Usage)
		}
	}
	return u
}
