package infer

import (
	"regexp"
)

// price is USD per million tokens.
type price struct {
	In, Out, Write5m, Write1h, Read float64
}

type modelPrice struct {
	base price
	// Some models charge more once the prompt passes a size. Zero means no such tier.
	longOver int64
	long     price
}

// prices is the published price list as of 2026-12-16
// (https://platform.claude.com/docs/en/about-claude/pricing). A model that is not listed here
// cannot be put on a policy's allowlist, because its spend could not be bounded.
var prices = map[string]modelPrice{
	"claude-fable-5-2":  {base: price{8, 40, 10, 16, 0.20}},
	"claude-mythos-5-2": {base: price{8, 40, 10, 16, 0.20}},
	"claude-opus-5-5":   {base: price{4, 20, 5, 8, 0.20}},
	"claude-opus-5":     {base: price{5, 25, 6.25, 10, 0.50}},
	"claude-sonnet-5-5": {base: price{2, 10, 2.50, 4, 0.10}},
	"claude-sonnet-5":   {base: price{2, 10, 2.50, 4, 0.20}},
	"claude-sonnet-4-6": {base: price{3, 15, 3.75, 6, 0.30}},
	"claude-haiku-5-5": {base: price{0.10, 0.50, 0.125, 0.20, 0.01},
		longOver: 100_000, long: price{0.50, 2.50, 0.625, 1, 0.05}},
	"claude-haiku-4-5": {base: price{1, 5, 1.25, 2, 0.10}},
}

var dateSuffix = regexp.MustCompile(`-[0-9]{8}$`)

func lookupPrice(model string) (modelPrice, bool) {
	if p, ok := prices[model]; ok {
		return p, true
	}
	p, ok := prices[dateSuffix.ReplaceAllString(model, "")]
	return p, ok
}

// TokenUsage is the usage block of one response.
type TokenUsage struct {
	Input        int64 `json:"input_tokens"`
	Output       int64 `json:"output_tokens"`
	CacheWrite   int64 `json:"cache_creation_input_tokens"`
	CacheWrite1h int64 `json:"cache_creation_1h_input_tokens"` // part of CacheWrite
	CacheRead    int64 `json:"cache_read_input_tokens"`
}

// TotalInput is every token that was sent to the model, however it was billed.
func (u TokenUsage) TotalInput() int64 { return u.Input + u.CacheWrite + u.CacheRead }

func (mp modelPrice) tier(promptTokens int64) price {
	if mp.longOver > 0 && promptTokens > mp.longOver {
		return mp.long
	}
	return mp.base
}

// cost prices one response.
func (mp modelPrice) cost(u TokenUsage) float64 {
	p := mp.tier(u.TotalInput())
	write5m := u.CacheWrite - u.CacheWrite1h
	return (float64(u.Input)*p.In + float64(write5m)*p.Write5m + float64(u.CacheWrite1h)*p.Write1h +
		float64(u.CacheRead)*p.Read + float64(u.Output)*p.Out) / 1e6
}

// worstCase bounds the cost of a request before it is sent: every input token billed at the
// most expensive input rate, and the full max_tokens of output.
func (mp modelPrice) worstCase(inputTokens, maxTokens int64) float64 {
	p := mp.tier(inputTokens)
	in := max(p.In, p.Write5m, p.Write1h)
	return (float64(inputTokens)*in + float64(maxTokens)*p.Out) / 1e6
}
