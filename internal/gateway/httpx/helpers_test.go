package httpx

import (
	"context"
	"net"
)

// dialTo sends every connection to the sink, whatever host was asked for, the way the
// redirect rule in the run's network namespace does.
func dialTo(addr string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp4", addr)
	}
}
