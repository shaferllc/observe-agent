// Package netcheck runs the private agent's non-HTTP checks: TCP connects, ICMP echo ("ping") and DNS lookups. Every
// target goes through the agent's target policy, like an HTTP check's, and every read is bounded so a hostile or
// chatty target cannot grow the agent's memory.
package netcheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shaferllc/observe-agent/internal/httpcheck"
	"github.com/shaferllc/observe-agent/internal/policy"
)

const (
	// DefaultTimeoutSeconds applies when an assignment carries no timeout.
	DefaultTimeoutSeconds = 10
	// MaxTimeoutSeconds caps what an assignment may ask for.
	MaxTimeoutSeconds = 60
	// maxFailureText caps text copied from a target into a failure reason.
	maxFailureText = 200
)

// Target is the agent's target policy (package policy): CheckHost for a name or address, CheckAddr for one resolved
// address.
type Target interface {
	CheckHost(ctx context.Context, host string) error
	CheckAddr(host string, addr netip.Addr) error
}

// Runner runs TCP, ping and DNS checks. It is safe for concurrent use.
type Runner struct {
	Policy Target
	// Dial opens a TCP connection through the policy's guarded dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Resolve looks a name up for ping; the system resolver when nil.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// ListenICMP opens an ICMP socket (network is "udp4", "udp6", "ip4:icmp" or "ip6:ipv6-icmp"); tests replace it.
	ListenICMP func(network, address string) (ICMPConn, error)
	// ResolvConf is the resolver file the system DNS resolver comes from; /etc/resolv.conf when empty.
	ResolvConf string
	// DNSExchange sends one DNS query; the miekg client when nil. Tests replace it.
	DNSExchange dnsExchanger
}

// Supports reports whether the check type is one this package runs.
func Supports(checkType string) bool {
	switch strings.ToLower(checkType) {
	case "tcp", "ping", "dns":
		return true
	}
	return false
}

// Run runs one check and reports what it found. A panic is left to the caller's recover.
func (r *Runner) Run(ctx context.Context, c httpcheck.Check) httpcheck.Outcome {
	timeout := time.Duration(clampTimeout(c.TimeoutSeconds)) * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	switch strings.ToLower(c.Type) {
	case "tcp":
		return r.runTCP(ctx, c, timeout)
	case "ping":
		return r.runPing(ctx, c, timeout)
	case "dns":
		return r.runDNS(ctx, c, timeout)
	}
	return failure("The agent cannot run a "+c.Type+" check", "Unsupported check type")
}

func clampTimeout(seconds int) int {
	switch {
	case seconds <= 0:
		return DefaultTimeoutSeconds
	case seconds > MaxTimeoutSeconds:
		return MaxTimeoutSeconds
	}
	return seconds
}

func failure(message, reason string) httpcheck.Outcome {
	return httpcheck.Outcome{ErrorMessage: message, FailureReason: reason}
}

func responseMs(started time.Time) int {
	return int(time.Since(started).Round(time.Millisecond) / time.Millisecond)
}

func msPtr(n int) *int { return &n }

// refused is the outcome of a target the agent's own policy would not let it reach.
func refused(err error) httpcheck.Outcome {
	message := "Refused by the agent: " + err.Error()
	var resolveErr *policy.ResolveError
	if errors.As(err, &resolveErr) {
		message = err.Error()
	}
	return httpcheck.Outcome{ErrorMessage: message, FailureReason: message, Blocked: true}
}

func isTimeout(ctx context.Context, err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || (ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded)) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// clip cuts text a target sent to at most maxFailureText bytes, as printable UTF-8.
func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || (r < 0x20 && r != ' ') || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) <= maxFailureText {
		return s
	}
	cut := maxFailureText
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func describe(format string, args ...any) string { return fmt.Sprintf(format, args...) }
