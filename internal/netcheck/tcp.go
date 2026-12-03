package netcheck

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shaferllc/observe-agent/internal/httpcheck"
)

// maxTCPRead bounds how much of a reply is read when the check expects one.
const maxTCPRead = 4096

func (r *Runner) runTCP(ctx context.Context, c httpcheck.Check, timeout time.Duration) httpcheck.Outcome {
	host := strings.TrimSpace(c.Host)
	if host == "" || c.Port < 1 || c.Port > 65535 {
		return failure("The assignment has no valid host and port", "Invalid TCP target")
	}
	if err := r.Policy.CheckHost(ctx, host); err != nil {
		return refused(err)
	}
	port := strconv.Itoa(c.Port)
	started := time.Now()
	conn, err := r.dial(ctx, net.JoinHostPort(host, port))
	connectMs := responseMs(started)
	if err != nil {
		return tcpFailure(ctx, err, host, c.Port, timeout, connectMs)
	}
	defer conn.Close()

	out := httpcheck.Outcome{Up: true, ResponseTimeMs: connectMs}
	if c.ExpectedResponse == "" && c.SendString == "" {
		return out
	}
	_ = conn.SetDeadline(deadlineOf(ctx, timeout))
	if c.SendString != "" {
		if _, err := conn.Write([]byte(c.SendString)); err != nil {
			return tcpExchangeFailure(ctx, err, c.Port, connectMs, "send failed")
		}
	}
	if c.ExpectedResponse == "" {
		return out
	}
	response, err := readUntil(conn, []byte(c.ExpectedResponse), maxTCPRead)
	if bytes.Contains(response, []byte(c.ExpectedResponse)) {
		return out
	}
	reason := "Response from port " + port + " did not contain the expected text"
	if err != nil && isTimeout(ctx, err) {
		reason = "No expected response from port " + port + " before the timeout"
	}
	if len(response) > 0 {
		reason += ": got " + strconv.Quote(clip(string(response)))
	}
	return httpcheck.Outcome{ResponseTimeMs: connectMs, ErrorMessage: reason, FailureReason: reason}
}

func (r *Runner) dial(ctx context.Context, address string) (net.Conn, error) {
	if r.Dial != nil {
		return r.Dial(ctx, "tcp", address)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", address)
}

func deadlineOf(ctx context.Context, fallback time.Duration) time.Time {
	if d, ok := ctx.Deadline(); ok {
		return d
	}
	return time.Now().Add(fallback)
}

// readUntil reads until want is seen, the peer closes, the deadline passes or limit bytes are held; it returns what
// it has, so a failure can quote the reply.
func readUntil(conn net.Conn, want []byte, limit int) ([]byte, error) {
	buf := make([]byte, 0, 512)
	chunk := make([]byte, 512)
	for len(buf) < limit {
		n, err := conn.Read(chunk[:min(len(chunk), limit-len(buf))])
		buf = append(buf, chunk[:n]...)
		if bytes.Contains(buf, want) {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
	return buf, nil
}

func tcpExchangeFailure(ctx context.Context, err error, port, connectMs int, what string) httpcheck.Outcome {
	reason := "Port " + strconv.Itoa(port) + ": " + what
	if isTimeout(ctx, err) {
		reason = "Port " + strconv.Itoa(port) + " timed out while " + what
	}
	return httpcheck.Outcome{ResponseTimeMs: connectMs, ErrorMessage: reason + ": " + err.Error(), FailureReason: reason}
}

func tcpFailure(ctx context.Context, err error, host string, port int, timeout time.Duration, connectMs int) httpcheck.Outcome {
	p := strconv.Itoa(port)
	var reason, message string
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		reason = "Port " + p + " refused"
		message = "Connection refused by " + net.JoinHostPort(host, p)
	case isTimeout(ctx, err):
		reason = "Port " + p + " timed out"
		message = "Operation timed out after " + strconv.Itoa(int(timeout/time.Millisecond)) + " milliseconds"
	case isResolve(err):
		reason = "Could not resolve host: " + host
		message = reason
	case isUnreachable(err):
		reason = "Port " + p + " unreachable"
		message = err.Error()
	default:
		if msg := policyRefusal(err); msg != "" {
			return refused(errors.New(msg))
		}
		reason = "Port " + p + " could not be reached"
		message = err.Error()
	}
	return httpcheck.Outcome{ResponseTimeMs: connectMs, ErrorMessage: message, FailureReason: reason}
}

func isResolve(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr)
}

func isUnreachable(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH)
}

// policyRefusal is the policy's reason when the guarded dialer refused every address the host resolved to.
func policyRefusal(err error) string {
	text := err.Error()
	if strings.Contains(text, "OBSERVE_ALLOW_TARGETS") || strings.Contains(text, "metadata") {
		return text
	}
	return ""
}
