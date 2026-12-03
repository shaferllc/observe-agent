package netcheck

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/shaferllc/observe-agent/internal/httpcheck"
)

const (
	defaultPingCount = 3
	maxPingCount     = 10
	// maxPingWait is the longest one echo request waits for its reply.
	maxPingWait = 3 * time.Second
	// maxICMPRead bounds a datagram read: an echo reply is far smaller, a hostile sender gets no more memory.
	maxICMPRead = 1500
)

// ICMPConn is the part of *icmp.PacketConn a ping uses.
type ICMPConn interface {
	WriteTo(b []byte, dst net.Addr) (int, error)
	ReadFrom(b []byte) (int, net.Addr, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

func (r *Runner) listenICMP(network, address string) (ICMPConn, error) {
	if r.ListenICMP != nil {
		return r.ListenICMP(network, address)
	}
	conn, err := icmp.ListenPacket(network, address)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (r *Runner) resolveAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}
	if r.Resolve != nil {
		return r.Resolve(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func (r *Runner) runPing(ctx context.Context, c httpcheck.Check, timeout time.Duration) httpcheck.Outcome {
	host := strings.TrimSpace(c.Host)
	if host == "" {
		return failure("The assignment has no host", "Invalid ping target")
	}
	if err := r.Policy.CheckHost(ctx, host); err != nil {
		return refused(err)
	}
	addrs, err := r.resolveAddrs(ctx, host)
	if err != nil || len(addrs) == 0 {
		reason := "Could not resolve host: " + host
		return failure(reason, reason)
	}
	// Only addresses the policy approves are pinged, and the one pinged is the one approved: a name cannot answer
	// differently between the check and the send.
	var targets []netip.Addr
	var denied error
	for _, addr := range addrs {
		if err := r.Policy.CheckAddr(host, addr); err != nil {
			denied = cmp.Or(denied, err)
			continue
		}
		targets = append(targets, addr)
	}
	if len(targets) == 0 {
		return refused(denied)
	}

	count := c.Count
	if count <= 0 {
		count = defaultPingCount
	}
	count = min(count, maxPingCount)

	return r.pingAny(ctx, host, targets, count, timeout)
}

// pingAny pings the addresses one after another and is up on the first that answers, so a name with an address the
// host cannot reach (an IPv6 one on an IPv4-only network) still works. Each address gets an equal share of what is left
// of the time. When none answers it reports the last loss; when no address could even get a socket, that.
func (r *Runner) pingAny(ctx context.Context, host string, targets []netip.Addr, count int, timeout time.Duration) httpcheck.Outcome {
	deadline, _ := ctx.Deadline()
	var last, lastReached httpcheck.Outcome
	var reached bool
	skipped := map[bool]error{}
	for i, target := range targets {
		if skipped[target.Is6()] != nil {
			continue
		}
		share := time.Until(deadline) / time.Duration(len(targets)-i)
		if share <= 0 {
			break
		}
		attemptCtx, cancel := context.WithTimeout(ctx, share)
		out, socketErr := r.pingAddr(attemptCtx, host, target, count, min(timeout, share))
		cancel()
		if socketErr != nil {
			skipped[target.Is6()] = socketErr
			last = out
			continue
		}
		if out.Up {
			return out
		}
		lastReached, reached = out, true
	}
	if reached {
		return lastReached
	}
	return last
}

// pingAddr sends count echo requests to one address. socketErr is set when no ICMP socket could be opened for it.
func (r *Runner) pingAddr(ctx context.Context, host string, target netip.Addr, count int, timeout time.Duration) (httpcheck.Outcome, error) {
	conn, raw, err := r.openICMP(target)
	if err != nil {
		if icmpDenied(err) {
			return httpcheck.Outcome{
				ErrorState:    httpcheck.ErrorICMPUnavailable,
				ErrorMessage:  "The agent cannot open an ICMP socket: " + err.Error(),
				FailureReason: "ICMP unavailable on the agent host",
			}, err
		}
		reason := "Could not open an ICMP socket"
		return httpcheck.Outcome{ErrorMessage: reason + ": " + clip(err.Error()), FailureReason: reason}, err
	}
	defer conn.Close()

	rtts := pingOnce(ctx, conn, raw, target, count, timeout)
	received := len(rtts)
	if received == 0 {
		return httpcheck.Outcome{
			ErrorMessage:  fmt.Sprintf("No echo reply from %s (%d sent, 0 received)", host, count),
			FailureReason: "Packet loss 100%",
		}, nil
	}
	var total time.Duration
	for _, rtt := range rtts {
		total += rtt
	}
	out := httpcheck.Outcome{Up: true, ResponseTimeMs: int((total / time.Duration(received)).Round(time.Millisecond) / time.Millisecond)}
	if lost := count - received; lost > 0 {
		out.ErrorMessage = fmt.Sprintf("Packet loss %d%% (%d of %d replies)", lost*100/count, received, count)
	}
	return out, nil
}

// openICMP opens an unprivileged datagram ICMP socket, or a raw one when the system refuses that (raw needs root or
// CAP_NET_RAW). raw is true for the second kind, whose addresses are IPAddr rather than UDPAddr.
func (r *Runner) openICMP(target netip.Addr) (conn ICMPConn, raw bool, err error) {
	datagram, rawNet, bind := "udp4", "ip4:icmp", "0.0.0.0"
	if target.Is6() {
		datagram, rawNet, bind = "udp6", "ip6:ipv6-icmp", "::"
	}
	conn, derr := r.listenICMP(datagram, bind)
	if derr == nil {
		return conn, false, nil
	}
	conn, rerr := r.listenICMP(rawNet, bind)
	if rerr == nil {
		return conn, true, nil
	}
	return nil, false, errors.Join(derr, rerr)
}

// icmpDenied is whether a listen error means the host does not allow this agent an ICMP socket (no permission, or no
// ICMP support): the one case that is a state to fix on the agent host rather than a failure of the target.
func icmpDenied(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPROTONOSUPPORT)
}

// pingOnce sends count echo requests one after another and returns the round-trip time of each one answered.
func pingOnce(ctx context.Context, conn ICMPConn, raw bool, target netip.Addr, count int, timeout time.Duration) []time.Duration {
	var dst net.Addr
	if raw {
		dst = &net.IPAddr{IP: net.IP(target.AsSlice())}
	} else {
		dst = &net.UDPAddr{IP: net.IP(target.AsSlice())}
	}
	v6 := target.Is6()
	wait := min(timeout/time.Duration(count), maxPingWait)
	payload := make([]byte, 16)
	_, _ = rand.Read(payload)
	var rtts []time.Duration
	for seq := 1; seq <= count && ctx.Err() == nil; seq++ {
		echoType := icmp.Type(ipv4.ICMPTypeEcho)
		if v6 {
			echoType = ipv6.ICMPTypeEchoRequest
		}
		message := icmp.Message{Type: echoType, Code: 0, Body: &icmp.Echo{ID: os.Getpid() & 0xffff, Seq: seq, Data: payload}}
		wire, err := message.Marshal(nil)
		if err != nil {
			return rtts
		}
		sent := time.Now()
		if _, err := conn.WriteTo(wire, dst); err != nil {
			continue
		}
		if rtt, ok := awaitReply(ctx, conn, v6, seq, payload, sent, wait); ok {
			rtts = append(rtts, rtt)
		}
	}
	return rtts
}

func awaitReply(ctx context.Context, conn ICMPConn, v6 bool, seq int, payload []byte, sent time.Time, wait time.Duration) (time.Duration, bool) {
	deadline := sent.Add(wait)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetReadDeadline(deadline)
	buf := make([]byte, maxICMPRead)
	proto, replyType := 1, icmp.Type(ipv4.ICMPTypeEchoReply)
	if v6 {
		proto, replyType = 58, ipv6.ICMPTypeEchoReply
	}
	for ctx.Err() == nil {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return 0, false
		}
		message, err := icmp.ParseMessage(proto, buf[:n])
		if err != nil || message.Type != replyType {
			continue
		}
		// The kernel may rewrite an unprivileged socket's echo ID, so a reply is matched on sequence and payload.
		if echo, ok := message.Body.(*icmp.Echo); ok && echo.Seq == seq && bytes.Equal(echo.Data, payload) {
			return time.Since(sent), true
		}
	}
	return 0, false
}
