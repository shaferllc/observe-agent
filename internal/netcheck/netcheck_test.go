package netcheck

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"github.com/shaferllc/observe-agent/internal/httpcheck"
	"github.com/shaferllc/observe-agent/internal/policy"
)

type allowAll struct{}

func (allowAll) CheckHost(context.Context, string) error { return nil }
func (allowAll) CheckAddr(string, netip.Addr) error      { return nil }

type refuseAll struct{}

func (refuseAll) CheckHost(context.Context, string) error {
	return errors.New("outside OBSERVE_ALLOW_TARGETS")
}
func (refuseAll) CheckAddr(string, netip.Addr) error {
	return errors.New("outside OBSERVE_ALLOW_TARGETS")
}

func runner() *Runner { return &Runner{Policy: allowAll{}} }

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func portOf(l net.Listener) int { return l.Addr().(*net.TCPAddr).Port }

func tcpCheck(port int) httpcheck.Check {
	return httpcheck.Check{MonitorID: "m", Type: "tcp", Host: "127.0.0.1", Port: port, TimeoutSeconds: 2}
}

func TestTCPOpenPortIsUp(t *testing.T) {
	l := listen(t)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	out := runner().Run(context.Background(), tcpCheck(portOf(l)))
	if !out.Up || out.FailureReason != "" {
		t.Fatalf("outcome %+v", out)
	}
}

func TestTCPRefusedPortIsDownWithPortInReason(t *testing.T) {
	l := listen(t)
	port := portOf(l)
	l.Close()
	out := runner().Run(context.Background(), tcpCheck(port))
	if out.Up || out.FailureReason != "Port "+strconv.Itoa(port)+" refused" {
		t.Fatalf("outcome %+v", out)
	}
	if out.ErrorState != "" || out.Blocked {
		t.Fatalf("a refused port is a plain failure: %+v", out)
	}
}

func serveReply(t *testing.T, l net.Listener, reply string, echoSeen chan<- string) {
	t.Helper()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if echoSeen != nil {
					_ = c.SetReadDeadline(time.Now().Add(time.Second))
					buf := make([]byte, 64)
					n, _ := c.Read(buf)
					echoSeen <- string(buf[:n])
				}
				_, _ = c.Write([]byte(reply))
			}()
		}
	}()
}

func TestTCPSendsStringAndMatchesExpectedSubstring(t *testing.T) {
	l := listen(t)
	seen := make(chan string, 1)
	serveReply(t, l, "220 mail ready\r\n", seen)
	check := tcpCheck(portOf(l))
	check.SendString = "HELO observe\r\n"
	check.ExpectedResponse = "220 mail"
	out := runner().Run(context.Background(), check)
	if !out.Up {
		t.Fatalf("outcome %+v", out)
	}
	if got := <-seen; got != "HELO observe\r\n" {
		t.Fatalf("server received %q", got)
	}
}

func TestTCPBannerWithoutExpectedTextFails(t *testing.T) {
	l := listen(t)
	serveReply(t, l, "SSH-2.0-OpenSSH\r\n", nil)
	check := tcpCheck(portOf(l))
	check.ExpectedResponse = "220"
	out := runner().Run(context.Background(), check)
	if out.Up || !strings.Contains(out.FailureReason, "did not contain the expected text") || !strings.Contains(out.FailureReason, "SSH-2.0") {
		t.Fatalf("outcome %+v", out)
	}
}

func TestTCPSilentServerTimesOutWaitingForExpectedText(t *testing.T) {
	l := listen(t)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	check := tcpCheck(portOf(l))
	check.ExpectedResponse = "hello"
	check.TimeoutSeconds = 1
	started := time.Now()
	out := runner().Run(context.Background(), check)
	if out.Up || !strings.Contains(out.FailureReason, "before the timeout") || time.Since(started) > 3*time.Second {
		t.Fatalf("outcome %+v after %s", out, time.Since(started))
	}
}

func TestTCPReadIsBounded(t *testing.T) {
	l := listen(t)
	serveReply(t, l, strings.Repeat("x", 1<<20), nil)
	check := tcpCheck(portOf(l))
	check.ExpectedResponse = "never"
	out := runner().Run(context.Background(), check)
	if out.Up || len(out.FailureReason) > 400 {
		t.Fatalf("the failure quotes too much: %d bytes", len(out.FailureReason))
	}
}

func TestTCPRefusedByPolicyIsBlocked(t *testing.T) {
	r := &Runner{Policy: refuseAll{}}
	out := r.Run(context.Background(), tcpCheck(9))
	if out.Up || !out.Blocked || !strings.HasPrefix(out.FailureReason, "Refused by the agent") {
		t.Fatalf("outcome %+v", out)
	}
}

func TestTCPGuardedDialerRefusalIsBlocked(t *testing.T) {
	pol, err := policy.Parse("10.0.0.0/8", true)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Policy: allowAll{}, Dial: pol.DialContext(&net.Dialer{Timeout: time.Second})}
	out := r.Run(context.Background(), tcpCheck(80))
	if out.Up || !out.Blocked {
		t.Fatalf("outcome %+v", out)
	}
}

func TestTCPInvalidAssignmentFails(t *testing.T) {
	out := runner().Run(context.Background(), httpcheck.Check{Type: "tcp", Host: "127.0.0.1", Port: 0})
	if out.Up || out.FailureReason == "" {
		t.Fatalf("outcome %+v", out)
	}
}

// fakeICMP answers echo requests the way a host would; drop says which sequence numbers get no reply.
type fakeICMP struct {
	replies chan []byte
	drop    func(seq int) bool
	closed  bool
}

func newFakeICMP(drop func(int) bool) *fakeICMP {
	return &fakeICMP{replies: make(chan []byte, 16), drop: drop}
}

func (f *fakeICMP) WriteTo(b []byte, _ net.Addr) (int, error) {
	m, err := icmp.ParseMessage(1, b)
	if err != nil {
		return 0, err
	}
	echo := m.Body.(*icmp.Echo)
	if f.drop != nil && f.drop(echo.Seq) {
		return len(b), nil
	}
	reply := icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: echo.ID, Seq: echo.Seq, Data: echo.Data}}
	wire, _ := reply.Marshal(nil)
	f.replies <- wire
	return len(b), nil
}

func (f *fakeICMP) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case wire := <-f.replies:
		return copy(b, wire), &net.UDPAddr{}, nil
	case <-time.After(300 * time.Millisecond):
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (f *fakeICMP) SetReadDeadline(time.Time) error { return nil }
func (f *fakeICMP) Close() error                    { f.closed = true; return nil }

func pingRunner(conn *fakeICMP) *Runner {
	return &Runner{Policy: allowAll{}, ListenICMP: func(string, string) (ICMPConn, error) { return conn, nil }}
}

func pingCheck() httpcheck.Check {
	return httpcheck.Check{MonitorID: "m", Type: "ping", Host: "10.0.0.9", Count: 3, TimeoutSeconds: 3}
}

func TestPingAllRepliesIsUp(t *testing.T) {
	conn := newFakeICMP(nil)
	out := pingRunner(conn).Run(context.Background(), pingCheck())
	if !out.Up || out.ErrorMessage != "" || !conn.closed {
		t.Fatalf("outcome %+v closed=%v", out, conn.closed)
	}
}

func TestPingPartialLossIsUpAndSaysSo(t *testing.T) {
	out := pingRunner(newFakeICMP(func(seq int) bool { return seq == 2 })).Run(context.Background(), pingCheck())
	if !out.Up || !strings.HasPrefix(out.ErrorMessage, "Packet loss 33%") {
		t.Fatalf("outcome %+v", out)
	}
}

func TestPingTotalLossIsDown(t *testing.T) {
	out := pingRunner(newFakeICMP(func(int) bool { return true })).Run(context.Background(), pingCheck())
	if out.Up || out.FailureReason != "Packet loss 100%" || out.ErrorState != "" {
		t.Fatalf("outcome %+v", out)
	}
}

func TestPingWithoutAnyICMPSocketIsUnavailableNotDown(t *testing.T) {
	var networks []string
	r := &Runner{Policy: allowAll{}, ListenICMP: func(network, _ string) (ICMPConn, error) {
		networks = append(networks, network)
		return nil, os.ErrPermission
	}}
	out := r.Run(context.Background(), pingCheck())
	if out.Up || out.ErrorState != httpcheck.ErrorICMPUnavailable {
		t.Fatalf("outcome %+v", out)
	}
	if len(networks) != 2 || networks[0] != "udp4" || networks[1] != "ip4:icmp" {
		t.Fatalf("tried %v, want unprivileged udp then raw", networks)
	}
}

func TestPingFallsBackToRawSocket(t *testing.T) {
	conn := newFakeICMP(nil)
	r := &Runner{Policy: allowAll{}, ListenICMP: func(network, _ string) (ICMPConn, error) {
		if network == "udp4" {
			return nil, os.ErrPermission
		}
		return conn, nil
	}}
	if out := r.Run(context.Background(), pingCheck()); !out.Up {
		t.Fatalf("outcome %+v", out)
	}
}

func TestPingRefusedByPolicyIsBlockedAndOpensNoSocket(t *testing.T) {
	r := &Runner{Policy: refuseAll{}, ListenICMP: func(string, string) (ICMPConn, error) {
		t.Fatal("a socket was opened for a refused target")
		return nil, nil
	}}
	out := r.Run(context.Background(), pingCheck())
	if out.Up || !out.Blocked {
		t.Fatalf("outcome %+v", out)
	}
}

func TestPingResolvesNameThenChecksEachAddress(t *testing.T) {
	conn := newFakeICMP(nil)
	r := pingRunner(conn)
	r.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil
	}
	check := pingCheck()
	check.Host = "router.lan"
	if out := r.Run(context.Background(), check); !out.Up {
		t.Fatalf("outcome %+v", out)
	}
	r.Resolve = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("nxdomain") }
	if out := r.Run(context.Background(), check); out.Up || !strings.HasPrefix(out.FailureReason, "Could not resolve host") {
		t.Fatalf("outcome %+v", out)
	}
}

// dnsServer answers every query with the records the handler returns, on a local UDP port.
func dnsServer(t *testing.T, handler func(q dns.Question) (rcode int, answers []dns.RR)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		rcode, answers := handler(r.Question[0])
		m.Rcode = rcode
		m.Answer = answers
		_ = w.WriteMsg(m)
	})}
	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	go func() { _ = server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })
	return pc.LocalAddr().String()
}

func aRecord(name, ip string) dns.RR {
	return &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip)}
}

func dnsCheck(resolver string) httpcheck.Check {
	return httpcheck.Check{MonitorID: "m", Type: "dns", Name: "app.internal", RecordType: "A", Resolver: resolver, TimeoutSeconds: 2}
}

func TestDNSExpectedValueInAnswerIsUp(t *testing.T) {
	addr := dnsServer(t, func(q dns.Question) (int, []dns.RR) {
		return dns.RcodeSuccess, []dns.RR{aRecord(q.Name, "10.0.0.5"), aRecord(q.Name, "10.0.0.6")}
	})
	check := dnsCheck(addr)
	check.Expected = "10.0.0.6, 10.0.0.5"
	if out := runner().Run(context.Background(), check); !out.Up {
		t.Fatalf("outcome %+v", out)
	}
}

func TestDNSWrongAnswerSaysExpectedAndGot(t *testing.T) {
	addr := dnsServer(t, func(q dns.Question) (int, []dns.RR) {
		return dns.RcodeSuccess, []dns.RR{aRecord(q.Name, "10.0.0.9")}
	})
	check := dnsCheck(addr)
	check.Expected = "10.0.0.5"
	out := runner().Run(context.Background(), check)
	if out.Up || out.FailureReason != "Expected 10.0.0.5, got 10.0.0.9" {
		t.Fatalf("outcome %+v", out)
	}
}

func TestDNSWithoutExpectedValueNeedsAnyAnswer(t *testing.T) {
	addr := dnsServer(t, func(q dns.Question) (int, []dns.RR) { return dns.RcodeSuccess, nil })
	out := runner().Run(context.Background(), dnsCheck(addr))
	if out.Up || out.FailureReason != "No A records for app.internal" {
		t.Fatalf("outcome %+v", out)
	}
}

func TestDNSNXDomainIsDown(t *testing.T) {
	addr := dnsServer(t, func(q dns.Question) (int, []dns.RR) { return dns.RcodeNameError, nil })
	out := runner().Run(context.Background(), dnsCheck(addr))
	if out.Up || !strings.HasPrefix(out.FailureReason, "NXDOMAIN") {
		t.Fatalf("outcome %+v", out)
	}
}

func TestDNSMXAndCNAMEMatchWithOrWithoutPriorityAndDot(t *testing.T) {
	addr := dnsServer(t, func(q dns.Question) (int, []dns.RR) {
		return dns.RcodeSuccess, []dns.RR{&dns.MX{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeMX, Class: dns.ClassINET}, Preference: 10, Mx: "Mail.Example.com."}}
	})
	for _, expected := range []string{"mail.example.com", "10 mail.example.com.", "MAIL.example.com"} {
		check := dnsCheck(addr)
		check.RecordType = "MX"
		check.Expected = expected
		if out := runner().Run(context.Background(), check); !out.Up {
			t.Fatalf("expected %q: outcome %+v", expected, out)
		}
	}
}

func TestDNSUsesSystemResolverFromResolvConf(t *testing.T) {
	addr := dnsServer(t, func(q dns.Question) (int, []dns.RR) { return dns.RcodeSuccess, []dns.RR{aRecord(q.Name, "10.0.0.5")} })
	host, port, _ := net.SplitHostPort(addr)
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte("nameserver "+host+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runner()
	r.ResolvConf = path
	r.DNSExchange = func(ctx context.Context, network string, m *dns.Msg, address string) (*dns.Msg, time.Duration, error) {
		return defaultExchange(ctx, network, m, net.JoinHostPort(host, port))
	}
	check := dnsCheck("")
	check.Expected = "10.0.0.5"
	if out := r.Run(context.Background(), check); !out.Up {
		t.Fatalf("outcome %+v", out)
	}
}

func TestDNSNoSystemResolverFails(t *testing.T) {
	r := runner()
	r.ResolvConf = filepath.Join(t.TempDir(), "missing")
	if out := r.Run(context.Background(), dnsCheck("")); out.Up || out.FailureReason != "No DNS resolver available" {
		t.Fatalf("outcome %+v", out)
	}
}

func TestDNSResolverMustBeAnIPAndPassPolicy(t *testing.T) {
	if out := runner().Run(context.Background(), dnsCheck("dns.example.com")); out.Up || out.Blocked {
		t.Fatalf("a resolver name is a plain failure: %+v", out)
	}
	r := &Runner{Policy: refuseAll{}}
	if out := r.Run(context.Background(), dnsCheck("10.0.0.2")); out.Up || !out.Blocked {
		t.Fatalf("outcome %+v", out)
	}
}

func TestDNSTruncatedReplyRetriesOverTCP(t *testing.T) {
	var networks []string
	r := runner()
	r.DNSExchange = func(_ context.Context, network string, m *dns.Msg, _ string) (*dns.Msg, time.Duration, error) {
		networks = append(networks, network)
		reply := new(dns.Msg)
		reply.SetReply(m)
		if network == "udp" {
			reply.Truncated = true
		} else {
			reply.Answer = []dns.RR{aRecord(m.Question[0].Name, "10.0.0.5")}
		}
		return reply, time.Millisecond, nil
	}
	check := dnsCheck("10.0.0.2")
	check.Expected = "10.0.0.5"
	if out := r.Run(context.Background(), check); !out.Up || strings.Join(networks, ",") != "udp,tcp" {
		t.Fatalf("outcome %+v networks %v", out, networks)
	}
}

func TestDNSQueryTimeoutIsDown(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	check := dnsCheck(pc.LocalAddr().String())
	check.TimeoutSeconds = 1
	out := runner().Run(context.Background(), check)
	if out.Up || !strings.Contains(out.FailureReason, "timed out") {
		t.Fatalf("outcome %+v", out)
	}
}
