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
	"syscall"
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
	return &policy.RefusedError{Reason: "outside OBSERVE_ALLOW_TARGETS"}
}
func (refuseAll) CheckAddr(string, netip.Addr) error {
	return &policy.RefusedError{Reason: "outside OBSERVE_ALLOW_TARGETS"}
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
		return nil, syscall.EPERM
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
			return nil, syscall.EPERM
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

func TestPingOtherListenErrorIsAnOrdinaryFailureNotIcmpUnavailable(t *testing.T) {
	r := &Runner{Policy: allowAll{}, ListenICMP: func(string, string) (ICMPConn, error) {
		return nil, syscall.EMFILE
	}}
	out := r.Run(context.Background(), pingCheck())
	if out.Up || out.ErrorState != "" || out.FailureReason != "Could not open an ICMP socket" {
		t.Fatalf("outcome %+v", out)
	}
}

func TestPingProtocolNotSupportedIsIcmpUnavailable(t *testing.T) {
	r := &Runner{Policy: allowAll{}, ListenICMP: func(string, string) (ICMPConn, error) {
		return nil, syscall.EPROTONOSUPPORT
	}}
	if out := r.Run(context.Background(), pingCheck()); out.ErrorState != httpcheck.ErrorICMPUnavailable {
		t.Fatalf("outcome %+v", out)
	}
}

func TestPingTriesTheNextAddressWhenTheFirstDoesNotAnswer(t *testing.T) {
	silent, answering := newFakeICMP(func(int) bool { return true }), newFakeICMP(nil)
	conns := []*fakeICMP{silent, answering}
	r := &Runner{Policy: allowAll{}, ListenICMP: func(string, string) (ICMPConn, error) {
		conn := conns[0]
		conns = conns[1:]
		return conn, nil
	}}
	r.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.8"), netip.MustParseAddr("10.0.0.9")}, nil
	}
	check := pingCheck()
	check.Host = "router.lan"
	check.TimeoutSeconds = 6
	if out := r.Run(context.Background(), check); !out.Up {
		t.Fatalf("outcome %+v", out)
	}
	if !silent.closed || !answering.closed {
		t.Fatal("a socket was left open")
	}
}

func TestPingSkipsAnAddressFamilyTheHostHasNoSocketFor(t *testing.T) {
	conn := newFakeICMP(nil)
	r := &Runner{Policy: allowAll{}, ListenICMP: func(network, _ string) (ICMPConn, error) {
		if strings.HasSuffix(network, "6") || strings.Contains(network, "ipv6") {
			return nil, syscall.EPROTONOSUPPORT
		}
		return conn, nil
	}}
	r.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("10.0.0.9")}, nil
	}
	check := pingCheck()
	check.Host = "router.lan"
	check.TimeoutSeconds = 6
	if out := r.Run(context.Background(), check); !out.Up {
		t.Fatalf("outcome %+v", out)
	}
}

func TestPingOnlyUsesAddressesThePolicyApproves(t *testing.T) {
	conn := newFakeICMP(nil)
	r := pingRunner(conn)
	r.Policy = onlyAddr{allowed: netip.MustParseAddr("10.0.0.9")}
	r.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.7"), netip.MustParseAddr("10.0.0.9")}, nil
	}
	check := pingCheck()
	check.Host = "router.lan"
	if out := r.Run(context.Background(), check); !out.Up {
		t.Fatalf("outcome %+v", out)
	}
	r.Policy = onlyAddr{allowed: netip.MustParseAddr("10.9.9.9")}
	if out := r.Run(context.Background(), check); out.Up || !out.Blocked {
		t.Fatalf("outcome %+v", out)
	}
}

// onlyAddr is a policy that lets one address through.
type onlyAddr struct{ allowed netip.Addr }

func (onlyAddr) CheckHost(context.Context, string) error { return nil }
func (o onlyAddr) CheckAddr(host string, addr netip.Addr) error {
	if addr == o.allowed {
		return nil
	}
	return &policy.RefusedError{Reason: addr.String() + " is outside OBSERVE_ALLOW_TARGETS"}
}

// hostileDNS runs a DNS check against a resolver that answers with whatever the reply function builds.
func hostileDNS(reply func(q *dns.Msg) *dns.Msg, check httpcheck.Check) httpcheck.Outcome {
	r := runner()
	r.DNSExchange = func(_ context.Context, _ string, m *dns.Msg, _ string) (*dns.Msg, time.Duration, error) {
		return reply(m), time.Millisecond, nil
	}
	check.Resolver = "10.1.1.1"
	return r.Run(context.Background(), check)
}

func answer(q *dns.Msg, rcode int, rrs ...dns.RR) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	m.Rcode = rcode
	m.Answer = rrs
	return m
}

func TestDNSHostileReplyWithMoreThan64AnswersIsBounded(t *testing.T) {
	out := hostileDNS(func(q *dns.Msg) *dns.Msg {
		var rrs []dns.RR
		for i := 0; i < 500; i++ {
			rrs = append(rrs, aRecord(q.Question[0].Name, "10.0.1."+strconv.Itoa(i%250)))
		}
		rrs = append(rrs, aRecord(q.Question[0].Name, "10.9.9.9")) // past the cap: never read
		return answer(q, dns.RcodeSuccess, rrs...)
	}, func() httpcheck.Check { c := dnsCheck(""); c.Expected = "10.9.9.9"; return c }())
	if out.Up || !strings.HasPrefix(out.FailureReason, "Expected 10.9.9.9, got ") || len(out.FailureReason) > 400 {
		t.Fatalf("outcome %+v (reason %d bytes)", out, len(out.FailureReason))
	}
}

func TestDNSHostileOversizeTXTIsClipped(t *testing.T) {
	check := dnsCheck("")
	check.RecordType = "TXT"
	check.Expected = "something else"
	out := hostileDNS(func(q *dns.Msg) *dns.Msg {
		return answer(q, dns.RcodeSuccess, &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{strings.Repeat("x", 60000)}})
	}, check)
	if out.Up || len(out.FailureReason) > 400 || len(out.ErrorMessage) > 400 {
		t.Fatalf("outcome up=%v reason %d bytes message %d bytes", out.Up, len(out.FailureReason), len(out.ErrorMessage))
	}
}

func TestDNSAnswerOwnedByAnotherNameDoesNotCount(t *testing.T) {
	check := dnsCheck("")
	check.Expected = "6.6.6.6"
	out := hostileDNS(func(q *dns.Msg) *dns.Msg {
		return answer(q, dns.RcodeSuccess, aRecord("evil.example.", "6.6.6.6"))
	}, check)
	if out.Up || out.FailureReason != "No A records for app.internal" {
		t.Fatalf("outcome %+v", out)
	}
}

func TestDNSCNAMEChainRecordsCountButOtherTypesDoNot(t *testing.T) {
	check := dnsCheck("")
	check.Expected = "10.0.0.5"
	out := hostileDNS(func(q *dns.Msg) *dns.Msg {
		return answer(q, dns.RcodeSuccess,
			&dns.CNAME{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "real.internal."},
			aRecord("real.internal.", "10.0.0.5"))
	}, check)
	if !out.Up {
		t.Fatalf("outcome %+v", out)
	}
}

func TestDNSCNAMEQueryKeepsOnlyCNAMEAnswers(t *testing.T) {
	check := dnsCheck("")
	check.RecordType = "CNAME"
	check.Expected = "10.0.0.5"
	out := hostileDNS(func(q *dns.Msg) *dns.Msg {
		return answer(q, dns.RcodeSuccess,
			&dns.CNAME{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "real.internal."},
			aRecord("real.internal.", "10.0.0.5"))
	}, check)
	if out.Up || out.FailureReason != "Expected 10.0.0.5, got real.internal" {
		t.Fatalf("outcome %+v", out)
	}
}

func TestDNSMalformedRepliesAreDownNotACrash(t *testing.T) {
	for name, reply := range map[string]func(q *dns.Msg) *dns.Msg{
		"nil record": func(q *dns.Msg) *dns.Msg { return answer(q, dns.RcodeSuccess, nil) },
		"empty record data": func(q *dns.Msg) *dns.Msg {
			return answer(q, dns.RcodeSuccess, &dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA}})
		},
		"server failure": func(q *dns.Msg) *dns.Msg { return answer(q, dns.RcodeServerFailure) },
	} {
		out := hostileDNS(reply, dnsCheck(""))
		if out.Up || out.FailureReason == "" {
			t.Fatalf("%s: outcome %+v", name, out)
		}
	}
	r := runner()
	r.DNSExchange = func(context.Context, string, *dns.Msg, string) (*dns.Msg, time.Duration, error) {
		return nil, 0, errors.New("dns: overflow unpacking uint16")
	}
	check := dnsCheck("10.1.1.1")
	if out := r.Run(context.Background(), check); out.Up || out.FailureReason != "DNS query for app.internal failed" {
		t.Fatalf("outcome %+v", out)
	}
}
