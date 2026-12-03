package netcheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/shaferllc/observe-agent/internal/httpcheck"
	"github.com/shaferllc/observe-agent/internal/policy"
)

const (
	// maxDNSAnswers bounds how many records of a reply are looked at.
	maxDNSAnswers = 64
	// maxDNSRecordBytes bounds the text kept of one record.
	maxDNSRecordBytes = 1024
	// dnsBufferSize is the EDNS0 payload size offered to the resolver.
	dnsBufferSize = 1232
	defaultResolv = "/etc/resolv.conf"
)

// dnsExchanger sends one query over network ("udp" or "tcp") and returns the reply and its round-trip time.
type dnsExchanger func(ctx context.Context, network string, m *dns.Msg, address string) (*dns.Msg, time.Duration, error)

func defaultExchange(ctx context.Context, network string, m *dns.Msg, address string) (*dns.Msg, time.Duration, error) {
	client := &dns.Client{Net: network, UDPSize: dnsBufferSize}
	return client.ExchangeContext(ctx, m, address)
}

func (r *Runner) runDNS(ctx context.Context, c httpcheck.Check, timeout time.Duration) httpcheck.Outcome {
	name := strings.TrimSpace(c.Name)
	recordType := strings.ToUpper(strings.TrimSpace(c.RecordType))
	if recordType == "" {
		recordType = "A"
	}
	qtype, known := dns.StringToType[recordType]
	if name == "" || !known {
		return failure("The assignment has no valid DNS name and record type", "Invalid DNS target")
	}

	server, err := r.resolverAddress(ctx, c.Resolver)
	if err != nil {
		var refusal *policy.RefusedError
		if errors.As(err, &refusal) {
			return refused(refusal)
		}
		return failure(err.Error(), "No DNS resolver available")
	}

	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(name), qtype)
	query.RecursionDesired = true
	query.SetEdns0(dnsBufferSize, false)

	exchange := r.DNSExchange
	if exchange == nil {
		exchange = defaultExchange
	}
	reply, rtt, err := exchange(ctx, "udp", query, server)
	if err == nil && reply != nil && reply.Truncated {
		var tcpRTT time.Duration
		if reply, tcpRTT, err = exchange(ctx, "tcp", query, server); err == nil {
			rtt += tcpRTT
		}
	}
	rttMs := int(rtt.Round(time.Millisecond) / time.Millisecond)
	if err != nil {
		reason := "DNS query for " + name + " failed"
		if isTimeout(ctx, err) {
			reason = "DNS query for " + name + " timed out"
		}
		return httpcheck.Outcome{ResponseTimeMs: rttMs, ErrorMessage: reason + ": " + clip(err.Error()), FailureReason: reason}
	}
	if reply.Rcode != dns.RcodeSuccess {
		reason := dns.RcodeToString[reply.Rcode] + " for " + name + " " + recordType
		return httpcheck.Outcome{ResponseTimeMs: rttMs, ErrorMessage: reason, FailureReason: reason}
	}

	answers := answerValues(reply, name, qtype)
	if len(answers.shown) == 0 {
		reason := "No " + recordType + " records for " + name
		return httpcheck.Outcome{ResponseTimeMs: rttMs, ErrorMessage: reason, FailureReason: reason}
	}
	expected := splitExpected(c.Expected)
	if len(expected) == 0 {
		return httpcheck.Outcome{Up: true, ResponseTimeMs: rttMs}
	}
	if missing := missingValues(expected, answers.matchable); len(missing) > 0 {
		reason := "Expected " + strings.Join(expected, ", ") + ", got " + clip(strings.Join(answers.shown, ", "))
		return httpcheck.Outcome{ResponseTimeMs: rttMs, ErrorMessage: reason, FailureReason: reason}
	}
	return httpcheck.Outcome{Up: true, ResponseTimeMs: rttMs}
}

// resolverAddress is host:port of the resolver to ask: the one the assignment names (policy checked: it is an
// address the agent connects to) or the first one in the system's resolver file, which is the machine's own setting.
func (r *Runner) resolverAddress(ctx context.Context, configured string) (string, error) {
	configured = strings.TrimSpace(configured)
	if configured == "" {
		path := r.ResolvConf
		if path == "" {
			path = defaultResolv
		}
		conf, err := dns.ClientConfigFromFile(path)
		if err != nil || len(conf.Servers) == 0 {
			return "", fmt.Errorf("the agent found no system DNS resolver in %s", path)
		}
		return net.JoinHostPort(conf.Servers[0], conf.Port), nil
	}
	host, port := configured, "53"
	if h, p, err := net.SplitHostPort(configured); err == nil {
		host, port = h, p
	}
	host = strings.Trim(host, "[]")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", fmt.Errorf("the resolver %q is not an IP address", configured)
	}
	if err := r.Policy.CheckAddr(host, addr); err != nil {
		return "", err
	}
	return net.JoinHostPort(addr.String(), port), nil
}

type dnsAnswers struct {
	// shown is each record as a person reads it; matchable are the spellings an expected value may use.
	shown     []string
	matchable map[string]bool
}

// answerValues reads the records of a reply that answer the question: of the asked type, owned by the name asked
// about or by a name its CNAME chain leads to (a reply may carry records for anything else, so a hostile or broken
// resolver cannot make an unrelated record look like the answer). A CNAME query keeps only the CNAMEs.
func answerValues(reply *dns.Msg, name string, qtype uint16) dnsAnswers {
	out := dnsAnswers{matchable: map[string]bool{}}
	owners := map[string]bool{dns.CanonicalName(name): true}
	for i, rr := range reply.Answer {
		if i >= maxDNSAnswers {
			break
		}
		if rr == nil || rr.Header() == nil || !owners[dns.CanonicalName(rr.Header().Name)] {
			continue
		}
		if cname, ok := rr.(*dns.CNAME); ok && qtype != dns.TypeCNAME {
			owners[dns.CanonicalName(cname.Target)] = true
			continue
		}
		if rr.Header().Rrtype != qtype {
			continue
		}
		shown, spellings := recordText(rr)
		if shown == "" {
			continue
		}
		out.shown = append(out.shown, clipRecord(shown))
		for _, s := range spellings {
			out.matchable[normalizeValue(clipRecord(s))] = true
		}
	}
	return out
}

// clipRecord bounds one record's text (a TXT record can hold kilobytes).
func clipRecord(text string) string {
	if len(text) > maxDNSRecordBytes {
		return text[:maxDNSRecordBytes]
	}
	return text
}

func recordText(rr dns.RR) (string, []string) {
	switch v := rr.(type) {
	case *dns.A:
		if len(v.A) == 0 {
			return "", nil
		}
		return v.A.String(), []string{v.A.String()}
	case *dns.AAAA:
		if len(v.AAAA) == 0 {
			return "", nil
		}
		return v.AAAA.String(), []string{v.AAAA.String()}
	case *dns.CNAME:
		return strings.TrimSuffix(v.Target, "."), []string{v.Target}
	case *dns.NS:
		return strings.TrimSuffix(v.Ns, "."), []string{v.Ns}
	case *dns.PTR:
		return strings.TrimSuffix(v.Ptr, "."), []string{v.Ptr}
	case *dns.MX:
		full := strconv.Itoa(int(v.Preference)) + " " + strings.TrimSuffix(v.Mx, ".")
		return full, []string{full, v.Mx}
	case *dns.TXT:
		joined := strings.Join(v.Txt, "")
		return joined, []string{joined}
	}
	// SOA, SRV, CAA and the rest: the record's data as zone-file text, without the owner, class and TTL.
	text := rr.String()
	if fields := strings.Fields(rr.Header().String()); len(fields) > 0 {
		text = strings.TrimSpace(strings.TrimPrefix(text, rr.Header().String()))
	}
	return text, []string{text}
}

// normalizeValue makes values comparable: case-insensitive, no trailing dot, no surrounding space or quotes.
func normalizeValue(v string) string {
	v = strings.TrimSpace(v)
	v = strings.Trim(v, `"`)
	return strings.TrimSuffix(strings.ToLower(v), ".")
}

func splitExpected(expected string) []string {
	var out []string
	for _, part := range strings.Split(expected, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func missingValues(expected []string, have map[string]bool) []string {
	var missing []string
	for _, e := range expected {
		if !have[normalizeValue(e)] {
			missing = append(missing, e)
		}
	}
	return missing
}
