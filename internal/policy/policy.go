// Package policy is what a private agent refuses to talk to, enforced in the agent so that nobody who controls
// Observe, or an Observe account, can widen it: an optional allowlist (OBSERVE_ALLOW_TARGETS) and a block on cloud
// metadata endpoints (OBSERVE_BLOCK_METADATA, on by default).
package policy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

var (
	metadataAddrs = []netip.Addr{netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("fd00:ec2::254")}
	metadataHosts = []string{"metadata.google.internal"}
)

// Resolver looks up a host's addresses; the tests replace it.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// Policy decides which targets a check may touch. The zero value allows everything.
type Policy struct {
	cidrs         []netip.Prefix
	globs         []*regexp.Regexp
	globText      []string
	blockMetadata bool
	// metadataAllowed holds the metadata addresses and names the allowlist names explicitly.
	metadataAllowed map[string]bool
	proxies         map[string]bool
	resolve         Resolver
}

// Parse builds a policy from the OBSERVE_ALLOW_TARGETS value: CIDRs (10.0.0.0/8), bare IPs and host globs
// (*.corp.example.com, db-*), separated by commas or spaces. An empty value allows every target.
func Parse(allow string, blockMetadata bool) (*Policy, error) {
	p := &Policy{blockMetadata: blockMetadata, metadataAllowed: map[string]bool{}, resolve: systemResolve}
	for _, token := range strings.FieldsFunc(allow, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		switch {
		case strings.Contains(token, "/"):
			prefix, err := netip.ParsePrefix(token)
			if err != nil {
				return nil, fmt.Errorf("OBSERVE_ALLOW_TARGETS: %q is not a CIDR: %w", token, err)
			}
			p.cidrs = append(p.cidrs, prefix.Masked())
			if prefix.IsSingleIP() {
				p.noteExplicit(prefix.Addr().Unmap().String())
			}
		default:
			if addr, err := netip.ParseAddr(strings.Trim(token, "[]")); err == nil {
				addr = addr.Unmap()
				p.cidrs = append(p.cidrs, netip.PrefixFrom(addr, addr.BitLen()))
				p.noteExplicit(addr.String())
				continue
			}
			glob := strings.ToLower(strings.TrimSuffix(token, "."))
			re, err := regexp.Compile("^" + strings.ReplaceAll(regexp.QuoteMeta(glob), `\*`, ".*") + "$")
			if err != nil {
				return nil, fmt.Errorf("OBSERVE_ALLOW_TARGETS: %q is not a host pattern: %w", token, err)
			}
			p.globs = append(p.globs, re)
			p.globText = append(p.globText, glob)
			p.noteExplicit(glob)
		}
	}
	return p, nil
}

func (p *Policy) noteExplicit(name string) { p.metadataAllowed[name] = true }

// Restricted reports whether an allowlist is set.
func (p *Policy) Restricted() bool { return len(p.cidrs) > 0 || len(p.globs) > 0 }

// UseResolver replaces the DNS lookup (for tests).
func (p *Policy) UseResolver(r Resolver) { p.resolve = r }

// ExemptProxies reads the proxies the environment configures (HTTP_PROXY, HTTPS_PROXY, NO_PROXY) and exempts their
// addresses from the dial check: with a proxy the agent connects to the proxy, and the target is checked by name
// and address before the request instead.
func (p *Policy) ExemptProxies() {
	p.proxies = map[string]bool{}
	for _, raw := range []string{"http://target.invalid/", "https://target.invalid/"} {
		req, _ := http.NewRequest(http.MethodGet, raw, nil)
		if u, err := http.ProxyFromEnvironment(req); err == nil && u != nil {
			p.proxies[proxyAddr(u)] = true
		}
	}
}

func proxyAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

func normalizeHost(host string) string {
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	return strings.TrimSuffix(host, ".")
}

func (p *Policy) globMatches(host string) bool {
	for _, re := range p.globs {
		if re.MatchString(host) {
			return true
		}
	}
	return false
}

func (p *Policy) inCIDRs(addr netip.Addr) bool {
	for _, prefix := range p.cidrs {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func isMetadataAddr(addr netip.Addr) bool {
	for _, m := range metadataAddrs {
		if addr == m {
			return true
		}
	}
	return false
}

// CheckAddr is the verdict for one address a host resolved to (host is what the URL said).
func (p *Policy) CheckAddr(host string, addr netip.Addr) error {
	addr = addr.Unmap()
	if p.blockMetadata && isMetadataAddr(addr) && !p.metadataAllowed[addr.String()] {
		return fmt.Errorf("%s is a cloud metadata address, blocked by the agent (set OBSERVE_BLOCK_METADATA=false or list the address in OBSERVE_ALLOW_TARGETS to allow it)", addr)
	}
	if p.Restricted() && !p.globMatches(normalizeHost(host)) && !p.inCIDRs(addr) {
		return fmt.Errorf("%s (%s) is outside OBSERVE_ALLOW_TARGETS", host, addr)
	}
	return nil
}

// CheckHost is the verdict for a target before connecting: its name, and every address it resolves to.
func (p *Policy) CheckHost(ctx context.Context, host string) error {
	host = normalizeHost(host)
	if host == "" {
		return errors.New("the URL has no host")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return p.CheckAddr(host, addr)
	}
	if p.blockMetadata {
		for _, name := range metadataHosts {
			if host == name && !p.metadataAllowed[name] {
				return fmt.Errorf("%s is a cloud metadata host, blocked by the agent (set OBSERVE_BLOCK_METADATA=false or list it in OBSERVE_ALLOW_TARGETS to allow it)", host)
			}
		}
	}
	globOK := p.globMatches(host)
	if p.Restricted() && !globOK && len(p.cidrs) == 0 {
		return fmt.Errorf("%s is outside OBSERVE_ALLOW_TARGETS", host)
	}
	if !p.blockMetadata && !p.Restricted() {
		return nil
	}
	addrs, err := p.resolve(ctx, host)
	if err != nil || len(addrs) == 0 {
		if p.Restricted() && !globOK {
			return fmt.Errorf("%s could not be resolved to check it against OBSERVE_ALLOW_TARGETS", host)
		}
		return nil // the request itself will report the DNS failure
	}
	for _, addr := range addrs {
		if err := p.CheckAddr(host, addr); err != nil {
			return err
		}
	}
	return nil
}

// DialContext returns a dial function that refuses an address the policy does not allow, after resolving the name
// itself and connecting to that address, so a name cannot change its answer between the check and the connection.
func (p *Policy) DialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if !p.blockMetadata && !p.Restricted() {
		return base.DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if p.proxies[strings.ToLower(net.JoinHostPort(host, port))] {
			return base.DialContext(ctx, network, addr)
		}
		var addrs []netip.Addr
		if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			addrs = []netip.Addr{ip}
		} else if addrs, err = p.resolve(ctx, host); err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range addrs {
			if err := p.CheckAddr(host, ip); err != nil {
				lastErr = err
				continue
			}
			conn, err := base.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no address for %s", host)
		}
		return nil, lastErr
	}
}

func systemResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}
