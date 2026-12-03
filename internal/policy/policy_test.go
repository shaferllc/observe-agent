package policy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func fakeResolver(table map[string][]string) Resolver {
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		ips, ok := table[host]
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		var out []netip.Addr
		for _, ip := range ips {
			out = append(out, netip.MustParseAddr(ip))
		}
		return out, nil
	}
}

func mustParse(t *testing.T, allow string, block bool, dns map[string][]string) *Policy {
	t.Helper()
	p, err := Parse(allow, block)
	if err != nil {
		t.Fatal(err)
	}
	p.UseResolver(fakeResolver(dns))
	return p
}

func TestEmptyPolicyAllowsEverythingButMetadata(t *testing.T) {
	p := mustParse(t, "", true, map[string][]string{"api.internal": {"10.0.0.5"}, "example.com": {"93.184.216.34"}, "sneaky.example": {"169.254.169.254"}})
	ctx := context.Background()
	for _, host := range []string{"10.1.2.3", "api.internal", "example.com", "[::1]", "8.8.8.8"} {
		if err := p.CheckHost(ctx, host); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
	for _, host := range []string{"169.254.169.254", "fd00:ec2::254", "[fd00:ec2::254]", "::ffff:169.254.169.254", "metadata.google.internal", "Metadata.Google.Internal.", "sneaky.example"} {
		if err := p.CheckHost(ctx, host); err == nil || !strings.Contains(err.Error(), "metadata") {
			t.Errorf("%s should be blocked as metadata, got %v", host, err)
		}
	}
}

func TestMetadataBlockCanBeTurnedOffOrExplicitlyAllowed(t *testing.T) {
	ctx := context.Background()
	off := mustParse(t, "", false, nil)
	if err := off.CheckHost(ctx, "169.254.169.254"); err != nil {
		t.Fatalf("OBSERVE_BLOCK_METADATA=false: %v", err)
	}
	explicit := mustParse(t, "169.254.169.254, 10.0.0.0/8", true, nil)
	if err := explicit.CheckHost(ctx, "169.254.169.254"); err != nil {
		t.Fatalf("explicitly allowed address: %v", err)
	}
	if err := explicit.CheckHost(ctx, "metadata.google.internal"); err == nil {
		t.Fatal("a different metadata name stays blocked")
	}
	broad := mustParse(t, "169.254.0.0/16", true, nil)
	if err := broad.CheckHost(ctx, "169.254.169.254"); err == nil {
		t.Fatal("a broad CIDR must not unblock the metadata address implicitly")
	}
	named := mustParse(t, "metadata.google.internal", true, map[string][]string{"metadata.google.internal": {"169.254.169.254"}})
	if err := named.CheckHost(ctx, "metadata.google.internal"); err == nil {
		t.Fatal("allowing the name does not allow the address it resolves to")
	}
}

func TestAllowlistByCIDRAndGlob(t *testing.T) {
	p := mustParse(t, "10.0.0.0/8 192.168.1.5, *.corp.example.com db-*", true, map[string][]string{
		"web.corp.example.com": {"203.0.113.9"}, // a glob match is allowed whatever it resolves to
		"app.internal":         {"10.2.3.4"},
		"rogue.internal":       {"203.0.113.7"},
		"db-primary":           {"172.16.0.9"},
	})
	ctx := context.Background()
	for _, host := range []string{"10.9.9.9", "192.168.1.5", "web.corp.example.com", "WEB.corp.example.com", "db-primary", "app.internal"} {
		if err := p.CheckHost(ctx, host); err != nil {
			t.Errorf("%s should be allowed: %v", host, err)
		}
	}
	for _, host := range []string{"192.168.1.6", "11.0.0.1", "rogue.internal"} {
		if err := p.CheckHost(ctx, host); err == nil || !strings.Contains(err.Error(), "OBSERVE_ALLOW_TARGETS") {
			t.Errorf("%s should be outside the allowlist, got %v", host, err)
		}
	}
	// A name that cannot be resolved cannot be checked, so it fails closed instead of being handed to a proxy.
	for _, host := range []string{"example.com", "unresolvable.internal"} {
		var resolveErr *ResolveError
		if err := p.CheckHost(ctx, host); !errors.As(err, &resolveErr) {
			t.Errorf("%s should fail closed as unresolvable, got %v", host, err)
		}
	}
}

func TestGlobStarStaysWithinOneLabel(t *testing.T) {
	p := mustParse(t, "*.corp.example.com db-* *.*.lab.example.com", true, map[string][]string{
		"api.corp.example.com":          {"10.0.0.1"},
		"a.b.corp.example.com":          {"10.0.0.2"},
		"api.corp.example.com.evil.net": {"203.0.113.1"},
		"db-1":                          {"10.0.0.3"},
		"db-1.evil.net":                 {"203.0.113.2"},
		"x.y.lab.example.com":           {"10.0.0.4"},
		"corp.example.com":              {"10.0.0.5"},
	})
	ctx := context.Background()
	for _, host := range []string{"api.corp.example.com", "db-1", "x.y.lab.example.com"} {
		if err := p.CheckHost(ctx, host); err != nil {
			t.Errorf("%s should be allowed: %v", host, err)
		}
	}
	for _, host := range []string{"a.b.corp.example.com", "api.corp.example.com.evil.net", "db-1.evil.net", "corp.example.com"} {
		if err := p.CheckHost(ctx, host); err == nil {
			t.Errorf("%s must not match a single-label glob", host)
		}
	}
}

func TestWholeLinkLocalRangeAndEmbeddedFormsAreMetadata(t *testing.T) {
	p := mustParse(t, "", true, nil)
	ctx := context.Background()
	for _, host := range []string{
		"169.254.170.2", "169.254.0.1", "[fe80::1]", "100.100.100.200", "192.0.0.192", "168.63.129.16",
		"[64:ff9b::a9fe:a9fe]", "[2002:a9fe:a9fe::1]", "[fd00:ec2::254]", "instance-data", "metadata.goog",
		// A zone must not hide an address from the prefixes (a prefix never contains a zoned address).
		"fe80::1%eth0", "fe80::a00:27ff:fe4e:66a1%2", "[fe80::1%25en0]",
		// More spellings of 169.254.169.254: IPv4-mapped, -compatible and -translated, and the translation ranges
		// whose IPv4 address cannot be read reliably.
		"::ffff:169.254.169.254", "::a9fe:a9fe", "::ffff:0:a9fe:a9fe", "64:ff9b:1::a9fe:a9fe", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
	} {
		if err := p.CheckHost(ctx, host); err == nil || !strings.Contains(err.Error(), "metadata") {
			t.Errorf("%s should be blocked as metadata, got %v", host, err)
		}
	}
	for _, host := range []string{"169.253.1.1", "10.0.0.1", "[2001:db8::1]", "100.100.100.201", "::1", "64:ff9b::808:808"} {
		if err := p.CheckHost(ctx, host); err != nil {
			t.Errorf("%s is not metadata: %v", host, err)
		}
	}
	explicit := mustParse(t, "169.254.170.2", true, nil)
	if err := explicit.CheckHost(ctx, "169.254.170.2"); err != nil {
		t.Errorf("an address listed explicitly is allowed: %v", err)
	}
}

func TestUnresolvableNameFailsClosedEvenWithoutAnAllowlist(t *testing.T) {
	p := mustParse(t, "", true, nil)
	var resolveErr *ResolveError
	if err := p.CheckHost(context.Background(), "nope.invalid"); !errors.As(err, &resolveErr) || resolveErr.Host != "nope.invalid" {
		t.Fatalf("got %v", err)
	}
}

func TestGlobOnlyAllowlistRefusesOtherNamesWithoutResolving(t *testing.T) {
	p := mustParse(t, "*.corp.example.com", true, nil)
	if err := p.CheckHost(context.Background(), "example.org"); err == nil {
		t.Fatal("a name outside the globs must be refused")
	}
	if err := p.CheckHost(context.Background(), "10.0.0.1"); err == nil {
		t.Fatal("an IP outside every CIDR and glob must be refused")
	}
}

func TestParseRejectsAGarbageCIDR(t *testing.T) {
	if _, err := Parse("10.0.0.0/99", true); err == nil {
		t.Fatal("bad CIDR accepted")
	}
}

func TestDialContextRefusesAndConnects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hi")) }))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	ctx := context.Background()

	allowed := mustParse(t, "127.0.0.0/8", true, map[string][]string{"local.test": {host}})
	conn, err := allowed.DialContext(dialer)(ctx, "tcp", net.JoinHostPort("local.test", port))
	if err != nil {
		t.Fatalf("allowed dial: %v", err)
	}
	conn.Close()

	denied := mustParse(t, "10.0.0.0/8", true, map[string][]string{"local.test": {host}})
	if _, err := denied.DialContext(dialer)(ctx, "tcp", net.JoinHostPort("local.test", port)); err == nil || !strings.Contains(err.Error(), "OBSERVE_ALLOW_TARGETS") {
		t.Fatalf("dial outside the allowlist: %v", err)
	}
	if _, err := denied.DialContext(dialer)(ctx, "tcp", net.JoinHostPort(host, port)); err == nil {
		t.Fatal("a literal IP outside the allowlist must be refused")
	}

	rebind := mustParse(t, "", true, map[string][]string{"rebind.test": {"169.254.169.254"}})
	if _, err := rebind.DialContext(dialer)(ctx, "tcp", "rebind.test:80"); err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Fatalf("a name that resolves to the metadata address: %v", err)
	}
}

func TestDialContextExemptsTheConfiguredProxy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	t.Setenv("HTTP_PROXY", srv.URL)
	t.Setenv("HTTPS_PROXY", srv.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("http_proxy", srv.URL)
	t.Setenv("https_proxy", srv.URL)
	p := mustParse(t, "10.0.0.0/8", true, nil)
	p.ExemptProxies()
	conn, err := p.DialContext(&net.Dialer{Timeout: 2 * time.Second})(context.Background(), "tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("the proxy itself must be reachable: %v", err)
	}
	conn.Close()
}

func TestZonedAddressesAreCheckedWithoutTheirZone(t *testing.T) {
	// The zone is dropped for the allowlist too: 10.0.0.0/8 and a zoned link-local address are different things.
	p := mustParse(t, "fe80::1", true, nil)
	if err := p.CheckHost(context.Background(), "fe80::1%eth0"); err != nil {
		t.Errorf("an address listed explicitly is allowed with or without its zone: %v", err)
	}
	if err := p.CheckHost(context.Background(), "fe80::2%eth0"); err == nil {
		t.Error("another link-local address must stay blocked")
	}
	if err := p.CheckAddr("fe80::2", netip.MustParseAddr("fe80::2%eth0")); err == nil {
		t.Error("CheckAddr must see through the zone")
	}
}

func TestRefusalsAreTypedAndAResolveFailureIsNot(t *testing.T) {
	p, err := Parse("10.0.0.0/8", true)
	if err != nil {
		t.Fatal(err)
	}
	p.UseResolver(fakeResolver(map[string][]string{}))
	var refused *RefusedError
	if err := p.CheckAddr("example.com", netip.MustParseAddr("8.8.8.8")); !errors.As(err, &refused) {
		t.Fatalf("outside the allowlist: %v", err)
	}
	if err := p.CheckAddr("x", netip.MustParseAddr("169.254.169.254")); !errors.As(err, &refused) {
		t.Fatalf("metadata address: %v", err)
	}
	if err := p.CheckHost(context.Background(), "metadata.google.internal"); !errors.As(err, &refused) {
		t.Fatalf("metadata host: %v", err)
	}
	err = p.CheckHost(context.Background(), "nowhere.invalid")
	var resolve *ResolveError
	if errors.As(err, &refused) || !errors.As(err, &resolve) {
		t.Fatalf("an unresolvable name is a failure to check, not a refusal: %v", err)
	}
}
