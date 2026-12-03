package policy

import (
	"context"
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
	p := mustParse(t, "", true, map[string][]string{"api.internal": {"10.0.0.5"}, "sneaky.example": {"169.254.169.254"}})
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
	for _, host := range []string{"192.168.1.6", "11.0.0.1", "rogue.internal", "example.com", "unresolvable.internal"} {
		if err := p.CheckHost(ctx, host); err == nil || !strings.Contains(err.Error(), "OBSERVE_ALLOW_TARGETS") {
			t.Errorf("%s should be outside the allowlist, got %v", host, err)
		}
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
