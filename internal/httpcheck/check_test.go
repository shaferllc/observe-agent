package httpcheck

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shaferllc/observe-agent/internal/policy"
)

func newRunner(policy HostChecker) *Runner {
	return &Runner{Transport: NewTransport((&netDialer{}).dial, nil), Policy: policy, CaptureBody: true}
}

func decodeCheck(t *testing.T, raw string) Check {
	t.Helper()
	var c Check
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCheckAcceptsShortAndColumnNames(t *testing.T) {
	short := decodeCheck(t, `{"monitor_id":"01J","type":"http","interval_s":60,"timeout_s":7,"url":"http://x/{{random}}","method":"post","expected_codes":"200,204","check_string":"ok","absent_string":"boom","json_assertions":[{"path":"a","expected":1}],"header_patterns":[],"body":"a=1","headers":{"X-A":"b","X-N":5},"max_redirects":2}`)
	column := decodeCheck(t, `{"id":"01J","uptime_timeout_seconds":7,"url":"http://x/{{random}}","uptime_check_method":"POST","uptime_expected_codes":"200,204","uptime_check_string":"ok","uptime_check_absent_string":"boom","uptime_check_json_assertions":[{"path":"a","expected":1}],"uptime_check_header_patterns":[],"uptime_check_body":"a=1","uptime_check_headers":{"X-A":"b","X-N":5},"uptime_max_redirects":2}`)
	for name, c := range map[string]Check{"short": short, "column": column} {
		if c.MonitorID != "01J" || c.TimeoutSeconds != 7 || c.Method != "POST" || c.ExpectedCodes != "200,204" || c.MaxRedirects != 2 ||
			c.Assertions.CheckString != "ok" || c.Assertions.AbsentString != "boom" || c.Body == nil || *c.Body != "a=1" {
			t.Errorf("%s: %+v", name, c)
		}
		if len(c.Headers) != 1 || c.Headers["X-A"] != "b" {
			t.Errorf("%s: only string headers are kept: %v", name, c.Headers)
		}
	}
	if short.IntervalSeconds != 60 {
		t.Errorf("interval: %d", short.IntervalSeconds)
	}
}

func TestCheckDefaultsAndPHPEmptyArrays(t *testing.T) {
	c := decodeCheck(t, `{"monitor_id":"m","url":"http://x","headers":[],"expected_codes":[200,301],"max_redirects":null}`)
	if c.MaxRedirects != 5 || c.ExpectedCodes != "200,301" || len(c.Headers) != 0 {
		t.Fatalf("%+v", c)
	}
}

func TestRunUpAndTimings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-App", "demo")
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()
	out := newRunner(nil).Run(context.Background(), Check{
		URL: srv.URL, Method: "GET", ExpectedCodes: "200", MaxRedirects: 5, TimeoutSeconds: 5,
		Assertions: Assertions{JSON: json.RawMessage(`[{"path":"status","expected":"ok"}]`), HeaderPattern: json.RawMessage(`[{"header":"X-App","pattern":"demo"}]`)},
	})
	if !out.Up || out.ResponseCode == nil || *out.ResponseCode != 200 {
		t.Fatalf("%+v", out)
	}
	if out.BodySnippet != "" || out.Headers != nil || out.FailureReason != "" {
		t.Fatalf("a passing check carries no diagnostics: %+v", out)
	}
	if out.TLSExpiresAt != nil {
		t.Fatal("plain http has no certificate")
	}
}

func TestRunDownOnWrongStatusKeepsDiagnostics(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		w.WriteHeader(503)
		w.Write([]byte(strings.Repeat("é", 2000)))
	}))
	defer srv.Close()
	out := newRunner(nil).Run(context.Background(), Check{URL: srv.URL, ExpectedCodes: "200", MaxRedirects: 5})
	if out.Up || *out.ResponseCode != 503 {
		t.Fatalf("%+v", out)
	}
	if out.FailureReason != "Unexpected response status 503 (expected 200)" {
		t.Fatalf("failure reason: %q", out.FailureReason)
	}
	if len(out.BodySnippet) > MaxSnippetBytes || len(out.BodySnippet)%2 != 0 || !strings.HasPrefix(out.BodySnippet, "éé") {
		t.Fatalf("snippet must be cut on a character boundary: %d bytes", len(out.BodySnippet))
	}
	if out.Headers["server"] != "nginx" {
		t.Fatalf("headers: %v", out.Headers)
	}
}

func TestRunWithoutCaptureReturnsNoBodyOrHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500); w.Write([]byte("secret")) }))
	defer srv.Close()
	r := newRunner(nil)
	r.CaptureBody = false
	out := r.Run(context.Background(), Check{URL: srv.URL, ExpectedCodes: "200", MaxRedirects: 5})
	if out.Up || out.BodySnippet != "" || out.Headers != nil {
		t.Fatalf("%+v", out)
	}
}

func TestRunContentAssertionFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hello")) }))
	defer srv.Close()
	out := newRunner(nil).Run(context.Background(), Check{URL: srv.URL, ExpectedCodes: "200", MaxRedirects: 5, Assertions: Assertions{CheckString: "world"}})
	if out.Up || out.ErrorMessage != "Check string not found in response body" || out.FailureReason != out.ErrorMessage {
		t.Fatalf("%+v", out)
	}
}

func TestRunSendsMethodBodyHeadersAndMagicVariables(t *testing.T) {
	var got struct {
		method, contentType, accept, ua, custom, body string
		query                                         string
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.method, got.contentType, got.accept, got.ua = r.Method, r.Header.Get("Content-Type"), r.Header.Get("Accept"), r.UserAgent()
		got.custom = r.Header.Get("X-Token")
		got.query = r.URL.RawQuery
		buf := new(strings.Builder)
		b := make([]byte, 256)
		n, _ := r.Body.Read(b)
		buf.Write(b[:n])
		got.body = buf.String()
	}))
	defer srv.Close()
	body := "id={{uuid}}&t={{timestamp}}"
	newRunner(nil).Run(context.Background(), Check{
		URL: srv.URL + "/?r={{random}}", Method: "POST", ExpectedCodes: "200", MaxRedirects: 5, Body: &body,
		Headers: map[string]string{"X-Token": "abc", "content-type": "application/json"},
	})
	if got.method != "POST" || got.contentType != "application/x-www-form-urlencoded" || got.accept != "*/*" || got.custom != "abc" || got.ua != DefaultUserAgent {
		t.Fatalf("%+v", got)
	}
	if strings.Contains(got.body, "{{") || !strings.HasPrefix(got.body, "id=") || strings.Contains(got.query, "{{") || len(got.query) != len("r=")+16 {
		t.Fatalf("magic variables not substituted: body=%q query=%q", got.body, got.query)
	}
}

func TestRunMethodsOtherThanBodyOnesGoOutAsGET(t *testing.T) {
	var method string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { method = r.Method }))
	defer srv.Close()
	newRunner(nil).Run(context.Background(), Check{URL: srv.URL, Method: "HEAD", ExpectedCodes: "200", MaxRedirects: 5})
	if method != "GET" {
		t.Fatalf("got %s", method)
	}
}

func TestRunRedirects(t *testing.T) {
	var hops int
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) { hops++; http.Redirect(w, r, "/a", http.StatusFound) })
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/b", http.StatusFound) })
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("landed")) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	out := newRunner(nil).Run(context.Background(), Check{URL: srv.URL + "/start", ExpectedCodes: "200", MaxRedirects: 5})
	if !out.Up {
		t.Fatalf("followed redirects: %+v", out)
	}
	out = newRunner(nil).Run(context.Background(), Check{URL: srv.URL + "/start", ExpectedCodes: "200", MaxRedirects: 1})
	if out.Up || out.ResponseCode != nil || out.ErrorMessage != "Will not follow more than 1 redirects" {
		t.Fatalf("too many redirects: %+v", out)
	}
	out = newRunner(nil).Run(context.Background(), Check{URL: srv.URL + "/start", ExpectedCodes: "302", MaxRedirects: 0})
	if !out.Up || *out.ResponseCode != 302 {
		t.Fatalf("redirects off returns the 3xx: %+v", out)
	}
}

func TestRunTimeoutAndRefusedConnection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(1500 * time.Millisecond) }))
	defer srv.Close()
	out := newRunner(nil).Run(context.Background(), Check{URL: srv.URL, ExpectedCodes: "200", MaxRedirects: 5, TimeoutSeconds: 1})
	if out.Up || out.ResponseCode != nil || !strings.Contains(out.ErrorMessage, "timed out after 1000 milliseconds") || !strings.HasPrefix(out.FailureReason, "Request failed: ") {
		t.Fatalf("%+v", out)
	}
	url := srv.URL
	srv.CloseClientConnections()
	srv.Close()
	out = newRunner(nil).Run(context.Background(), Check{URL: url, ExpectedCodes: "200", MaxRedirects: 5, TimeoutSeconds: 2})
	if out.Up || !strings.Contains(out.ErrorMessage, "refused") {
		t.Fatalf("%+v", out)
	}
}

func TestRunRejectsBadURLs(t *testing.T) {
	for _, u := range []string{"", "ftp://example.com/", "http://", "not a url", "file:///etc/passwd"} {
		out := newRunner(nil).Run(context.Background(), Check{URL: u, ExpectedCodes: "200"})
		if out.Up || !strings.Contains(out.ErrorMessage, "Invalid URL") {
			t.Errorf("%q: %+v", u, out)
		}
	}
}

type denyHosts map[string]bool

func (d denyHosts) CheckHost(ctx context.Context, host string) error {
	if d[host] {
		return errors.New(host + " is outside OBSERVE_ALLOW_TARGETS")
	}
	return nil
}

func TestRunPolicyRefusesTheTargetAndRedirectsToIt(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1), http.StatusFound)
	}))
	defer srv.Close()

	out := newRunner(denyHosts{"127.0.0.1": true}).Run(context.Background(), Check{URL: srv.URL, ExpectedCodes: "200", MaxRedirects: 5})
	if out.Up || !out.Blocked || !strings.Contains(out.ErrorMessage, "Refused by the agent") {
		t.Fatalf("direct target: %+v", out)
	}
	out = newRunner(denyHosts{"localhost": true}).Run(context.Background(), Check{URL: srv.URL, ExpectedCodes: "200", MaxRedirects: 5})
	if out.Up || !out.Blocked || hit {
		t.Fatalf("redirect target must be refused before connecting (hit=%v): %+v", hit, out)
	}
}

func TestRunReportsTLSExpiryAndExplainsAnUntrustedCert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()

	untrusted := newRunner(nil).Run(context.Background(), Check{URL: srv.URL, ExpectedCodes: "200", MaxRedirects: 5, TimeoutSeconds: 5})
	if untrusted.Up || !strings.Contains(untrusted.ErrorMessage, "OBSERVE_CA_FILE") {
		t.Fatalf("%+v", untrusted)
	}

	r := &Runner{Transport: srv.Client().Transport, CaptureBody: true}
	out := r.Run(context.Background(), Check{URL: srv.URL, ExpectedCodes: "200", MaxRedirects: 5, TimeoutSeconds: 5})
	if !out.Up || out.TLSExpiresAt == nil || !out.TLSExpiresAt.After(time.Now()) {
		t.Fatalf("%+v", out)
	}
}

func TestRunCapsHugeResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := []byte(strings.Repeat("x", 1<<20))
		for i := 0; i < 12; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	out := newRunner(nil).Run(context.Background(), Check{URL: srv.URL, ExpectedCodes: "200", MaxRedirects: 5, TimeoutSeconds: 10})
	if out.Up || !strings.Contains(out.ErrorMessage, "larger than 10 MB") {
		t.Fatalf("%+v", out)
	}
}

func TestMagicVariableShapes(t *testing.T) {
	v := MagicVariables(time.Date(2026, 12, 2, 10, 41, 7, 0, time.UTC))
	if v["{{timestamp}}"] != "1796208067" || v["{{iso8601}}"] != "2026-12-02T10:41:07+00:00" || len(v["{{uuid}}"]) != 36 || len(v["{{random}}"]) != 16 {
		t.Fatalf("%v", v)
	}
}

type unresolvable struct{}

func (unresolvable) CheckHost(ctx context.Context, host string) error {
	return &policy.ResolveError{Host: host, Err: errors.New("no such host")}
}

func TestRunUnresolvableTargetIsAFailureNotARefusal(t *testing.T) {
	out := newRunner(unresolvable{}).Run(context.Background(), Check{URL: "http://nope.invalid/", ExpectedCodes: "200", MaxRedirects: 5})
	if out.Up || out.Blocked || out.ErrorMessage != "Could not resolve host: nope.invalid" {
		t.Fatalf("%+v", out)
	}
}

func TestRunnerBodyCapIsConfigurable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 3<<20)))
	}))
	defer srv.Close()
	r := newRunner(nil)
	r.MaxBodyBytes = 1 << 20
	out := r.Run(context.Background(), Check{URL: srv.URL, ExpectedCodes: "200", MaxRedirects: 5, TimeoutSeconds: 10})
	if out.Up || !strings.Contains(out.ErrorMessage, "larger than 1 MB") {
		t.Fatalf("a 3 MB body past a 1 MB cap: %+v", out)
	}
}

func TestMaxRedirectsIsClampedWhateverTheAssignmentAsks(t *testing.T) {
	if c := decodeCheck(t, `{"monitor_id":"m","url":"http://x","max_redirects":100000}`); c.MaxRedirects != MaxRedirectsLimit {
		t.Fatalf("max_redirects from an assignment: %d", c.MaxRedirects)
	}
	if c := decodeCheck(t, `{"monitor_id":"m","url":"http://x","max_redirects":-4}`); c.MaxRedirects != 0 {
		t.Fatalf("negative max_redirects: %d", c.MaxRedirects)
	}

	// A Check built in code is clamped too: a chain of 50 hops stops after 20.
	var hops atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops.Add(1)
		http.Redirect(w, r, srv.URL+"/next", http.StatusFound)
	}))
	defer srv.Close()
	out := newRunner(nil).Run(context.Background(), Check{URL: srv.URL, ExpectedCodes: "200", MaxRedirects: 1000, TimeoutSeconds: 10})
	if out.Up || !strings.Contains(out.ErrorMessage, "more than 20 redirects") || hops.Load() != MaxRedirectsLimit+1 {
		t.Fatalf("hops = %d: %+v", hops.Load(), out)
	}
}

func TestRunRefusesOversizedResponseHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Junk", strings.Repeat("a", 512<<10))
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	out := newRunner(nil).Run(context.Background(), Check{URL: srv.URL, ExpectedCodes: "200", MaxRedirects: 5, TimeoutSeconds: 10})
	if out.Up || !strings.Contains(out.ErrorMessage, "exceeded") {
		t.Fatalf("512 KB of response headers: %+v", out)
	}
}

func TestRunGivesUpOnATargetThatDribblesItsBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		for i := 0; i < 60; i++ {
			if _, err := w.Write([]byte("x")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(200 * time.Millisecond):
			}
		}
	}))
	defer srv.Close()
	started := time.Now()
	out := newRunner(nil).Run(context.Background(), Check{URL: srv.URL, ExpectedCodes: "200", MaxRedirects: 5, TimeoutSeconds: 1})
	if out.Up || time.Since(started) > 5*time.Second || !strings.Contains(out.ErrorMessage, "timed out") {
		t.Fatalf("after %s: %+v", time.Since(started), out)
	}
}

func TestReportedHeadersLeaveOutCookiesAndCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "session=secret")
		w.Header().Add("Set-Cookie", "other=secret")
		w.Header().Set("Authorization", "Bearer secret")
		w.Header().Set("X-Request-Id", "abc")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	out := newRunner(nil).Run(context.Background(), Check{URL: srv.URL, ExpectedCodes: "200", MaxRedirects: 5, TimeoutSeconds: 10})
	if out.Up || out.Headers["x-request-id"] != "abc" {
		t.Fatalf("%+v", out)
	}
	for _, name := range []string{"set-cookie", "authorization"} {
		if _, found := out.Headers[name]; found {
			t.Errorf("%s was reported: %v", name, out.Headers)
		}
	}
}
