package httpcheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shaferllc/observe-agent/internal/policy"
)

const (
	// DefaultUserAgent is the User-Agent Observe's own checks send (config/site-monitor.php), so a monitor sees the
	// same response from a private agent as from Observe.
	DefaultUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	maxDownloadBytes = 10 * 1024 * 1024
	// maxResponseHeaderBytes bounds the response headers a target can make the agent hold: a hostile one cannot send
	// megabytes of them.
	maxResponseHeaderBytes = 64 << 10
	// MaxRedirectsLimit is the most redirects a check may follow, whatever the assignment asks for.
	MaxRedirectsLimit = 20
	// MaxSnippetBytes caps the body returned for a failing check.
	MaxSnippetBytes = 1024
	// MaxHeaderValueBytes caps one returned response header value.
	MaxHeaderValueBytes = 2048
	maxHeadersReturned  = 60
	maxErrorChars       = 500
	defaultTimeout      = 15
)

// Check is one HTTP monitor as the assignments answer describes it. The server sends the fields of
// ProbeController::SITE_FIELDS; both those column names (uptime_expected_codes) and the short names (expected_codes)
// are accepted.
type Check struct {
	MonitorID string
	// Type is the check type: "http" (also when the assignment does not say), "tcp", "ping" or "dns". The HTTP fields
	// below are for http; the network fields after them for the others (package netcheck).
	Type             string
	IntervalSeconds  int
	TimeoutSeconds   int
	URL              string
	Method           string
	ExpectedCodes    string
	Assertions       Assertions
	Body             *string
	Headers          map[string]string
	MaxRedirects     int
	UserAgent        string
	ConfirmOnFailure *bool
	// GroupFailover marks a check the agent runs as its group's primary for the monitor: it may run it only while its
	// lease from Observe holds, since another member takes the monitor over once it lapses.
	GroupFailover bool

	// Host is the TCP or ping target (a name or an IP); Port is the TCP port.
	Host string
	Port int
	// SendString is written after a TCP connect; ExpectedResponse must then be in what comes back.
	SendString       string
	ExpectedResponse string
	// Count is how many echo requests a ping check sends.
	Count int
	// Name, RecordType, Expected and Resolver describe a DNS check: Expected is comma-separated values that must all
	// be in the answer; Resolver is an IP (optionally with a port), empty for the system resolver.
	Name       string
	RecordType string
	Expected   string
	Resolver   string
}

// field names the assignment may use for each setting, first match wins.
var checkFieldAliases = map[string][]string{
	"monitor_id":        {"monitor_id", "id", "site_id"},
	"type":              {"type", "uptime_target_type"},
	"interval":          {"interval_s", "interval_seconds"},
	"timeout":           {"timeout_s", "uptime_timeout_seconds", "timeout_seconds"},
	"url":               {"url"},
	"method":            {"method", "uptime_check_method"},
	"expected_codes":    {"expected_codes", "uptime_expected_codes"},
	"check_string":      {"check_string", "uptime_check_string"},
	"absent_string":     {"absent_string", "uptime_check_absent_string"},
	"json_assertions":   {"json_assertions", "uptime_check_json_assertions"},
	"header_patterns":   {"header_patterns", "uptime_check_header_patterns"},
	"body":              {"body", "uptime_check_body"},
	"headers":           {"headers", "uptime_check_headers"},
	"max_redirects":     {"max_redirects", "uptime_max_redirects"},
	"user_agent":        {"user_agent"},
	"confirm_on_error":  {"confirm_on_failure"},
	"host":              {"host"},
	"port":              {"port"},
	"send_string":       {"send_string"},
	"expected_response": {"expected_response"},
	"count":             {"count"},
	"name":              {"name"},
	"record_type":       {"record_type"},
	"expected":          {"expected"},
	"resolver":          {"resolver"},
	"group_failover":    {"group_failover"},
}

// UnmarshalJSON reads an assignment entry, tolerating the alias names and PHP's habit of encoding an empty array
// as [] where an object is expected.
func (c *Check) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	get := func(name string) (json.RawMessage, bool) {
		for _, key := range checkFieldAliases[name] {
			if v, ok := raw[key]; ok && string(bytes.TrimSpace(v)) != "null" {
				return v, true
			}
		}
		return nil, false
	}
	text := func(name string) string {
		v, ok := get(name)
		if !ok {
			return ""
		}
		return scalarText(v)
	}
	number := func(name string, fallback int) int {
		v, ok := get(name)
		if !ok {
			return fallback
		}
		n, err := strconv.ParseFloat(strings.TrimSpace(scalarText(v)), 64)
		if err != nil {
			return fallback
		}
		return int(n)
	}

	*c = Check{
		MonitorID:       text("monitor_id"),
		Type:            strings.ToLower(text("type")),
		IntervalSeconds: number("interval", 0),
		TimeoutSeconds:  number("timeout", 0),
		URL:             text("url"),
		Method:          strings.ToUpper(text("method")),
		ExpectedCodes:   expectedCodesText(raw, get),
		MaxRedirects:    clampRedirects(number("max_redirects", 5)),
		UserAgent:       text("user_agent"),

		Host:             text("host"),
		Port:             number("port", 0),
		SendString:       text("send_string"),
		ExpectedResponse: text("expected_response"),
		Count:            number("count", 0),
		Name:             text("name"),
		RecordType:       strings.ToUpper(text("record_type")),
		Expected:         text("expected"),
		Resolver:         text("resolver"),
	}
	if c.Type == "" {
		c.Type = "http"
	}
	c.Assertions.CheckString = text("check_string")
	c.Assertions.AbsentString = text("absent_string")
	if v, ok := get("json_assertions"); ok {
		c.Assertions.JSON = v
	}
	if v, ok := get("header_patterns"); ok {
		c.Assertions.HeaderPattern = v
	}
	if v, ok := get("body"); ok {
		body := scalarText(v)
		c.Body = &body
	}
	if v, ok := get("headers"); ok {
		var headers map[string]json.RawMessage
		if json.Unmarshal(v, &headers) == nil {
			c.Headers = map[string]string{}
			for name, value := range headers {
				var s string
				if json.Unmarshal(value, &s) == nil { // like PHP, only string values are sent
					c.Headers[name] = s
				}
			}
		}
	}
	if v, ok := get("confirm_on_error"); ok {
		var b bool
		if json.Unmarshal(v, &b) == nil {
			c.ConfirmOnFailure = &b
		}
	}
	if v, ok := get("group_failover"); ok {
		_ = json.Unmarshal(v, &c.GroupFailover)
	}
	return nil
}

// clampRedirects keeps a redirect limit within 0..MaxRedirectsLimit.
func clampRedirects(n int) int {
	if n > MaxRedirectsLimit {
		return MaxRedirectsLimit
	}
	if n < 0 {
		return 0
	}
	return n
}

func expectedCodesText(raw map[string]json.RawMessage, get func(string) (json.RawMessage, bool)) string {
	v, ok := get("expected_codes")
	if !ok {
		return ""
	}
	var list []json.RawMessage
	if json.Unmarshal(v, &list) == nil {
		parts := make([]string, 0, len(list))
		for _, item := range list {
			parts = append(parts, scalarText(item))
		}
		return strings.Join(parts, ",")
	}
	return scalarText(v)
}

// scalarText is a JSON string, number or bool as the text PHP would cast it to.
func scalarText(v json.RawMessage) string {
	var s string
	if json.Unmarshal(v, &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(v, &n) == nil {
		return n.String()
	}
	var b bool
	if json.Unmarshal(v, &b) == nil {
		return strconv.FormatBool(b)
	}
	return ""
}

// ErrorICMPUnavailable is the ErrorState of a ping check on a host that allows no ICMP sockets.
const ErrorICMPUnavailable = "icmp_unavailable"

// Outcome is what one run of a check found.
type Outcome struct {
	Up             bool
	ResponseCode   *int
	ResponseTimeMs int
	TTFBMs         *int
	DownloadMs     *int
	ErrorMessage   string
	FailureReason  string
	// BodySnippet and Headers are only set for a failing check, as on Observe, and only when capturing is on.
	BodySnippet  string
	Headers      map[string]string
	TLSExpiresAt *time.Time
	// ErrorState is set when the check could not be run at all (ErrorICMPUnavailable): neither up nor down, so Observe
	// records no verdict and opens no incident.
	ErrorState string
	// Blocked is true when the agent's own policy refused the target; there is no point confirming that.
	Blocked bool
}

// HostChecker is the agent's target policy (package policy); it is called for the first URL and for every redirect.
type HostChecker interface {
	CheckHost(ctx context.Context, host string) error
}

// Runner runs checks. It is safe for concurrent use.
type Runner struct {
	// Transport carries every request: proxy, CA bundle and the dial guard belong on it.
	Transport   http.RoundTripper
	Policy      HostChecker
	CaptureBody bool
	UserAgent   string
	Now         func() time.Time
	// MaxBodyBytes is how much of a response is read (maxDownloadBytes when 0); a larger one fails the check. With
	// many checks in flight it is what bounds the agent's memory.
	MaxBodyBytes int
}

// NewTransport is the transport a Runner uses: proxy from the environment, an optional extra CA pool, and dial,
// which is the policy's guarded dialer.
func NewTransport(dial func(ctx context.Context, network, addr string) (net.Conn, error), roots *x509.CertPool) *http.Transport {
	t := &http.Transport{
		Proxy:                  http.ProxyFromEnvironment,
		DialContext:            dial,
		TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    10 * time.Second,
		MaxIdleConns:           50,
		MaxIdleConnsPerHost:    2,
		IdleConnTimeout:        30 * time.Second,
		DisableKeepAlives:      false,
		ResponseHeaderTimeout:  0,
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
	}
	return t
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// MagicVariables are the {{...}} tokens a monitor's URL and body may use (UptimeCheckRules::magicVariables).
func MagicVariables(now time.Time) map[string]string {
	random := make([]byte, 8)
	_, _ = rand.Read(random)
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	hexID := hex.EncodeToString(id)
	return map[string]string{
		"{{timestamp}}": strconv.FormatInt(now.Unix(), 10),
		"{{iso8601}}":   now.UTC().Format("2006-01-02T15:04:05-07:00"),
		"{{uuid}}":      hexID[0:8] + "-" + hexID[8:12] + "-" + hexID[12:16] + "-" + hexID[16:20] + "-" + hexID[20:],
		"{{random}}":    hex.EncodeToString(random),
	}
}

func substitute(text string, tokens map[string]string) string {
	pairs := make([]string, 0, len(tokens)*2)
	for k, v := range tokens {
		pairs = append(pairs, k, v)
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

// SentRequest is what actually goes on the wire (UptimeCheckRules::sentRequest): methods other than POST, PUT and
// PATCH go out as a body-less GET, Accept defaults to any, and a body is form-encoded.
func SentRequest(c Check, tokens map[string]string) (method, target string, headers map[string]string, body *string) {
	target = substitute(c.URL, tokens)
	headers = map[string]string{"Accept": "*/*"}
	for name, value := range c.Headers {
		headers[name] = value
	}
	switch c.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		text := ""
		if c.Body != nil {
			text = substitute(*c.Body, tokens)
		}
		for name := range headers {
			if strings.EqualFold(name, "Content-Type") {
				delete(headers, name)
			}
		}
		headers["Content-Type"] = "application/x-www-form-urlencoded"
		return c.Method, target, headers, &text
	}
	return http.MethodGet, target, headers, nil
}

// timings records the phases of the last request in a redirect chain, as curl reports them for the final transfer.
type timings struct {
	start, dnsStart, dnsDone, connStart, connDone, tlsStart, tlsDone, firstByte time.Time
}

type tracingTransport struct {
	base http.RoundTripper
	last *timings
}

func (t *tracingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tm := &timings{start: time.Now()}
	t.last = tm
	trace := &httptrace.ClientTrace{
		DNSStart:             func(httptrace.DNSStartInfo) { tm.dnsStart = time.Now() },
		DNSDone:              func(httptrace.DNSDoneInfo) { tm.dnsDone = time.Now() },
		ConnectStart:         func(string, string) { setOnce(&tm.connStart) },
		ConnectDone:          func(string, string, error) { tm.connDone = time.Now() },
		TLSHandshakeStart:    func() { tm.tlsStart = time.Now() },
		TLSHandshakeDone:     func(tls.ConnectionState, error) { tm.tlsDone = time.Now() },
		GotFirstResponseByte: func() { tm.firstByte = time.Now() },
	}
	return t.base.RoundTrip(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
}

func setOnce(t *time.Time) {
	if t.IsZero() {
		*t = time.Now()
	}
}

func ms(d time.Duration) *int {
	if d <= 0 {
		return nil
	}
	n := int(d.Round(time.Millisecond) / time.Millisecond)
	if n <= 0 {
		return nil
	}
	return &n
}

// Run performs the check once and judges it. It never returns an error: every failure is an Outcome.
func (r *Runner) Run(ctx context.Context, c Check) Outcome {
	tokens := MagicVariables(r.now())
	method, target, headers, body := SentRequest(c, tokens)
	expected := ExpectedCodes(c.ExpectedCodes)

	fail := func(msg string, blocked bool) Outcome {
		if len(msg) > maxErrorChars {
			msg = truncateUTF8(msg, maxErrorChars)
		}
		return Outcome{ErrorMessage: msg, FailureReason: FailureReason(nil, expected, msg), Blocked: blocked}
	}

	timeout := c.TimeoutSeconds
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()

	parsed, err := url.Parse(target)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fail(fmt.Sprintf("Invalid URL %q: only http and https URLs with a host can be checked", target), false)
	}
	if r.Policy != nil {
		if err := r.Policy.CheckHost(ctx, parsed.Hostname()); err != nil {
			return fail(policyMessage(err), !isResolveError(err))
		}
	}

	var reader io.Reader
	if body != nil {
		reader = strings.NewReader(*body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return fail("Invalid request: "+err.Error(), false)
	}
	userAgent := firstNonEmpty(c.UserAgent, r.UserAgent, DefaultUserAgent)
	req.Header.Set("User-Agent", userAgent)
	for name, value := range headers {
		if strings.EqualFold(name, "Host") {
			req.Host = value
			continue
		}
		req.Header.Set(name, value)
	}

	tracer := &tracingTransport{base: r.Transport}
	maxRedirects := clampRedirects(c.MaxRedirects)
	var policyErr error
	client := &http.Client{
		Transport: tracer,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if maxRedirects <= 0 {
				return http.ErrUseLastResponse
			}
			if len(via) > maxRedirects {
				return fmt.Errorf("Will not follow more than %d redirects", maxRedirects)
			}
			if r.Policy != nil {
				if err := r.Policy.CheckHost(next.Context(), next.URL.Hostname()); err != nil {
					policyErr = err
					return errors.New(policyMessage(err))
				}
			}
			return nil
		},
	}

	started := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		msg := describeError(err, timeout)
		out := fail(msg, policyErr != nil && !isResolveError(policyErr))
		out.ResponseTimeMs = elapsedMs(started)
		return out
	}
	defer resp.Body.Close()

	limit := r.MaxBodyBytes
	if limit <= 0 {
		limit = maxDownloadBytes
	}
	payload, readErr := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	finished := time.Now()
	if readErr == nil && len(payload) > limit {
		readErr = fmt.Errorf("Response is larger than %d MB, stopped reading it.", limit>>20)
	}

	out := Outcome{ResponseTimeMs: elapsedMs(started)}
	code := resp.StatusCode
	out.ResponseCode = &code
	if tm := tracer.last; tm != nil {
		out.TTFBMs = ms(tm.firstByte.Sub(tm.start))
		if !tm.firstByte.IsZero() {
			out.DownloadMs = ms(finished.Sub(tm.firstByte))
		}
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		expires := resp.TLS.PeerCertificates[0].NotAfter.UTC()
		out.TLSExpiresAt = &expires
	}

	var errorMessage string
	if readErr != nil {
		errorMessage = describeError(readErr, timeout)
	} else {
		out.Up = containsInt(expected, code)
		if out.Up {
			errorMessage = Verify(payload, resp.Header, c.Assertions)
			out.Up = errorMessage == ""
		}
	}
	if readErr != nil {
		out.Up = false
	}

	out.ErrorMessage = errorMessage
	if !out.Up {
		out.FailureReason = FailureReason(&code, expected, errorMessage)
		if r.CaptureBody {
			out.BodySnippet = truncateUTF8(string(payload), MaxSnippetBytes)
			out.Headers = flattenHeaders(resp.Header)
		}
	}
	return out
}

func elapsedMs(since time.Time) int {
	return int(time.Since(since).Round(time.Millisecond) / time.Millisecond)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func isResolveError(err error) bool {
	var resolveErr *policy.ResolveError
	return errors.As(err, &resolveErr)
}

// policyMessage is what a failed policy check reads as on the incident: a refusal says the agent refused it.
func policyMessage(err error) string {
	if isResolveError(err) {
		return err.Error()
	}
	return "Refused by the agent: " + err.Error()
}

// describeError turns a client error into the short message a person reads on an incident.
func describeError(err error, timeoutSeconds int) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Sprintf("Operation timed out after %d milliseconds", timeoutSeconds*1000)
	case isTimeout(err):
		return "Connection timed out: " + err.Error()
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return "Could not resolve host: " + dnsErr.Name
	}
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) {
		return "SSL certificate problem: unable to get local issuer certificate (set OBSERVE_CA_FILE to trust a private CA)"
	}
	return err.Error()
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func flattenHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	count := 0
	for name, values := range h {
		if count >= maxHeadersReturned {
			break
		}
		// Cookies and credentials a target sets are not for Observe's incident pages.
		if sensitiveResponseHeader(name) {
			continue
		}
		out[strings.ToLower(name)] = truncateUTF8(strings.Join(values, ", "), MaxHeaderValueBytes)
		count++
	}
	return out
}

func sensitiveResponseHeader(name string) bool {
	switch strings.ToLower(name) {
	case "set-cookie", "set-cookie2", "authorization", "proxy-authorization":
		return true
	}
	return false
}

// truncateUTF8 cuts s to at most n bytes without splitting a character (PHP's mb_strcut).
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
