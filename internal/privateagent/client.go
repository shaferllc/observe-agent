package privateagent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shaferllc/observe-agent/internal/httpcheck"
	"github.com/shaferllc/observe-agent/internal/transport"
)

const maxResponseBytes = 4 << 20

// APIError is an answer from Observe that was not a success.
type APIError struct {
	Status int
	// Code is the "error" field of the JSON answer (for example "plan"), when there is one.
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	text := fmt.Sprintf("Observe answered %d", e.Status)
	if e.Code != "" {
		text += " (" + e.Code + ")"
	}
	if e.Message != "" {
		text += ": " + e.Message
	}
	return text
}

// statusOf is the HTTP status of err when it is an APIError, else 0.
func statusOf(err error) int {
	var api *APIError
	if errors.As(err, &api) {
		return api.Status
	}
	return 0
}

// codeOf is the "error" code of err when it is an APIError, else "".
func codeOf(err error) string {
	var api *APIError
	if errors.As(err, &api) {
		return api.Code
	}
	return ""
}

// isRevoked reports whether err is Observe saying the credential is unknown, revoked or expired. It is the one 401
// that is final: the others (clock, nonce, signature) say something about this request.
func isRevoked(err error) bool {
	var api *APIError
	return errors.As(err, &api) && api.Status == http.StatusUnauthorized && api.Code == "unauthorized"
}

// Client talks to the agent API. It is safe for concurrent use.
type Client struct {
	Base      string // https://observe.live/api/private-agent/v1
	HTTP      *http.Client
	UserAgent string
	Now       func() time.Time

	mu         sync.RWMutex
	key        ed25519.PrivateKey
	credential string
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// SetIdentity sets the key results are signed with and the bearer credential.
func (c *Client) SetIdentity(key ed25519.PrivateKey, credential string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.key, c.credential = key, credential
}

func (c *Client) identity() (ed25519.PrivateKey, string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.key, c.credential
}

// PublicKey is the base64 of the 32 raw bytes of the Ed25519 public key, as Observe stores it.
func PublicKey(key ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}

// NewNonce is a fresh request nonce: 24 random bytes as base64url without padding (32 characters).
func NewNonce() (string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// SigningMessage is the five lines the signature covers, joined by newlines without a trailing one: timestamp,
// nonce, upper-case method, the request target (the path, plus "?" and the query exactly as sent when there is one)
// and the lowercase hex sha256 of the exact body bytes.
func SigningMessage(timestamp int64, nonce, method, path string, body []byte) string {
	sum := sha256.Sum256(body)
	return strings.Join([]string{
		strconv.FormatInt(timestamp, 10), nonce, strings.ToUpper(method), path, hex.EncodeToString(sum[:]),
	}, "\n")
}

// Signature is the X-Observe-Signature value: "ed25519=" and the base64 of the signature over SigningMessage.
func Signature(key ed25519.PrivateKey, timestamp int64, nonce, method, path string, body []byte) string {
	message := SigningMessage(timestamp, nonce, method, path, body)
	return "ed25519=" + base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(message)))
}

type EnrollRequest struct {
	EnrollToken string `json:"enroll_token"`
	PublicKey   string `json:"public_key"`
	Hostname    string `json:"hostname"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Version     string `json:"version"`
}

type EnrollResponse struct {
	AgentID        string `json:"agent_id"`
	OrganizationID string `json:"organization_id"`
	Name           string `json:"name"`
	Credential     string `json:"credential"`
	PollSeconds    int    `json:"poll_seconds"`
}

// Enroll trades the one-time enroll token for a credential. It is the only call made without one: it is signed by
// the key being registered, which proves the agent holds it.
func (c *Client) Enroll(ctx context.Context, req EnrollRequest) (EnrollResponse, error) {
	var out EnrollResponse
	body, _ := json.Marshal(req)
	if _, err := c.do(ctx, http.MethodPost, "/enroll", body, false, &out); err != nil {
		return out, err
	}
	if out.Credential == "" {
		return out, errors.New("Observe's enroll answer carried no credential")
	}
	return out, nil
}

// Confirm is the confirmation setting an assignments answer carries.
type Confirm struct {
	Enabled bool `json:"enabled"`
	DelayMs int  `json:"delay_ms"`
}

// ConfirmJob asks the agent to run a group member's failing check once and answer with Token.
type ConfirmJob struct {
	MonitorID string `json:"monitor_id"`
	Token     string `json:"token"`
	// Deadline (Unix seconds) is when Observe stops waiting: an answer after it only lands in the history.
	Deadline int64           `json:"deadline"`
	Check    httpcheck.Check `json:"check"`
}

// Assignments is the poll answer: what to run, how often to ask again and what Observe wants done.
type Assignments struct {
	Version            string            `json:"version"`
	PollSeconds        int               `json:"poll_seconds"`
	LeaseSeconds       int               `json:"lease_seconds"`
	Rotate             bool              `json:"rotate"`
	LatestAgentVersion string            `json:"latest_agent_version"`
	Confirm            Confirm           `json:"confirm"`
	Checks             []httpcheck.Check `json:"checks"`
	RunNow             []string          `json:"run_now"`
	// StrictLease asks the agent to stop every check when the lease cannot be renewed. Group failover checks stop
	// on their own (httpcheck.Check.GroupFailover), whatever this says.
	StrictLease bool `json:"strict_lease"`
	// ConfirmJobs are checks to run once, now, for a sibling in the agent's group whose result is held for
	// confirmation.
	ConfirmJobs []ConfirmJob `json:"confirm_jobs"`

	// ETag is the ETag header of the answer, to be sent back as it is in If-None-Match (it falls back to Version).
	ETag string `json:"-"`
}

// Assignments fetches the assignment list. etag is the ETag of the answer the agent holds (empty for none); it
// returns (nil, nil) for a 304: nothing changed.
func (c *Client) Assignments(ctx context.Context, etag string) (*Assignments, error) {
	var out Assignments
	header := http.Header{}
	if etag != "" {
		header.Set("If-None-Match", etag)
	}
	status, answer, err := c.send(ctx, http.MethodGet, "/assignments", nil, true, &out, header)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotModified {
		return nil, nil
	}
	out.ETag = answer.Get("ETag")
	if out.ETag == "" {
		out.ETag = out.Version
	}
	return &out, nil
}

// ResultsRequest is one batch of results.
type ResultsRequest struct {
	Agent   AgentInfo `json:"agent"`
	Spooled bool      `json:"spooled"`
	Results []Result  `json:"results"`
}

type AgentInfo struct {
	Version  string `json:"version"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
}

// ResultsResponse says what became of every posted result: each is in exactly one count. Duplicates and dropped
// results are not sent again, so the whole batch leaves the buffer after a 200.
type ResultsResponse struct {
	Recorded  int `json:"recorded"`
	Duplicate int `json:"duplicate"`
	Dropped   int `json:"dropped"`
}

// gzipOver is the body size from which a results batch is sent gzip-compressed.
const gzipOver = 4 << 10

// PostResults sends a signed batch.
func (c *Client) PostResults(ctx context.Context, req ResultsRequest) (ResultsResponse, error) {
	var out ResultsResponse
	body, err := json.Marshal(req)
	if err != nil {
		return out, err
	}
	var extra []http.Header
	if len(body) > gzipOver {
		// The signature covers the bytes on the wire, so the body is compressed before it is signed.
		var packed bytes.Buffer
		zw := gzip.NewWriter(&packed)
		if _, err := zw.Write(body); err == nil && zw.Close() == nil {
			body = packed.Bytes()
			extra = append(extra, http.Header{"Content-Encoding": {"gzip"}})
		}
	}
	_, err = c.do(ctx, http.MethodPost, "/results", body, true, &out, extra...)
	return out, err
}

type RotateResponse struct {
	AgentID    string `json:"agent_id"`
	Credential string `json:"credential"`
	// PreviousCredentialValidUntil is when the credential just replaced stops working (10 minutes on).
	PreviousCredentialValidUntil string `json:"previous_credential_valid_until"`
}

// Rotate asks for a new credential (the key stays). A lost answer is harmless: asking again with the old
// credential, which keeps working for a while, gets another new one.
func (c *Client) Rotate(ctx context.Context) (RotateResponse, error) {
	var out RotateResponse
	_, err := c.do(ctx, http.MethodPost, "/rotate", []byte("{}"), true, &out)
	if err == nil && out.Credential == "" {
		err = errors.New("Observe's rotate answer carried no credential")
	}
	return out, err
}

// do sends one request and returns its status. A 2xx or 304 is a success; anything else is an *APIError (or a
// network error).
func (c *Client) do(ctx context.Context, method, path string, body []byte, bearer bool, out any, extra ...http.Header) (int, error) {
	status, _, err := c.send(ctx, method, path, body, bearer, out, extra...)
	return status, err
}

// send signs and sends one request, and also returns the response headers. Every request is signed (the signature
// covers a fresh timestamp and nonce, the method, the path and the body), so a request that Observe reports as a
// replayed nonce is signed again once with a new one.
func (c *Client) send(ctx context.Context, method, path string, body []byte, bearer bool, out any, extra ...http.Header) (int, http.Header, error) {
	status, header, err := c.sendOnce(ctx, method, path, body, bearer, out, extra...)
	if err != nil && codeOf(err) == "replay" && statusOf(err) == http.StatusUnauthorized {
		return c.sendOnce(ctx, method, path, body, bearer, out, extra...)
	}
	return status, header, err
}

func (c *Client) sendOnce(ctx context.Context, method, path string, body []byte, bearer bool, out any, extra ...http.Header) (int, http.Header, error) {
	req, err := transport.NewJSONRequest(method, c.Base+path, body, c.UserAgent)
	if err != nil {
		return 0, nil, err
	}
	req = req.WithContext(ctx)
	key, credential := c.identity()
	if key == nil {
		return 0, nil, errors.New("the agent has no signing key yet")
	}
	if bearer {
		if credential == "" {
			return 0, nil, errors.New("the agent has no credential yet")
		}
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	nonce, err := NewNonce()
	if err != nil {
		return 0, nil, err
	}
	timestamp := c.now().Unix()
	req.Header.Set("X-Observe-Timestamp", strconv.FormatInt(timestamp, 10))
	req.Header.Set("X-Observe-Nonce", nonce)
	req.Header.Set("X-Observe-Signature", Signature(key, timestamp, nonce, method, req.URL.RequestURI(), body))
	for _, h := range extra {
		for name, values := range h {
			req.Header[name] = values
		}
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	payload, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if len(payload) > maxResponseBytes {
		payload = payload[:maxResponseBytes]
		if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
			return resp.StatusCode, resp.Header, fmt.Errorf("Observe's answer to %s is larger than %d MB, more than this agent reads: too many checks are assigned to it (move some to another agent)", path, maxResponseBytes>>20)
		}
	}

	if resp.StatusCode == http.StatusNotModified {
		return resp.StatusCode, resp.Header, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		apiErr := &APIError{Status: resp.StatusCode, RetryAfter: transport.RetryAfter(resp.Header, c.now(), 0)}
		var parsed struct {
			Error   any    `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(payload, &parsed) == nil {
			if code, ok := parsed.Error.(string); ok {
				apiErr.Code = code
			}
			apiErr.Message = parsed.Message
		} else if text := strings.TrimSpace(string(bytes.ToValidUTF8(payload, nil))); len(text) > 0 && len(text) < 200 && !strings.HasPrefix(text, "<") {
			apiErr.Message = text
		}
		return resp.StatusCode, resp.Header, apiErr
	}
	if out != nil && len(bytes.TrimSpace(payload)) > 0 {
		if err := json.Unmarshal(payload, out); err != nil {
			return resp.StatusCode, resp.Header, fmt.Errorf("Observe's answer to %s was not JSON: %w", path, err)
		}
	}
	return resp.StatusCode, resp.Header, nil
}
