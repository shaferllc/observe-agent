package privateagent

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeObserve mirrors the agent API's contract (docs/private-agents-api.md) closely enough to hold the agent to it:
// bearer credentials, Ed25519 signatures on every request over "ts\nnonce\nMETHOD\npath\nsha256(body)", nonces
// accepted once, ETags and the status codes the agent must react to.
type fakeObserve struct {
	t      *testing.T
	server *httptest.Server

	mu             sync.Mutex
	enrollToken    string
	enrollStatus   int
	publicKey      ed25519.PublicKey
	credential     string
	nextCred       string
	assignments    map[string]any
	assignStatus   int
	resultsHook    func(batch ResultsRequest) (status int, retryAfter string)
	batches        []ResultsRequest
	enrolls        int
	rotates        int
	assignCalls    int
	badSigs        int
	lastETag       string
	enrollRequests []EnrollRequest
	nonces         map[string]bool
	seenIDs        map[string]bool
	postEncodings  []string
	postSizes      []int
	userAgents     []string
	signedPaths    []string
	// errorCode is the "error" code the forced assignStatus / enrollStatus answers carry.
	resultsStatus int
	errorCode     string
	retryAfter    string
	// rotateKey, when set, is the credential the fake hands out for the next rotate (default nextCred).
	rotateLost bool
	// previous is the credential a rotation replaced, still accepted during its grace period.
	previous string
}

func newFakeObserve(t *testing.T) *fakeObserve {
	t.Helper()
	f := &fakeObserve{t: t, enrollToken: "obe_enroll_good", credential: "oba_first", nextCred: "oba_second", assignments: map[string]any{"version": "v1", "poll_seconds": 1, "checks": []any{}}, nonces: map[string]bool{}, seenIDs: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/private-agent/v1/enroll", f.enroll)
	mux.HandleFunc("/api/private-agent/v1/assignments", f.assign)
	mux.HandleFunc("/api/private-agent/v1/results", f.results)
	mux.HandleFunc("/api/private-agent/v1/rotate", f.rotate)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeObserve) apiError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code, "message": code})
}

// verifySignature checks the three signing headers against key, as Observe does, and answers with the contract's
// error when they do not hold. It reports whether the request may go on.
func (f *fakeObserve) verifySignature(w http.ResponseWriter, r *http.Request, body []byte, key ed25519.PublicKey) bool {
	ts := r.Header.Get("X-Observe-Timestamp")
	nonce := r.Header.Get("X-Observe-Nonce")
	header := r.Header.Get("X-Observe-Signature")
	if ts == "" || nonce == "" || header == "" {
		f.apiError(w, http.StatusUnauthorized, "signature_missing")
		return false
	}
	seconds, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || time.Since(time.Unix(seconds, 0)).Abs() > 5*time.Minute {
		f.apiError(w, http.StatusUnauthorized, "timestamp")
		return false
	}
	raw, decodeErr := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, "ed25519="))
	sum := sha256.Sum256(body)
	message := strings.Join([]string{ts, nonce, r.Method, r.URL.RequestURI(), hex.EncodeToString(sum[:])}, "\n")
	valid := nonceFormat.MatchString(nonce) && strings.HasPrefix(header, "ed25519=") && decodeErr == nil && key != nil &&
		ed25519.Verify(key, []byte(message), raw)
	if !valid {
		f.badSigs++
		f.apiError(w, http.StatusUnauthorized, "signature")
		return false
	}
	if f.nonces[nonce] {
		f.apiError(w, http.StatusUnauthorized, "replay")
		return false
	}
	f.nonces[nonce] = true
	f.userAgents = append(f.userAgents, r.UserAgent())
	f.signedPaths = append(f.signedPaths, r.Method+" "+r.URL.RequestURI())
	return true
}

var nonceFormat = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

func (f *fakeObserve) enroll(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	var req EnrollRequest
	_ = json.Unmarshal(body, &req)
	raw, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		f.apiError(w, http.StatusUnprocessableEntity, "public_key")
		return
	}
	// Enroll is signed by the key being registered.
	if !f.verifySignature(w, r, body, ed25519.PublicKey(raw)) {
		return
	}
	if f.enrollStatus != 0 {
		f.apiError(w, f.enrollStatus, f.errorCode)
		return
	}
	if req.EnrollToken != f.enrollToken {
		f.apiError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	f.enrolls++
	f.publicKey = ed25519.PublicKey(raw)
	f.enrollRequests = append(f.enrollRequests, req)
	writeJSON(w, http.StatusCreated, map[string]any{"agent_id": "agent-1", "organization_id": "org-1", "name": "Production VPC", "credential": f.credential, "poll_seconds": 1})
}

// authed checks the bearer credential and the signature, in the order Observe does.
func (f *fakeObserve) authed(w http.ResponseWriter, r *http.Request, body []byte) bool {
	bearer := r.Header.Get("Authorization")
	if bearer != "Bearer "+f.credential && (f.previous == "" || bearer != "Bearer "+f.previous) {
		f.apiError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	return f.verifySignature(w, r, body, f.publicKey)
}

func (f *fakeObserve) assign(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.assignCalls++
	f.lastETag = r.Header.Get("If-None-Match")
	if !f.authed(w, r, nil) {
		return
	}
	if f.assignStatus != 0 {
		if f.retryAfter != "" {
			w.Header().Set("Retry-After", f.retryAfter)
		}
		f.apiError(w, f.assignStatus, f.errorCode)
		return
	}
	version, _ := f.assignments["version"].(string)
	etag := `"` + version + `"`
	if version != "" && f.lastETag == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", etag)
	writeJSON(w, http.StatusOK, f.assignments)
}

func (f *fakeObserve) results(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.authed(w, r, body) {
		return
	}
	if f.resultsStatus != 0 {
		f.apiError(w, f.resultsStatus, f.errorCode)
		return
	}
	f.postEncodings = append(f.postEncodings, r.Header.Get("Content-Encoding"))
	// The signature covers the bytes on the wire (compressed or not); the limits apply after decompression.
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			f.apiError(w, http.StatusRequestEntityTooLarge, "too_large")
			return
		}
		body, _ = io.ReadAll(io.LimitReader(zr, 1<<20+1))
	}
	if len(body) > 1<<20 {
		f.apiError(w, http.StatusRequestEntityTooLarge, "too_large")
		return
	}
	f.postSizes = append(f.postSizes, len(body))
	var req ResultsRequest
	if json.Unmarshal(body, &req) != nil || len(req.Results) > 500 {
		f.apiError(w, http.StatusUnprocessableEntity, "validation")
		return
	}
	if f.resultsHook != nil {
		if status, retry := f.resultsHook(req); status != 0 {
			if retry != "" {
				w.Header().Set("Retry-After", retry)
			}
			writeJSON(w, status, map[string]string{"error": "hook"})
			return
		}
	}
	// Results are idempotent per id: a repeat is a duplicate and changes nothing.
	fresh := req.Results[:0:0]
	for _, res := range req.Results {
		if f.seenIDs[res.ID] {
			continue
		}
		f.seenIDs[res.ID] = true
		fresh = append(fresh, res)
	}
	duplicates := len(req.Results) - len(fresh)
	req.Results = fresh
	f.batches = append(f.batches, req)
	writeJSON(w, http.StatusOK, map[string]int{"recorded": len(fresh), "duplicate": duplicates, "dropped": 0})
}

func (f *fakeObserve) rotate(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.authed(w, r, body) {
		return
	}
	f.rotates++
	f.previous = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.credential = f.nextCred
	if f.rotateLost {
		// The credential changed on the server but the answer never arrived; the old one still works for a while.
		f.rotateLost = false
		f.nextCred = "oba_third"
		hijackClose(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"agent_id": "agent-1", "credential": f.nextCred, "previous_credential_valid_until": time.Now().Add(10 * time.Minute).Format(time.RFC3339)})
}

func (f *fakeObserve) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

// received is every result posted so far, oldest first.
func (f *fakeObserve) received() []Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	var all []Result
	for _, b := range f.batches {
		all = append(all, b.Results...)
	}
	return all
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// hijackClose drops the connection without an answer.
func hijackClose(w http.ResponseWriter) {
	if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
		_ = conn.Close()
	}
}
