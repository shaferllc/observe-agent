package privateagent

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeObserve mirrors the agent API's contract closely enough to hold the agent to it: bearer credentials,
// Ed25519 signatures over "<ts>\n<sha256 hex>", ETags and the status codes the agent must react to.
type fakeObserve struct {
	t      *testing.T
	server *httptest.Server

	mu           sync.Mutex
	enrollToken  string
	enrollStatus int
	publicKey    ed25519.PublicKey
	credential   string
	nextCred     string
	assignments  map[string]any
	assignStatus int
	resultsHook  func(batch ResultsRequest) (status int, retryAfter string)
	batches      []ResultsRequest
	enrolls      int
	rotates      int
	assignCalls  int
	badSigs      int
	lastETag     string
}

func newFakeObserve(t *testing.T) *fakeObserve {
	t.Helper()
	f := &fakeObserve{t: t, enrollToken: "obe_enroll_good", credential: "oba_first", nextCred: "oba_second", assignments: map[string]any{"version": "v1", "poll_seconds": 1, "checks": []any{}}}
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

func (f *fakeObserve) enroll(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var req EnrollRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	if f.enrollStatus != 0 {
		writeJSON(w, f.enrollStatus, map[string]string{"error": "enroll"})
		return
	}
	raw, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if req.EnrollToken != f.enrollToken || err != nil || len(raw) != ed25519.PublicKeySize {
		writeJSON(w, http.StatusGone, map[string]string{"error": "token"})
		return
	}
	f.enrolls++
	f.publicKey = ed25519.PublicKey(raw)
	writeJSON(w, http.StatusCreated, map[string]any{"agent_id": "agent-1", "credential": f.credential, "poll_seconds": 1})
}

// authed checks the bearer credential, and the signature when signed.
func (f *fakeObserve) authed(w http.ResponseWriter, r *http.Request, body []byte, signed bool) bool {
	if r.Header.Get("Authorization") != "Bearer "+f.credential {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "credential"})
		return false
	}
	if signed {
		ts := r.Header.Get("X-Observe-Timestamp")
		sig := strings.TrimPrefix(r.Header.Get("X-Observe-Signature"), "ed25519=")
		raw, err := base64.StdEncoding.DecodeString(sig)
		sum := sha256.Sum256(body)
		seconds, _ := strconv.ParseInt(ts, 10, 64)
		if err != nil || f.publicKey == nil || time.Since(time.Unix(seconds, 0)).Abs() > 5*time.Minute ||
			!ed25519.Verify(f.publicKey, []byte(ts+"\n"+hex.EncodeToString(sum[:])), raw) {
			f.badSigs++
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "signature"})
			return false
		}
	}
	return true
}

func (f *fakeObserve) assign(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.assignCalls++
	f.lastETag = r.Header.Get("If-None-Match")
	if !f.authed(w, r, nil, false) {
		return
	}
	if f.assignStatus != 0 {
		writeJSON(w, f.assignStatus, map[string]string{"error": "assignments"})
		return
	}
	if v, _ := f.assignments["version"].(string); v != "" && f.lastETag == v {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeJSON(w, http.StatusOK, f.assignments)
}

func (f *fakeObserve) results(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.authed(w, r, body, true) {
		return
	}
	var req ResultsRequest
	if json.Unmarshal(body, &req) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "json"})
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
	f.batches = append(f.batches, req)
	writeJSON(w, http.StatusOK, map[string]int{"accepted": len(req.Results)})
}

func (f *fakeObserve) rotate(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.authed(w, r, body, true) {
		return
	}
	f.rotates++
	f.credential = f.nextCred
	writeJSON(w, http.StatusOK, map[string]string{"credential": f.nextCred})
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
