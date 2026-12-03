package privateagent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestSigningMessageIsTheDocumentedFiveLines(t *testing.T) {
	got := SigningMessage(1764726141, "q3J9x0b2Yt8Kc1mZr7Lp4Wd6", "get", "/api/private-agent/v1/assignments", nil)
	want := "1764726141\nq3J9x0b2Yt8Kc1mZr7Lp4Wd6\nGET\n/api/private-agent/v1/assignments\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got != want {
		t.Fatalf("got %q", got)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	signature := Signature(key, 1764726141, "q3J9x0b2Yt8Kc1mZr7Lp4Wd6", "GET", "/api/private-agent/v1/assignments", nil)
	if !strings.HasPrefix(signature, "ed25519=") || strings.Contains(signature, "\n") {
		t.Fatalf("signature header %q", signature)
	}
}

func TestNoncesAreFreshAndInTheAcceptedAlphabet(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		nonce, err := NewNonce()
		if err != nil || !nonceFormat.MatchString(nonce) || seen[nonce] {
			t.Fatalf("nonce %q: %v", nonce, err)
		}
		seen[nonce] = true
	}
}

func TestEveryRequestIsSignedEnrollIncludedWithANewNonceEachTime(t *testing.T) {
	f := newFakeObserve(t)
	stop := runAgent(t, testAgent(t, f, t.TempDir(), "obe_enroll_good"))
	waitFor(t, "three polls", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.assignCalls >= 3 })
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// The fake verifies the five-line signature, the nonce format and nonce reuse on every request, enroll included
	// (signed by the key it registers): a request that failed any of them would be a bad signature or a replay.
	if f.badSigs != 0 || len(f.signedPaths) < 4 || f.signedPaths[0] != "POST /api/private-agent/v1/enroll" || f.signedPaths[1] != "GET /api/private-agent/v1/assignments" {
		t.Fatalf("badSigs=%d signed=%v", f.badSigs, f.signedPaths)
	}
	if len(f.nonces) != len(f.signedPaths) {
		t.Fatalf("%d nonces for %d requests", len(f.nonces), len(f.signedPaths))
	}
	if ua := f.userAgents[0]; !strings.HasPrefix(ua, "observe-private-agent/9.9.9 (") {
		t.Fatalf("user agent %q", ua)
	}
	if len(f.enrollRequests) != 1 || f.enrollRequests[0].OS == "" || f.enrollRequests[0].Arch == "" || f.enrollRequests[0].Version != "9.9.9" {
		t.Fatalf("enroll request %+v", f.enrollRequests)
	}
}

func TestEnrollRefusalsExplainThemselvesAndStopTheAgent(t *testing.T) {
	cases := map[string]struct {
		status int
		want   string
	}{
		"token_used":    {http.StatusGone, "already used"},
		"token_expired": {http.StatusGone, "expired"},
		"invalid_token": {http.StatusUnauthorized, "revoked"},
		"validation":    {http.StatusUnprocessableEntity, "did not accept"},
	}
	for code, tc := range cases {
		f := newFakeObserve(t)
		f.set(func() { f.enrollStatus, f.errorCode = tc.status, code })
		err := testAgent(t, f, t.TempDir(), "obe_enroll_x").Run(context.Background())
		if err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, ErrRevoked) {
			t.Errorf("%s: got %v", code, err)
		}
	}
}

func TestResultsAnsweredUnauthorizedStopTheAgent(t *testing.T) {
	site := target(t, func(w http.ResponseWriter, r *http.Request) {})
	f := newFakeObserve(t)
	f.set(func() {
		f.assignments["checks"] = []any{checkFor(site.URL, nil)}
		f.resultsStatus, f.errorCode = http.StatusUnauthorized, "unauthorized"
	})
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	done := make(chan error, 1)
	go func() { done <- a.Run(context.Background()) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrRevoked) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the agent kept running after /results said unauthorized")
	}
}

func TestSigningRefusalsAreNotFatal(t *testing.T) {
	for _, code := range []string{"timestamp", "signature", "replay"} {
		f := newFakeObserve(t)
		a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
		stop := runAgent(t, a)
		waitFor(t, "a poll", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.assignCalls >= 1 })
		f.set(func() { f.assignStatus, f.errorCode = http.StatusUnauthorized, code })
		calls := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.assignCalls }
		before := calls()
		waitFor(t, code+" answers", func() bool { return calls() > before })
		if err := stop(); err != nil {
			t.Errorf("%s: the agent must keep running, got %v", code, err)
		}
	}
}

func TestFeatureOffOnTheServerKeepsStateAndRetries(t *testing.T) {
	f := newFakeObserve(t)
	dir := t.TempDir()
	a := testAgent(t, f, dir, "obe_enroll_good")
	stop := runAgent(t, a)
	waitFor(t, "a poll", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.assignCalls >= 1 })
	f.set(func() { f.assignStatus, f.errorCode, f.retryAfter = http.StatusNotFound, "not_found", "1" })
	waitFor(t, "a not_found answer", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.assignStatus != 0 && f.assignCalls >= 2 })
	f.set(func() { f.assignStatus = 0; f.assignments["version"] = "v9" })
	waitFor(t, "polling again", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.lastETag == `"v9"` })
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if cred, err := a.State.LoadCredential(); err != nil || cred == nil || cred.Credential != "oba_first" {
		t.Fatalf("credential %+v %v", cred, err)
	}
}

func TestRateLimitedPollWaitsRetryAfter(t *testing.T) {
	f := newFakeObserve(t)
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	a.PollEvery = 10 * time.Millisecond
	stop := runAgent(t, a)
	waitFor(t, "a poll", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.assignCalls >= 1 })
	f.set(func() { f.assignStatus, f.errorCode, f.retryAfter = http.StatusTooManyRequests, "", "30" })
	var at int
	waitFor(t, "the 429", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		at = f.assignCalls
		return f.assignStatus != 0 && f.assignCalls > 1
	})
	time.Sleep(300 * time.Millisecond)
	f.mu.Lock()
	after := f.assignCalls
	f.mu.Unlock()
	if after > at+1 {
		t.Fatalf("polled %d more times during a 30 s Retry-After", after-at)
	}
	_ = stop()
}

func TestLostRotateReplyIsRetriedWithTheOldCredential(t *testing.T) {
	f := newFakeObserve(t)
	f.set(func() { f.assignments["rotate"] = true; f.rotateLost = true })
	dir := t.TempDir()
	a := testAgent(t, f, dir, "obe_enroll_good")
	a.RotateRetryEvery = 50 * time.Millisecond
	stop := runAgent(t, a)
	waitFor(t, "the second rotation", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.rotates >= 2 })
	f.set(func() { f.assignments["rotate"] = false; f.assignments["version"] = "v2" })
	waitFor(t, "the new credential on disk", func() bool {
		cred, _ := a.State.LoadCredential()
		return cred != nil && cred.Credential == "oba_third"
	})
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}
