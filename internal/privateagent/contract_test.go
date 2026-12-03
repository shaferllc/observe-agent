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

func TestSignatureCoversTheQueryStringAsSent(t *testing.T) {
	withQuery := SigningMessage(1, "n", "GET", "/api/private-agent/v1/assignments?x=1&y=2", nil)
	without := SigningMessage(1, "n", "GET", "/api/private-agent/v1/assignments", nil)
	if !strings.Contains(withQuery, "\n/api/private-agent/v1/assignments?x=1&y=2\n") || withQuery == without || strings.Contains(without, "?") {
		t.Fatalf("with %q without %q", withQuery, without)
	}
	// The client signs the request target as it goes on the wire, so a query on the base URL is covered.
	f := newFakeObserve(t)
	key, _ := State{Dir: t.TempDir()}.LoadOrCreateKey()
	f.set(func() { f.publicKey = key.Public().(ed25519.PublicKey) })
	c := &Client{Base: f.server.URL + APIPath, HTTP: http.DefaultClient}
	c.SetIdentity(key, f.credential)
	if _, _, err := c.send(context.Background(), http.MethodGet, "/assignments?since=7&b=%2F", nil, true, nil); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.badSigs != 0 || f.signedPaths[len(f.signedPaths)-1] != "GET /api/private-agent/v1/assignments?since=7&b=%2F" {
		t.Fatalf("badSigs=%d signed=%v", f.badSigs, f.signedPaths)
	}
}

func TestLargeBatchesAreGzippedSignedOverTheCompressedBytesAndIdempotent(t *testing.T) {
	f := newFakeObserve(t)
	s := testSender(t, f, "")
	for i := 0; i < 50; i++ {
		s.Enqueue(resultAt(i, sendClock))
	}
	s.Flush(context.Background())
	f.mu.Lock()
	encodings, bad := append([]string(nil), f.postEncodings...), f.badSigs
	f.mu.Unlock()
	if len(encodings) != 1 || encodings[0] != "gzip" || bad != 0 || len(f.received()) != 50 {
		t.Fatalf("encodings=%v badSigs=%d received=%d", encodings, bad, len(f.received()))
	}
	// A retry of the same results (a lost answer) is counted as duplicates and changes nothing.
	for i := 0; i < 50; i++ {
		s.Enqueue(resultAt(i, sendClock))
	}
	s.Flush(context.Background())
	if len(f.received()) != 50 || s.Pending() != 0 {
		t.Fatalf("received=%d pending=%d", len(f.received()), s.Pending())
	}
}

func TestBatchesStayUnderTheBodyLimitAndShrinkOn413(t *testing.T) {
	f := newFakeObserve(t)
	s := testSender(t, f, "")
	big := strings.Repeat("x", 8000) // 8 KB of headers per result, like the largest diagnostics allow
	for i := 0; i < 500; i++ {
		r := resultAt(i, sendClock)
		r.ResponseHeaders = map[string]string{"X-Big": big}
		s.Enqueue(r)
	}
	s.Flush(context.Background())
	f.mu.Lock()
	over := 0
	for _, size := range f.postSizes {
		if size > 1<<20 {
			over++
		}
	}
	posts := len(f.postSizes)
	f.mu.Unlock()
	if over != 0 || posts < 4 || s.Pending() != 0 || len(f.received()) != 500 {
		t.Fatalf("over=%d posts=%d pending=%d received=%d", over, posts, s.Pending(), len(f.received()))
	}

	// A 413 on a batch of more than one result halves the batch; nothing is dropped.
	g := newFakeObserve(t)
	refusals := 0
	g.set(func() {
		g.resultsHook = func(req ResultsRequest) (int, string) {
			if len(req.Results) > 3 {
				refusals++
				return http.StatusRequestEntityTooLarge, ""
			}
			return 0, ""
		}
	})
	t2 := testSender(t, g, "")
	for i := 0; i < 20; i++ {
		t2.Enqueue(resultAt(i, sendClock))
	}
	t2.Flush(context.Background())
	if t2.Pending() != 0 || len(g.received()) != 20 || refusals == 0 {
		t.Fatalf("pending=%d received=%d refusals=%d", t2.Pending(), len(g.received()), refusals)
	}
}

func TestPlanLimitKeepsCheckingAndBuffering(t *testing.T) {
	site := target(t, func(w http.ResponseWriter, r *http.Request) {})
	f := newFakeObserve(t)
	f.set(func() { f.assignments["checks"] = []any{checkFor(site.URL, map[string]any{"interval_s": 3600})} })
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	a.PlanBackoff = time.Hour
	stop := runAgent(t, a)
	waitFor(t, "a check", func() bool { return a.Sched.Len() == 1 })
	f.set(func() {
		f.assignStatus, f.errorCode, f.assignments["version"] = http.StatusForbidden, "plan_limit", "v2"
	})
	time.Sleep(300 * time.Millisecond)
	if a.Sched.Len() != 1 {
		t.Fatal("plan_limit must not drop the assigned checks")
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

func TestRetryAfterFromObserveIsClampedToAnHour(t *testing.T) {
	f := newFakeObserve(t)
	f.set(func() {
		f.assignStatus, f.errorCode, f.retryAfter = http.StatusTooManyRequests, "rate_limited", "86400000"
	})
	key, _ := State{Dir: t.TempDir()}.LoadOrCreateKey()
	f.set(func() { f.publicKey = key.Public().(ed25519.PublicKey) })
	client := &Client{Base: f.server.URL + APIPath, HTTP: http.DefaultClient}
	client.SetIdentity(key, f.credential)
	_, err := client.Assignments(context.Background(), "")
	var api *APIError
	if !errors.As(err, &api) || api.RetryAfter != time.Hour {
		t.Fatalf("got %v (%+v)", err, api)
	}
}
