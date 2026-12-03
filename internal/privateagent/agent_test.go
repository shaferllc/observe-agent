package privateagent

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testAgent is an agent wired to the fake, with every interval shortened.
func testAgent(t *testing.T, f *fakeObserve, dir string, token string) *Agent {
	t.Helper()
	cfg, problems := LoadConfig(func(name string) string {
		return map[string]string{"OBSERVE_URL": f.server.URL, "OBSERVE_STATE_DIR": dir, "OBSERVE_ENROLL_TOKEN": token}[name]
	})
	if len(problems) > 0 {
		t.Fatalf("config: %v", problems)
	}
	a, err := New(cfg, "9.9.9", log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	a.Sched.StartupSpread = 0
	a.Sender.Interval = 20 * time.Millisecond
	a.TickEvery = 10 * time.Millisecond
	a.PollEvery = 30 * time.Millisecond
	return a
}

func runAgent(t *testing.T, a *Agent) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	return func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("agent did not stop")
			return nil
		}
	}
}

func checkFor(url string, extra map[string]any) map[string]any {
	c := map[string]any{"monitor_id": "mon-1", "type": "http", "interval_s": 3600, "timeout_s": 5, "url": url, "expected_codes": "200"}
	for k, v := range extra {
		c[k] = v
	}
	return c
}

func target(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(handler)
	t.Cleanup(s.Close)
	return s
}

func TestAgentEnrollsRunsChecksAndPostsSignedResults(t *testing.T) {
	site := target(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("hello")) })
	f := newFakeObserve(t)
	f.set(func() { f.assignments["checks"] = []any{checkFor(site.URL, nil)} })
	dir := t.TempDir()

	stop := runAgent(t, testAgent(t, f, dir, "obe_enroll_good"))
	waitFor(t, "a result", func() bool { return len(f.received()) >= 1 })
	if err := stop(); err != nil {
		t.Fatal(err)
	}

	got := f.received()[0]
	if got.MonitorID != "mon-1" || !got.Up || got.Type != "http" || got.ResponseCode == nil || *got.ResponseCode != 200 {
		t.Fatalf("unexpected result %+v", got)
	}
	if len(got.ID) != 26 {
		t.Fatalf("result id %q is not a ULID", got.ID)
	}
	if f.badSigs != 0 || f.enrolls != 1 {
		t.Fatalf("badSigs=%d enrolls=%d", f.badSigs, f.enrolls)
	}
	f.mu.Lock()
	batch := f.batches[0]
	f.mu.Unlock()
	if batch.Agent.Version != "9.9.9" || batch.Spooled {
		t.Fatalf("agent info %+v spooled=%v", batch.Agent, batch.Spooled)
	}
	for _, name := range []string{"credential", "ed25519.key"} {
		info, err := os.Stat(dir + "/" + name)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, info, err)
		}
	}
}

func TestAgentReusesItsCredentialAfterARestart(t *testing.T) {
	f := newFakeObserve(t)
	dir := t.TempDir()

	stop := runAgent(t, testAgent(t, f, dir, "obe_enroll_good"))
	waitFor(t, "first polls", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.assignCalls >= 2 })
	_ = stop()

	f.set(func() { f.enrollToken = "spent" })
	stop = runAgent(t, testAgent(t, f, dir, ""))
	before := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.assignCalls }()
	waitFor(t, "polls after restart", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.assignCalls > before })
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if f.enrolls != 1 {
		t.Fatalf("enrolled %d times", f.enrolls)
	}
}

func TestAgentSendsTheVersionAsIfNoneMatch(t *testing.T) {
	f := newFakeObserve(t)
	stop := runAgent(t, testAgent(t, f, t.TempDir(), "obe_enroll_good"))
	defer stop()
	waitFor(t, "a conditional poll", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.lastETag == `"v1"` })
}

func TestAgentExitsWhenTheCredentialIsRevoked(t *testing.T) {
	f := newFakeObserve(t)
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	done := make(chan error, 1)
	go func() { done <- a.Run(context.Background()) }()
	waitFor(t, "enrollment", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.assignCalls >= 1 })
	f.set(func() { f.credential = "oba_revoked" })
	select {
	case err := <-done:
		if !errors.Is(err, ErrRevoked) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("agent kept running")
	}
}

func TestEnrollmentRefusalIsFatal(t *testing.T) {
	f := newFakeObserve(t)
	a := testAgent(t, f, t.TempDir(), "obe_enroll_spent")
	err := a.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "invalid_token") {
		t.Fatalf("got %v", err)
	}
}

func TestNotEnrolledWithoutATokenIsAnError(t *testing.T) {
	f := newFakeObserve(t)
	err := testAgent(t, f, t.TempDir(), "").Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "OBSERVE_ENROLL_TOKEN") {
		t.Fatalf("got %v", err)
	}
}

func TestPlanRefusalPausesChecksButKeepsTheCredential(t *testing.T) {
	var hits atomic.Int32
	site := target(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) })
	f := newFakeObserve(t)
	f.set(func() { f.assignments["checks"] = []any{checkFor(site.URL, map[string]any{"interval_s": 10})} })
	dir := t.TempDir()
	a := testAgent(t, f, dir, "obe_enroll_good")
	a.PlanBackoff = time.Hour
	stop := runAgent(t, a)
	waitFor(t, "a check", func() bool { return hits.Load() >= 1 })

	f.set(func() {
		f.assignStatus = http.StatusForbidden
		f.errorCode = "suspended"
		f.assignments["version"] = "v2"
	})
	waitFor(t, "the scheduler to empty", func() bool { return a.Sched.Len() == 0 })
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if cred, err := a.State.LoadCredential(); err != nil || cred == nil {
		t.Fatalf("credential lost: %v %v", cred, err)
	}
}

func TestFailedCheckIsConfirmedOnceBeforeItIsReported(t *testing.T) {
	var hits atomic.Int32
	site := target(t, func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	f := newFakeObserve(t)
	f.set(func() {
		f.assignments["confirm"] = map[string]any{"enabled": true, "delay_ms": 20}
		f.assignments["checks"] = []any{checkFor(site.URL, nil)}
	})
	stop := runAgent(t, testAgent(t, f, t.TempDir(), "obe_enroll_good"))
	waitFor(t, "a result", func() bool { return len(f.received()) >= 1 })
	_ = stop()
	if got := f.received()[0]; !got.Up || hits.Load() != 2 {
		t.Fatalf("up=%v hits=%d: the blip should have been absorbed", got.Up, hits.Load())
	}
}

func TestConfirmationIsSkippedForRefusedTargetsAndWhenOptedOut(t *testing.T) {
	var hits atomic.Int32
	site := target(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(500) })
	f := newFakeObserve(t)
	f.set(func() {
		f.assignments["confirm"] = map[string]any{"enabled": true, "delay_ms": 10}
		f.assignments["checks"] = []any{checkFor(site.URL, map[string]any{"confirm_on_failure": false})}
	})
	stop := runAgent(t, testAgent(t, f, t.TempDir(), "obe_enroll_good"))
	waitFor(t, "a result", func() bool { return len(f.received()) >= 1 })
	_ = stop()
	if got := f.received()[0]; got.Up || hits.Load() != 1 {
		t.Fatalf("up=%v hits=%d", got.Up, hits.Load())
	}
}

func TestRunNowRunsACheckAheadOfItsSlot(t *testing.T) {
	var hits atomic.Int32
	site := target(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) })
	f := newFakeObserve(t)
	f.set(func() { f.assignments["checks"] = []any{checkFor(site.URL, nil)} })
	stop := runAgent(t, testAgent(t, f, t.TempDir(), "obe_enroll_good"))
	defer stop()
	waitFor(t, "the first run", func() bool { return hits.Load() == 1 })
	time.Sleep(150 * time.Millisecond)
	if hits.Load() != 1 {
		t.Fatalf("an hourly check ran %d times", hits.Load())
	}
	f.set(func() { f.assignments["version"] = "v2"; f.assignments["run_now"] = []string{"mon-1"} })
	waitFor(t, "the run-now check", func() bool { return hits.Load() == 2 })
}

func TestCredentialIsRotatedWhenObserveAsks(t *testing.T) {
	f := newFakeObserve(t)
	f.set(func() { f.assignments["rotate"] = true })
	dir := t.TempDir()
	a := testAgent(t, f, dir, "obe_enroll_good")
	stop := runAgent(t, a)
	waitFor(t, "a rotation", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.rotates >= 1 })
	f.set(func() { f.assignments["rotate"] = false; f.assignments["version"] = "v2" })
	before := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.assignCalls }()
	waitFor(t, "a poll with the new credential", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.assignCalls > before+1 })
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	cred, err := a.State.LoadCredential()
	if err != nil || cred.Credential != "oba_second" {
		t.Fatalf("stored credential %+v %v", cred, err)
	}
}

func TestResultsAreKeptAndReplayedWhileObserveIsDown(t *testing.T) {
	refused := 0
	site := target(t, func(w http.ResponseWriter, r *http.Request) {})
	f := newFakeObserve(t)
	f.set(func() {
		f.assignments["checks"] = []any{checkFor(site.URL, map[string]any{"interval_s": 10})}
		f.resultsHook = func(ResultsRequest) (int, string) { refused++; return http.StatusServiceUnavailable, "1" }
	})
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	stop := runAgent(t, a)
	waitFor(t, "a refused post", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return refused >= 1 })
	if len(f.received()) != 0 {
		t.Fatal("results were accepted during the outage")
	}
	f.set(func() { f.resultsHook = nil })
	waitFor(t, "the backlog to drain", func() bool { return len(f.received()) >= 1 })
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.batches[0].Spooled {
		t.Fatal("a replayed batch must say it is spooled")
	}
}

func TestLeaseOnlyPausesChecksWhenStrict(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a := &Agent{Now: func() time.Time { return now }}
	a.mu.Lock()
	a.renewLease(60, false)
	a.mu.Unlock()
	if a.leaseExpired(now.Add(time.Hour)) {
		t.Fatal("a non-strict lease must not stop the checks: results are buffered instead")
	}
	a.mu.Lock()
	a.renewLease(60, true)
	a.mu.Unlock()
	if a.leaseExpired(now.Add(30*time.Second)) || !a.leaseExpired(now.Add(2*time.Minute)) {
		t.Fatal("a strict lease runs out after lease_seconds")
	}
}

func TestOnceRunsOneAssignedCheckWithoutPosting(t *testing.T) {
	site := target(t, func(w http.ResponseWriter, r *http.Request) {})
	f := newFakeObserve(t)
	f.set(func() { f.assignments["checks"] = []any{checkFor(site.URL, nil)} })
	dir := t.TempDir()
	a := testAgent(t, f, dir, "obe_enroll_good")

	if err := a.Once(context.Background(), "mon-1", io.Discard); err == nil {
		t.Fatal("once before enrollment must say so")
	}

	stop := runAgent(t, a)
	waitFor(t, "a first result", func() bool { return len(f.received()) >= 1 })
	_ = stop()
	posted := len(f.received())

	var out strings.Builder
	again := testAgent(t, f, dir, "")
	if err := again.Once(context.Background(), "mon-1", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"monitor_id": "mon-1"`) || !strings.Contains(out.String(), `"up": true`) {
		t.Fatalf("output %s", out.String())
	}
	if len(f.received()) != posted {
		t.Fatal("-once must not post")
	}
	if err := again.Once(context.Background(), "nope", io.Discard); err == nil {
		t.Fatal("an unassigned monitor must be an error")
	}
}

func TestCheckConfigReportsWhatIsWrong(t *testing.T) {
	f := newFakeObserve(t)
	cfg := Config{URL: f.server.URL, StateDir: t.TempDir(), BlockMetadata: true}
	api, _ := NewAPIClient(cfg)

	var out strings.Builder
	err := CheckConfig(context.Background(), cfg, api, &out)
	if err == nil || !strings.Contains(out.String(), "FAIL state directory") || !strings.Contains(out.String(), "reached ") {
		t.Fatalf("err=%v\n%s", err, out.String())
	}

	cfg.EnrollToken = "obe_enroll_good"
	out.Reset()
	if err := CheckConfig(context.Background(), cfg, api, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
}
