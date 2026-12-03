package privateagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shaferllc/observe-agent/internal/httpcheck"
	"github.com/shaferllc/observe-agent/internal/netcheck"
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

// lockedBuffer is a log destination the agent's goroutines can write to while the test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestEnrollTokenIsGoneFromDiskAndLogsOnceEnrolled(t *testing.T) {
	f := newFakeObserve(t)
	dir := t.TempDir()
	envFile := filepath.Join(t.TempDir(), "agent.env")
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(envFile, []byte("OBSERVE_ENROLL_TOKEN=obe_enroll_good\nOBSERVE_URL="+f.server.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte("obe_enroll_good\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, problems := LoadConfig(func(name string) string {
		return map[string]string{
			"OBSERVE_URL": f.server.URL, "OBSERVE_STATE_DIR": dir, "OBSERVE_ENV_FILE": envFile, "OBSERVE_ENROLL_TOKEN_FILE": tokenFile,
		}[name]
	})
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	if cfg.EnrollToken != "obe_enroll_good" {
		t.Fatalf("the token file was not read: %q", cfg.EnrollToken)
	}
	cfg.EnrollToken = "obe_enroll_good"
	logs := &lockedBuffer{}
	a, err := New(cfg, "9.9.9", log.New(logs, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	a.Sched.StartupSpread = 0
	a.PollEvery = 30 * time.Millisecond
	stop := runAgent(t, a)
	waitFor(t, "enrollment", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.assignCalls >= 1 })
	if err := stop(); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(tokenFile); !os.IsNotExist(err) {
		t.Fatalf("the token file must be deleted once enrolled: %v", err)
	}
	if left, _ := os.ReadFile(envFile); strings.Contains(string(left), "obe_enroll_") || !strings.Contains(string(left), "OBSERVE_URL=") {
		t.Fatalf("env file after enrolling: %q", left)
	}
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		data, _ := os.ReadFile(filepath.Join(dir, entry.Name()))
		if strings.Contains(string(data), "obe_enroll_") {
			t.Fatalf("%s holds the enroll token", entry.Name())
		}
	}
	if strings.Contains(logs.String(), "obe_enroll_") || strings.Contains(logs.String(), "oba_first") {
		t.Fatalf("a secret reached the logs:\n%s", logs.String())
	}
}

func TestSpentTokenAfterALostAnswerHintsAtResettingEnrollment(t *testing.T) {
	f := newFakeObserve(t)
	f.set(func() { f.enrollStatus, f.errorCode = http.StatusBadGateway, "bad_gateway" })
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	done := make(chan error, 1)
	go func() { done <- a.Run(context.Background()) }()
	waitFor(t, "an attempt", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return len(f.signedPaths) >= 1 })
	f.set(func() { f.enrollStatus, f.errorCode = http.StatusGone, "token_used" })
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "Reset enrollment") || !strings.Contains(err.Error(), "lost") {
			t.Fatalf("got %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("agent kept retrying")
	}
}

func TestACheckThatPanicsIsReportedAsFailedAndTheAgentCarriesOn(t *testing.T) {
	site := target(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	f := newFakeObserve(t)
	f.set(func() { f.assignments["checks"] = []any{checkFor(site.URL, nil)} })
	logs := &lockedBuffer{}
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	a.Log = log.New(logs, "", 0)
	a.Runner = nil // any use of the runner panics
	stop := runAgent(t, a)
	waitFor(t, "a failed result", func() bool { return len(f.received()) >= 1 })
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	got := f.received()[0]
	if got.Up || got.MonitorID != "mon-1" || got.ErrorMessage == nil || !strings.Contains(logs.String(), "crashed") {
		t.Fatalf("%+v\n%s", got, logs.String())
	}
}

func TestAnAssignmentAnswerOverTheReadCapIsAClearError(t *testing.T) {
	f := newFakeObserve(t)
	padding := strings.Repeat("x", maxResponseBytes+10)
	f.set(func() { f.assignments["note"] = padding })
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	logs := &lockedBuffer{}
	a.Log = log.New(logs, "", 0)
	stop := runAgent(t, a)
	waitFor(t, "the error in the log", func() bool { return strings.Contains(logs.String(), "larger than") })
	_ = stop()
	if !strings.Contains(logs.String(), "too many checks") {
		t.Fatalf("the log should say what to do:\n%.500s", logs.String())
	}
}

func TestConfirmJobRunsOnceAndAnswersWithItsToken(t *testing.T) {
	var hits, late atomic.Int32
	site := target(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) })
	stale := target(t, func(w http.ResponseWriter, r *http.Request) { late.Add(1) })
	f := newFakeObserve(t)
	f.set(func() {
		f.assignments["version"] = "v1"
		f.assignments["confirm_jobs"] = []any{
			map[string]any{"monitor_id": "mon-9", "token": "tok-1", "deadline": time.Now().Add(time.Minute).Unix(), "check": checkFor(site.URL, map[string]any{"monitor_id": "mon-9"})},
			map[string]any{"monitor_id": "mon-8", "token": "tok-2", "deadline": time.Now().Add(-time.Second).Unix(), "check": checkFor(stale.URL, map[string]any{"monitor_id": "mon-8"})},
		}
	})
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	stop := runAgent(t, a)
	waitFor(t, "the confirm answer", func() bool { return len(f.received()) >= 1 })
	time.Sleep(100 * time.Millisecond)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	got := f.received()
	if len(got) != 1 || got[0].MonitorID != "mon-9" || got[0].ConfirmToken != "tok-1" || !got[0].Up {
		t.Fatalf("results %+v", got)
	}
	if hits.Load() != 1 || late.Load() != 0 || a.Sched.Len() != 0 {
		t.Fatalf("hits=%d late=%d scheduled=%d: a confirm job runs once and isn't scheduled; one past its deadline is skipped", hits.Load(), late.Load(), a.Sched.Len())
	}
}

func TestConfirmJobsShareTheAgentsConcurrencyLimit(t *testing.T) {
	var inFlight, peak atomic.Int32
	release := make(chan struct{})
	site := target(t, func(w http.ResponseWriter, r *http.Request) {
		now := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			old := peak.Load()
			if now <= old || peak.CompareAndSwap(old, now) {
				break
			}
		}
		<-release
	})
	f := newFakeObserve(t)
	f.set(func() {
		f.assignments["version"] = "v1"
		jobs := []any{}
		for i := range 5 {
			id := fmt.Sprintf("mon-%d", i)
			jobs = append(jobs, map[string]any{"monitor_id": id, "token": "tok-" + id, "deadline": time.Now().Add(time.Minute).Unix(), "check": checkFor(site.URL, map[string]any{"monitor_id": id})})
		}
		f.assignments["confirm_jobs"] = jobs
	})
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	a.Concurrency = 2
	stop := runAgent(t, a)
	waitFor(t, "two confirm checks in flight", func() bool { return inFlight.Load() == 2 })
	time.Sleep(150 * time.Millisecond)
	if got := inFlight.Load(); got != 2 {
		t.Fatalf("%d confirm checks in flight with Concurrency 2", got)
	}
	close(release)
	waitFor(t, "all five answers", func() bool { return len(f.received()) >= 5 })
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if peak.Load() > 2 {
		t.Fatalf("peak %d checks in flight, want at most 2", peak.Load())
	}
}

func TestGroupFailoverChecksStopWhenTheLeaseLapsesButOwnChecksKeepRunning(t *testing.T) {
	site := target(t, func(w http.ResponseWriter, r *http.Request) {})
	f := newFakeObserve(t)
	f.set(func() {
		f.assignments["version"] = "v1"
		f.assignments["lease_seconds"] = 1
		f.assignments["checks"] = []any{
			checkFor(site.URL, map[string]any{"monitor_id": "own"}),
			checkFor(site.URL, map[string]any{"monitor_id": "grp", "group_failover": true}),
		}
	})
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	stop := runAgent(t, a)
	defer stop()
	waitFor(t, "both checks scheduled", func() bool { return a.Sched.Len() == 2 })
	f.set(func() {
		f.assignStatus = http.StatusServiceUnavailable
		f.errorCode = "unavailable"
		f.retryAfter = "1"
	})
	waitFor(t, "the group check to be handed back", func() bool {
		_, own := a.Sched.Check("own")
		_, grp := a.Sched.Check("grp")
		return own && !grp
	})
}

// noICMP is a ping runner on a host that allows no ICMP sockets.
func noICMP() *netcheck.Runner {
	return &netcheck.Runner{
		Policy:     allowEverything{},
		ListenICMP: func(string, string) (netcheck.ICMPConn, error) { return nil, syscall.EPERM },
	}
}

type allowEverything struct{}

func (allowEverything) CheckHost(context.Context, string) error { return nil }
func (allowEverything) CheckAddr(string, netip.Addr) error      { return nil }

func TestAgentRunsATCPCheckAndReportsItWithoutHTTPFields(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	f := newFakeObserve(t)
	f.set(func() {
		f.assignments["checks"] = []any{map[string]any{"monitor_id": "tcp-1", "type": "tcp", "interval_s": 3600, "timeout_s": 5, "host": "127.0.0.1", "port": listener.Addr().(*net.TCPAddr).Port}}
	})
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	a.Net.Policy = allowEverything{}
	stop := runAgent(t, a)
	waitFor(t, "a result", func() bool { return len(f.received()) >= 1 })
	_ = stop()
	got := f.received()[0]
	if !got.Up || got.Type != "tcp" || got.ResponseCode != nil || got.TTFBMs != nil || got.ErrorState != "" {
		t.Fatalf("result %+v", got)
	}
}

func TestAPingWithoutICMPIsReportedAsUnavailableAndNotConfirmed(t *testing.T) {
	var attempts atomic.Int32
	pinger := noICMP()
	listen := pinger.ListenICMP
	pinger.ListenICMP = func(n, addr string) (netcheck.ICMPConn, error) { attempts.Add(1); return listen(n, addr) }
	f := newFakeObserve(t)
	f.set(func() {
		f.assignments["confirm"] = map[string]any{"enabled": true, "delay_ms": 10}
		f.assignments["checks"] = []any{map[string]any{"monitor_id": "ping-1", "type": "ping", "interval_s": 3600, "timeout_s": 5, "host": "10.0.0.9", "count": 3}}
	})
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	a.Net = pinger
	stop := runAgent(t, a)
	waitFor(t, "a result", func() bool { return len(f.received()) >= 1 })
	_ = stop()
	got := f.received()[0]
	if got.Up || got.ErrorState != "icmp_unavailable" {
		t.Fatalf("result %+v", got)
	}
	if attempts.Load() != 2 {
		t.Fatalf("%d socket attempts: the unavailable state must not be confirmed with a second run", attempts.Load())
	}
}

func TestNetworkChecksAreSkippedWhenTheAgentHasNoNetworkRunner(t *testing.T) {
	f := newFakeObserve(t)
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	a.Net = nil
	kept := a.runnable([]httpcheck.Check{{MonitorID: "a", Type: "tcp"}, {MonitorID: "b", Type: "http"}})
	if len(kept) != 1 || kept[0].MonitorID != "b" {
		t.Fatalf("kept %+v", kept)
	}
}

func TestATCPConfirmJobRunsWithTheNetworkRunner(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	f := newFakeObserve(t)
	f.set(func() {
		f.assignments["version"] = "v1"
		f.assignments["confirm_jobs"] = []any{map[string]any{
			"monitor_id": "tcp-9", "token": "tok-tcp", "deadline": time.Now().Add(time.Minute).Unix(),
			"check": map[string]any{"monitor_id": "tcp-9", "type": "tcp", "interval_s": 3600, "timeout_s": 5, "host": "127.0.0.1", "port": listener.Addr().(*net.TCPAddr).Port},
		}}
	})
	a := testAgent(t, f, t.TempDir(), "obe_enroll_good")
	a.Net.Policy = allowEverything{}
	stop := runAgent(t, a)
	waitFor(t, "the confirm answer", func() bool { return len(f.received()) >= 1 })
	_ = stop()
	got := f.received()[0]
	if !got.Up || got.Type != "tcp" || got.ConfirmToken != "tok-tcp" || got.ResponseCode != nil {
		t.Fatalf("result %+v", got)
	}
}
