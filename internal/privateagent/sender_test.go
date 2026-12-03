package privateagent

import (
	"context"
	"crypto/ed25519"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

var sendClock = time.Now()

// testSender is a sender whose client is enrolled with the fake (key and credential registered).
func testSender(t *testing.T, f *fakeObserve, spool string) *Sender {
	t.Helper()
	key, err := State{Dir: t.TempDir()}.LoadOrCreateKey()
	if err != nil {
		t.Fatal(err)
	}
	f.set(func() { f.publicKey = key.Public().(ed25519.PublicKey) })
	s := &Sender{Log: log.New(io.Discard, "", 0), SpoolPath: spool}
	s.Now = func() time.Time { return sendClock }
	s.Client = &Client{Base: f.server.URL + APIPath, HTTP: http.DefaultClient, Now: s.Now}
	s.Client.SetIdentity(key, f.credential)
	return s
}

func resultAt(i int, at time.Time) Result {
	return Result{ID: "id" + strconv.Itoa(i), MonitorID: "m", Type: "http", CheckedAt: at.UTC().Format(time.RFC3339), Up: true}
}

func TestSenderPostsInBatchesOfFiveHundredOldestFirst(t *testing.T) {
	f := newFakeObserve(t)
	s := testSender(t, f, "")
	for i := 0; i < 1200; i++ {
		s.Enqueue(resultAt(i, sendClock))
	}
	s.Flush(context.Background())
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.batches) != 3 || len(f.batches[0].Results) != 500 || len(f.batches[2].Results) != 200 || f.batches[0].Results[0].ID != "id0" {
		t.Fatalf("%d batches", len(f.batches))
	}
	if s.Pending() != 0 || f.badSigs != 0 {
		t.Fatalf("pending=%d badSigs=%d", s.Pending(), f.badSigs)
	}
}

func TestSenderKeepsResultsOnOutageSpoolsThemAndReplaysAfterARestart(t *testing.T) {
	f := newFakeObserve(t)
	spool := filepath.Join(t.TempDir(), "spool.jsonl")
	f.set(func() {
		f.resultsHook = func(ResultsRequest) (int, string) { return http.StatusInternalServerError, "" }
	})

	s := testSender(t, f, spool)
	s.Enqueue(resultAt(1, sendClock))
	s.Enqueue(resultAt(2, sendClock))
	s.Flush(context.Background())
	if s.Pending() != 2 {
		t.Fatalf("pending %d", s.Pending())
	}
	if err := s.SaveSpool(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(spool); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("spool %v %v", info, err)
	}

	f.set(func() { f.resultsHook = nil })
	next := testSender(t, f, spool)
	if n, err := next.LoadSpool(); err != nil || n != 2 {
		t.Fatalf("loaded %d %v", n, err)
	}
	next.Flush(context.Background())
	got := f.received()
	if len(got) != 2 || got[0].ID != "id1" {
		t.Fatalf("replayed %+v", got)
	}
	f.mu.Lock()
	spooled := f.batches[0].Spooled
	f.mu.Unlock()
	if !spooled {
		t.Fatal("replayed batch must be flagged spooled")
	}
	if _, err := os.Stat(spool); !os.IsNotExist(err) {
		t.Fatalf("the spool must be removed once drained: %v", err)
	}
}

func TestSenderDropsResultsOlderThanADay(t *testing.T) {
	f := newFakeObserve(t)
	spool := filepath.Join(t.TempDir(), "spool.jsonl")
	s := testSender(t, f, spool)
	s.Enqueue(resultAt(1, sendClock.Add(-25*time.Hour)))
	s.Enqueue(resultAt(2, sendClock.Add(-time.Hour)))
	s.Flush(context.Background())
	if got := f.received(); len(got) != 1 || got[0].ID != "id2" {
		t.Fatalf("posted %+v", got)
	}

	if err := os.WriteFile(spool, []byte(`{"id":"old","checked_at":"2000-01-01T00:00:00Z"}`+"\n"+`not json`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, _ := testSender(t, f, spool).LoadSpool(); n != 0 {
		t.Fatalf("loaded %d stale or broken lines", n)
	}
}

func TestSenderHonoursRetryAfterAndStopsPosting(t *testing.T) {
	f := newFakeObserve(t)
	calls := 0
	f.set(func() {
		f.resultsHook = func(ResultsRequest) (int, string) { calls++; return http.StatusTooManyRequests, "120" }
	})
	s := testSender(t, f, "")
	s.Enqueue(resultAt(1, sendClock))
	s.Flush(context.Background())
	s.Flush(context.Background())
	if calls != 1 || s.Pending() != 1 {
		t.Fatalf("calls=%d pending=%d", calls, s.Pending())
	}
	sendClock = sendClock.Add(121 * time.Second)
	defer func() { sendClock = sendClock.Add(-121 * time.Second) }()
	f.set(func() { f.resultsHook = nil })
	s.Flush(context.Background())
	if s.Pending() != 0 {
		t.Fatal("results were not sent after the hold")
	}
}

func TestSenderDropsABatchObserveRejectsAsMalformed(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity} {
		f := newFakeObserve(t)
		f.set(func() { f.resultsHook = func(ResultsRequest) (int, string) { return status, "" } })
		s := testSender(t, f, "")
		s.Enqueue(resultAt(1, sendClock))
		s.Flush(context.Background())
		if s.Pending() != 0 {
			t.Fatalf("status %d: the batch should be dropped, not retried forever", status)
		}
	}
}

func TestSenderHoldsOnForbiddenAndUnauthorizedWithoutDropping(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusUnauthorized, http.StatusNotFound, http.StatusBadGateway} {
		f := newFakeObserve(t)
		f.set(func() { f.resultsHook = func(ResultsRequest) (int, string) { return status, "" } })
		s := testSender(t, f, "")
		s.Enqueue(resultAt(1, sendClock))
		s.Flush(context.Background())
		if s.Pending() != 1 {
			t.Fatalf("status %d: results must be kept", status)
		}
	}
}

func TestSenderCapsTheBuffer(t *testing.T) {
	s := &Sender{}
	s.buf.Max = 3
	s.init()
	for i := 0; i < 5; i++ {
		s.Enqueue(resultAt(i, sendClock))
	}
	if s.Pending() != 3 || s.buf.Items()[0].ID != "id2" {
		t.Fatalf("pending %d first %s", s.Pending(), s.buf.Items()[0].ID)
	}
}
