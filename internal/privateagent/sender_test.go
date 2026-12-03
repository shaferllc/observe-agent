package privateagent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

func TestSenderBufferIsBoundedByBytesAsWellAsCount(t *testing.T) {
	s := &Sender{}
	s.init()
	big := strings.Repeat("x", 1<<20)
	for i := 0; i < 200; i++ {
		r := resultAt(i, sendClock)
		r.ResponseBodySnippet = &big
		s.Enqueue(r)
	}
	if got := s.Pending(); got >= 100 || got < 1 {
		t.Fatalf("200 results of 1 MB were kept: %d (64 MB cap)", got)
	}
	items := s.buf.Items()
	if items[len(items)-1].ID != "id199" {
		t.Fatalf("the newest result must be kept, got %s", items[len(items)-1].ID)
	}
	if s.buf.Bytes() > MaxBufferedBytes+resultWeight(items[0]) {
		t.Fatalf("buffer holds %d bytes", s.buf.Bytes())
	}
}

func spoolIDs(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var r Result
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("bad spool line %q: %v", line, err)
		}
		ids = append(ids, r.ID)
	}
	return ids
}

func TestSenderSpoolAppendsNewResultsAndShutdownLeavesOnlyUnsentOnes(t *testing.T) {
	f := newFakeObserve(t)
	spool := filepath.Join(t.TempDir(), "spool.jsonl")
	posts := 0
	f.set(func() {
		f.resultsHook = func(ResultsRequest) (int, string) {
			posts++
			if posts == 1 {
				return 0, "" // the first batch of two goes through
			}
			return http.StatusInternalServerError, ""
		}
	})
	s := testSender(t, f, spool)
	s.Enqueue(resultAt(1, sendClock))
	s.Enqueue(resultAt(2, sendClock))
	s.mu.Lock()
	if err := s.saveSpoolLocked(); err != nil {
		t.Fatal(err)
	}
	s.mu.Unlock()
	before, _ := os.Stat(spool)

	s.Enqueue(resultAt(3, sendClock))
	s.mu.Lock()
	_ = s.saveSpoolLocked()
	s.mu.Unlock()
	after, _ := os.Stat(spool)
	if got := spoolIDs(t, spool); strings.Join(got, ",") != "id1,id2,id3" || after.Size() <= before.Size() {
		t.Fatalf("spool %v", got)
	}
	// Nothing new: nothing is written.
	s.mu.Lock()
	_ = s.saveSpoolLocked()
	s.mu.Unlock()
	if again, _ := os.Stat(spool); again.Size() != after.Size() {
		t.Fatal("an unchanged buffer must not grow the spool")
	}

	// Two are sent (the third post fails); the file still lists them until the final save drops them.
	s.maxBatch = 2
	s.Flush(context.Background())
	if s.Pending() != 1 {
		t.Fatalf("pending %d", s.Pending())
	}
	if err := s.SaveSpool(); err != nil {
		t.Fatal(err)
	}
	if got := spoolIDs(t, spool); strings.Join(got, ",") != "id3" {
		t.Fatalf("after the shutdown save the spool holds %v", got)
	}
}

func TestSenderSpoolIsCompactedWhenMostOfItHasBeenSent(t *testing.T) {
	f := newFakeObserve(t)
	spool := filepath.Join(t.TempDir(), "spool.jsonl")
	s := testSender(t, f, spool)
	for i := 0; i < 1500; i++ {
		s.Enqueue(resultAt(i, sendClock))
	}
	s.mu.Lock()
	_ = s.saveSpoolLocked()
	s.mu.Unlock()
	s.Flush(context.Background()) // sends everything but leaves the file as it was
	s.Enqueue(resultAt(5000, sendClock))
	s.mu.Lock()
	err := s.saveSpoolLocked()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if got := spoolIDs(t, spool); len(got) != 1 || got[0] != "id5000" {
		t.Fatalf("a mostly-sent spool must be rewritten, got %d lines", len(got))
	}
}
