package privateagent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/shaferllc/observe-agent/internal/transport"
)

const (
	// BatchSize is the most results one post carries.
	BatchSize = 500
	// FlushEvery is how long a result waits for company before it is posted.
	FlushEvery = 10 * time.Second
	// MaxBufferAge is how long unsent results are kept: a day, like the metrics agent. Observe refuses older ones.
	MaxBufferAge = 24 * time.Hour
	// MaxBodyBytes keeps a batch's JSON under Observe's 1 MB limit (after decompression) with room to spare.
	MaxBodyBytes = 900_000
	// MaxBuffered bounds memory when Observe stays away: the oldest results go first.
	MaxBuffered = 200_000
	// MaxBufferedBytes bounds it by size as well: a result with headers and a body snippet is a few KB, so a count
	// alone could hold gigabytes.
	MaxBufferedBytes = 64 << 20

	planBackoff = 15 * time.Minute
)

// Sender batches results, posts them signed and keeps what could not be posted: in memory, and on disk in the
// state directory so a restart does not lose a day of history.
type Sender struct {
	Client    *Client
	Info      AgentInfo
	Log       *log.Logger
	SpoolPath string
	Now       func() time.Time
	// OnRevoked is called when Observe says the credential is revoked or unknown. The batch is kept.
	OnRevoked func(error)
	// Interval is how often the buffer is flushed (FlushEvery unless a test shortens it).
	Interval time.Duration

	mu         sync.Mutex
	buf        transport.Buffer[Result]
	throttle   transport.Throttle
	replaying  bool
	lastSpool  time.Time
	spoolDirty bool
	// persisted is how many of the oldest buffered results are already in the spool file, and spoolLines how many
	// lines the file has (it also still holds results sent since): a save appends what is new instead of
	// rewriting everything, and compacts once the file is mostly results that have been sent.
	persisted  int
	spoolLines int
	failing    bool
	maxBatch   int // 0 = BatchSize; halved when Observe answers 413
	wake       chan struct{}
}

func (s *Sender) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Sender) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log.Printf(format, args...)
	}
}

func (s *Sender) init() {
	if s.wake == nil {
		s.wake = make(chan struct{}, 1)
	}
	if s.buf.Max == 0 {
		s.buf.Max = MaxBuffered
	}
	if s.buf.MaxBytes == 0 {
		s.buf.MaxBytes = MaxBufferedBytes
		s.buf.Size = resultWeight
	}
}

// resultWeight is roughly what a result costs in memory: its text plus a fixed overhead for the struct and maps.
func resultWeight(r Result) int {
	n := 512 + len(r.ID) + len(r.MonitorID) + len(r.Type) + len(r.CheckedAt)
	for _, text := range []*string{r.ErrorMessage, r.FailureReason, r.ResponseBodySnippet} {
		if text != nil {
			n += len(*text)
		}
	}
	for name, value := range r.ResponseHeaders {
		n += len(name) + len(value) + 64
	}
	return n
}

// dropped records that n results left the front of the buffer, some of which may be in the spool file.
func (s *Sender) dropped(n int) {
	if n > s.persisted {
		n = s.persisted
	}
	s.persisted -= n
}

// Enqueue adds a result to the next batch.
func (s *Sender) Enqueue(r Result) {
	s.mu.Lock()
	s.init()
	before := s.buf.Len()
	s.buf.Push(r)
	s.dropped(before + 1 - s.buf.Len()) // the oldest results fall out when the buffer is full
	full := s.buf.Len() >= BatchSize
	s.mu.Unlock()
	if full {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
}

// Pending is the number of results waiting to be posted.
func (s *Sender) Pending() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Len()
}

// LoadSpool reads back results a previous run could not post and marks the next posts as replays.
func (s *Sender) LoadSpool() (int, error) {
	if s.SpoolPath == "" {
		return 0, nil
	}
	f, err := os.Open(s.SpoolPath)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	oldest := s.now().Add(-MaxBufferAge)
	loaded := 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	lines := 0
	for scanner.Scan() {
		lines++
		var r Result
		if json.Unmarshal(scanner.Bytes(), &r) != nil || r.ID == "" || tooOld(r, oldest) {
			continue
		}
		before := s.buf.Len()
		s.buf.Push(r)
		s.dropped(before + 1 - s.buf.Len())
		s.persisted++
		loaded++
	}
	s.spoolLines = lines
	s.spoolDirty = lines > 0
	if loaded > 0 {
		s.replaying = true
	}
	return loaded, scanner.Err()
}

func tooOld(r Result, oldest time.Time) bool {
	at, err := time.Parse(time.RFC3339, r.CheckedAt)
	return err == nil && at.Before(oldest)
}

// SaveSpool writes the unsent results to disk, or removes the file when there are none.
func (s *Sender) SaveSpool() error {
	if s.SpoolPath == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The final save (at shutdown) leaves exactly the unsent results, so a restart does not replay sent ones.
	if n := s.buf.Len(); n > 0 && s.spoolLines != n {
		s.lastSpool = s.now()
		return s.rewriteSpool(s.buf.Items())
	}
	return s.saveSpoolLocked()
}

// saveSpoolLocked brings the spool file up to date with the buffer. It appends the results the file does not have
// yet, and rewrites the file (streaming, never holding it in memory) only when most of its lines are results that
// have been sent since.
func (s *Sender) saveSpoolLocked() error {
	s.lastSpool = s.now()
	if s.buf.Len() == 0 {
		s.spoolDirty, s.persisted, s.spoolLines = false, 0, 0
		if err := os.Remove(s.SpoolPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	items := s.buf.Items()
	if s.spoolLines > 2*len(items)+1000 || s.persisted > len(items) {
		return s.rewriteSpool(items)
	}
	fresh := items[s.persisted:]
	if len(fresh) == 0 {
		return nil
	}
	f, err := os.OpenFile(s.SpoolPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	out := bufio.NewWriterSize(f, 64<<10)
	// A crash in the middle of an append leaves a line without its newline: start on a fresh line.
	if info, err := f.Stat(); err == nil && info.Size() > 0 && !endsWithNewline(s.SpoolPath) {
		_ = out.WriteByte('\n')
	}
	enc := json.NewEncoder(out)
	for _, r := range fresh {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	if err := out.Flush(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	s.spoolLines += len(fresh)
	s.persisted = len(items)
	s.spoolDirty = true
	return nil
}

func endsWithNewline(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return true
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return true
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, info.Size()-1); err != nil {
		return true
	}
	return last[0] == '\n'
}

// rewriteSpool replaces the file with exactly the buffered results, written through a temporary file one result at a
// time.
func (s *Sender) rewriteSpool(items []Result) error {
	err := writeFileStream(s.SpoolPath, 0o600, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		for _, r := range items {
			if err := enc.Encode(r); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.spoolLines, s.persisted, s.spoolDirty = len(items), len(items), true
	return nil
}

// Run flushes on a timer (and when a batch fills) until ctx ends.
func (s *Sender) Run(ctx context.Context) {
	s.mu.Lock()
	s.init()
	s.mu.Unlock()
	interval := s.Interval
	if interval <= 0 {
		interval = FlushEvery
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.wake:
		}
		s.Flush(ctx)
	}
}

// Flush posts everything pending, a batch at a time, until the buffer is empty or Observe pushes back. It is what
// replays a backlog after an outage.
func (s *Sender) Flush(ctx context.Context) {
	for ctx.Err() == nil {
		batch, spooled, ok := s.nextBatch()
		if !ok {
			return
		}
		_, err := s.Client.PostResults(ctx, ResultsRequest{Agent: s.Info, Spooled: spooled, Results: batch})
		if !s.settle(len(batch), err) {
			return
		}
	}
}

// nextBatch is the oldest pending results, unless nothing is pending or Observe asked us to wait.
func (s *Sender) nextBatch() (batch []Result, spooled, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	oldest := now.Add(-MaxBufferAge)
	for s.buf.Len() > 0 && tooOld(s.buf.Items()[0], oldest) {
		s.buf.Drop(1)
		s.dropped(1)
	}
	if s.buf.Len() == 0 || s.throttle.Blocked(now) {
		return nil, false, false
	}
	limit := BatchSize
	if s.maxBatch > 0 && s.maxBatch < limit {
		limit = s.maxBatch
	}
	n, size := 0, 0
	for _, r := range s.buf.Items() {
		if n >= limit {
			break
		}
		encoded, _ := json.Marshal(r)
		if n > 0 && size+len(encoded)+1 > MaxBodyBytes {
			break
		}
		size += len(encoded) + 1
		n++
	}
	return append([]Result(nil), s.buf.Items()[:n]...), s.replaying, true
}

// settle records how a post went and reports whether to carry on with the next batch.
func (s *Sender) settle(sent int, err error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if err == nil {
		s.buf.Drop(sent)
		s.dropped(sent)
		if s.maxBatch > 0 {
			if s.maxBatch *= 2; s.maxBatch >= BatchSize {
				s.maxBatch = 0
			}
		}
		if s.failing {
			s.failing = false
			s.logf("results are reaching Observe again (%d still to send)", s.buf.Len())
		}
		if s.buf.Len() == 0 {
			s.replaying = false
			if s.spoolDirty {
				_ = s.saveSpoolLocked()
			}
		}
		return true
	}

	var api *APIError
	hold := 30 * time.Second
	drop := false
	reason := err.Error()
	if errors.As(err, &api) {
		switch {
		case api.Status == http.StatusTooManyRequests || api.Status == http.StatusServiceUnavailable:
			hold = orDefault(api.RetryAfter, transport.DefaultRetryAfter)
		case api.Status == http.StatusUnauthorized:
			switch api.Code {
			case "unauthorized":
				if s.OnRevoked != nil {
					s.OnRevoked(err)
				}
				hold = 5 * time.Minute
			case "timestamp":
				hold = 60 * time.Second
				reason += " (this machine's clock is off by more than five minutes: sync it)"
			case "replay":
				hold = 5 * time.Second
			default:
				hold = 5 * time.Minute
				reason += " (Observe cannot verify the agent's signature: Reset enrollment may be needed)"
			}
		case api.Status == http.StatusForbidden:
			hold = planBackoff
		case api.Status == http.StatusNotFound:
			hold = orDefault(api.RetryAfter, transport.DefaultRetryAfter) // the feature is off on the server for now
		case api.Status == http.StatusRequestEntityTooLarge && sent > 1:
			// Too large: send smaller batches. Nothing is lost and nothing needs to wait.
			s.maxBatch = sent / 2
			s.logf("Observe found a batch of %d results too large; sending %d at a time", sent, s.maxBatch)
			return true
		case api.Status == http.StatusBadRequest || api.Status == http.StatusRequestEntityTooLarge || api.Status == http.StatusUnprocessableEntity:
			drop = true // a malformed batch (a client bug) or one result that is itself too large: resending changes nothing
		case api.Status >= 500:
			hold = orDefault(api.RetryAfter, 30*time.Second)
		default:
			hold = 5 * time.Minute // a 404 while Observe deploys, for one
		}
	}
	if drop {
		s.buf.Drop(sent)
		s.dropped(sent)
		s.logf("Observe refused a batch of %d results and it was dropped: %s", sent, reason)
		return true
	}
	s.throttle.Hold(now, hold)
	s.replaying = true
	if !s.failing {
		s.failing = true
		s.logf("could not post results, keeping %d and retrying: %s", s.buf.Len(), reason)
	}
	if s.SpoolPath != "" && (s.lastSpool.IsZero() || now.Sub(s.lastSpool) >= 30*time.Second) {
		if err := s.saveSpoolLocked(); err != nil {
			s.logf("could not write the result spool: %v", err)
		}
	}
	return false
}

func orDefault(d, fallback time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return fallback
}
