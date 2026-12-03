package privateagent

import (
	"hash/fnv"
	"sort"
	"sync"
	"time"

	"github.com/shaferllc/observe-agent/internal/httpcheck"
)

const (
	// MinInterval is the shortest the agent will check a monitor, whatever Observe asks: a guard for the targets.
	MinInterval = 10 * time.Second
	// DefaultInterval applies when an assignment carries no usable interval.
	DefaultInterval = 60 * time.Second
	// DefaultStartupSpread is how long a new assignment's first run may be put off, so a restart does not fire every
	// check in the same second.
	DefaultStartupSpread = 10 * time.Second
)

// Scheduler decides when each assigned check runs. Every check has a stable offset (a hash of its monitor id modulo
// its interval) and runs at the clock times that fall on it, so checks spread over the interval instead of bursting at
// :00, a restart does not move them and a slow run does not shift the ones after it.
type Scheduler struct {
	// StartupSpread bounds the first run of a check the scheduler has not seen before.
	StartupSpread time.Duration

	mu      sync.Mutex
	entries map[string]*entry
}

type entry struct {
	check    httpcheck.Check
	interval time.Duration
	offset   time.Duration
	next     time.Time
	running  bool
}

// NewScheduler is a scheduler with the default startup spread.
func NewScheduler() *Scheduler {
	return &Scheduler{StartupSpread: DefaultStartupSpread, entries: map[string]*entry{}}
}

func hashOf(id string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(id))
	return h.Sum32()
}

// IntervalOf is the interval a check runs at: the assignment's, never under MinInterval.
func IntervalOf(check httpcheck.Check) time.Duration {
	interval := time.Duration(check.IntervalSeconds) * time.Second
	if interval <= 0 {
		return DefaultInterval
	}
	if interval < MinInterval {
		return MinInterval
	}
	return interval
}

// Offset is the check's stable position inside its interval, in whole seconds.
func Offset(monitorID string, interval time.Duration) time.Duration {
	seconds := int64(interval / time.Second)
	if seconds <= 0 {
		return 0
	}
	return time.Duration(int64(hashOf(monitorID))%seconds) * time.Second
}

// NextSlot is the first clock time after `after` that falls on the check's offset: unix seconds congruent to the
// offset modulo the interval.
func NextSlot(after time.Time, interval, offset time.Duration) time.Time {
	iv := int64(interval / time.Second)
	off := int64(offset / time.Second)
	k := (after.Unix()-off)/iv + 1
	if after.Unix()-off < 0 {
		k = 0
	}
	slot := time.Unix(k*iv+off, 0).In(after.Location())
	for !slot.After(after) {
		slot = slot.Add(interval)
	}
	return slot
}

// Apply replaces the assignment set. A check that is already scheduled keeps its place (its content is refreshed);
// a new one is scheduled shortly; one that is gone stops.
func (s *Scheduler) Apply(checks []httpcheck.Check, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = map[string]*entry{}
	}
	seen := make(map[string]bool, len(checks))
	for _, check := range checks {
		if check.MonitorID == "" {
			continue
		}
		seen[check.MonitorID] = true
		interval := IntervalOf(check)
		e := s.entries[check.MonitorID]
		switch {
		case e == nil:
			spread := time.Duration(0)
			if s.StartupSpread > 0 {
				spread = time.Duration(int64(hashOf(check.MonitorID)) % int64(s.StartupSpread/time.Millisecond) * int64(time.Millisecond))
			}
			s.entries[check.MonitorID] = &entry{check: check, interval: interval, offset: Offset(check.MonitorID, interval), next: now.Add(spread)}
		case e.interval != interval:
			e.check, e.interval, e.offset = check, interval, Offset(check.MonitorID, interval)
			e.next = NextSlot(now, interval, e.offset)
		default:
			e.check = check
		}
	}
	for id := range s.entries {
		if !seen[id] {
			delete(s.entries, id)
		}
	}
}

// Drop removes the checks that match and says how many it removed.
func (s *Scheduler) Drop(match func(httpcheck.Check) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	dropped := 0
	for id, e := range s.entries {
		if match(e.check) {
			delete(s.entries, id)
			dropped++
		}
	}
	return dropped
}

// Clear drops every check (Observe said this agent may no longer run any).
func (s *Scheduler) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = map[string]*entry{}
}

// Due hands out up to limit checks that should run now, marking them running and scheduling their next slot. Call
// Done when one finishes.
func (s *Scheduler) Due(now time.Time, limit int) []httpcheck.Check {
	s.mu.Lock()
	defer s.mu.Unlock()
	var due []*entry
	for _, e := range s.entries {
		if !e.running && !e.next.After(now) {
			due = append(due, e)
		}
	}
	sort.Slice(due, func(i, j int) bool { return due[i].next.Before(due[j].next) })
	if limit >= 0 && len(due) > limit {
		due = due[:limit]
	}
	out := make([]httpcheck.Check, 0, len(due))
	for _, e := range due {
		e.running = true
		e.next = NextSlot(now, e.interval, e.offset)
		out = append(out, e.check)
	}
	return out
}

// Done marks a check finished. If it ran past its next slot it is not run again for the slot it missed.
func (s *Scheduler) Done(monitorID string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.entries[monitorID]; e != nil {
		e.running = false
		if !e.next.After(now) {
			e.next = NextSlot(now, e.interval, e.offset)
		}
	}
}

// RunNow makes the named checks due immediately ("Check now" in Observe) and says how many it found.
func (s *Scheduler) RunNow(monitorIDs []string, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := 0
	for _, id := range monitorIDs {
		if e := s.entries[id]; e != nil {
			found++
			if !e.running {
				e.next = now
			}
		}
	}
	return found
}

// Len is the number of scheduled checks.
func (s *Scheduler) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

// NextRun is when the earliest idle check is due, and false when there is none.
func (s *Scheduler) NextRun() (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var first time.Time
	found := false
	for _, e := range s.entries {
		if e.running {
			continue
		}
		if !found || e.next.Before(first) {
			first, found = e.next, true
		}
	}
	return first, found
}

// Check is the scheduled check for a monitor, if any.
func (s *Scheduler) Check(monitorID string) (httpcheck.Check, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.entries[monitorID]; e != nil {
		return e.check, true
	}
	return httpcheck.Check{}, false
}
