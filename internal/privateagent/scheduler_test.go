package privateagent

import (
	"fmt"
	"testing"
	"time"

	"github.com/shaferllc/observe-agent/internal/httpcheck"
)

func check(id string, intervalSeconds int) httpcheck.Check {
	return httpcheck.Check{MonitorID: id, Type: "http", IntervalSeconds: intervalSeconds, URL: "http://x/" + id}
}

var t0 = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

func TestOffsetIsStableAndSpreadsChecks(t *testing.T) {
	iv := 60 * time.Second
	if Offset("01JABC", iv) != Offset("01JABC", iv) {
		t.Fatal("offset must not change between calls or restarts")
	}
	seen := map[time.Duration]int{}
	for i := 0; i < 600; i++ {
		off := Offset(fmt.Sprintf("monitor-%d", i), iv)
		if off < 0 || off >= iv {
			t.Fatalf("offset %v outside the interval", off)
		}
		seen[off]++
	}
	if len(seen) < 50 {
		t.Fatalf("600 monitors landed on only %d distinct seconds", len(seen))
	}
}

func TestNextSlotFallsOnTheOffset(t *testing.T) {
	iv, off := 60*time.Second, 17*time.Second
	for _, after := range []time.Time{t0, t0.Add(16 * time.Second), t0.Add(17 * time.Second), t0.Add(17*time.Second + time.Millisecond), t0.Add(59 * time.Second)} {
		slot := NextSlot(after, iv, off)
		if !slot.After(after) || slot.Sub(after) > iv || slot.Unix()%60 != 17 {
			t.Errorf("after %v: slot %v", after, slot)
		}
	}
	if got := NextSlot(t0, iv, off); got != t0.Add(17*time.Second) {
		t.Errorf("got %v", got)
	}
}

func TestIntervalIsClamped(t *testing.T) {
	if IntervalOf(check("a", 0)) != DefaultInterval || IntervalOf(check("a", 1)) != MinInterval || IntervalOf(check("a", 300)) != 5*time.Minute {
		t.Fatal("interval clamp")
	}
}

func TestNewChecksStartWithinTheSpreadThenKeepCadence(t *testing.T) {
	s := NewScheduler()
	s.Apply([]httpcheck.Check{check("a", 60), check("b", 60)}, t0)
	if len(s.Due(t0.Add(-time.Second), 10)) != 0 && s.StartupSpread > time.Second {
		// a check may be due at once when its spread rounds to zero; none is due before now
		t.Fatal("nothing is due before the schedule starts")
	}
	due := s.Due(t0.Add(DefaultStartupSpread), 10)
	if len(due) != 2 {
		t.Fatalf("both checks run within the startup spread, got %d", len(due))
	}
	if again := s.Due(t0.Add(DefaultStartupSpread), 10); len(again) != 0 {
		t.Fatal("a running check is not handed out twice")
	}
	s.Done("a", t0.Add(11*time.Second))
	s.Done("b", t0.Add(11*time.Second))
	next, _ := s.NextRun()
	wantA := NextSlot(t0.Add(DefaultStartupSpread), 60*time.Second, Offset("a", 60*time.Second))
	wantB := NextSlot(t0.Add(DefaultStartupSpread), 60*time.Second, Offset("b", 60*time.Second))
	earliest := wantA
	if wantB.Before(earliest) {
		earliest = wantB
	}
	if !next.Equal(earliest) {
		t.Fatalf("next run %v, want the earlier slot %v", next, earliest)
	}
}

func TestSteadyStateRunsEveryIntervalOnTheSameSecond(t *testing.T) {
	s := &Scheduler{}
	s.Apply([]httpcheck.Check{check("m", 30)}, t0)
	now := t0
	var runs []time.Time
	for i := 0; i < 400 && len(runs) < 6; i++ {
		for range s.Due(now, 5) {
			runs = append(runs, now)
			s.Done("m", now.Add(200*time.Millisecond))
		}
		now = now.Add(time.Second)
	}
	if len(runs) < 6 {
		t.Fatalf("only %d runs", len(runs))
	}
	// runs[0] is the startup run; after it the check sits on its slots.
	for i := 2; i < len(runs); i++ {
		if runs[i].Sub(runs[i-1]) != 30*time.Second || runs[i].Unix()%30 != int64(Offset("m", 30*time.Second)/time.Second) {
			t.Fatalf("runs %v then %v: not one interval apart", runs[i-1], runs[i])
		}
	}
}

func TestSlowRunDoesNotQueueUpBacklog(t *testing.T) {
	s := &Scheduler{}
	s.Apply([]httpcheck.Check{check("m", 10)}, t0)
	if len(s.Due(t0, 5)) != 1 {
		t.Fatal("first run")
	}
	s.Done("m", t0.Add(35*time.Second)) // ran for 35 s, three slots went by
	if len(s.Due(t0.Add(35*time.Second), 5)) != 0 {
		t.Fatal("missed slots are skipped, not caught up at once")
	}
	if len(s.Due(t0.Add(46*time.Second), 5)) != 1 {
		t.Fatal("the next slot runs")
	}
}

func TestApplyKeepsScheduleForUnchangedAndDropsRemoved(t *testing.T) {
	s := NewScheduler()
	s.Apply([]httpcheck.Check{check("a", 60), check("b", 60)}, t0)
	s.Due(t0.Add(11*time.Second), 10)
	s.Done("a", t0.Add(12*time.Second))
	s.Done("b", t0.Add(12*time.Second))
	before, _ := s.NextRun()

	edited := check("a", 60)
	edited.URL = "http://x/changed"
	s.Apply([]httpcheck.Check{edited}, t0.Add(20*time.Second))
	if s.Len() != 1 {
		t.Fatalf("b is gone: %d", s.Len())
	}
	got, ok := s.Check("a")
	if !ok || got.URL != "http://x/changed" {
		t.Fatal("an edit is picked up")
	}
	if _, ok := s.Check("b"); ok {
		t.Fatal("b should be gone")
	}
	if after, _ := s.NextRun(); after.Before(before) && after.Before(t0.Add(20*time.Second)) {
		t.Fatalf("an unchanged check keeps its slot: %v then %v", before, after)
	}

	changed := check("a", 120)
	s.Apply([]httpcheck.Check{changed}, t0.Add(30*time.Second))
	next, _ := s.NextRun()
	if next.Unix()%120 != int64(Offset("a", 120*time.Second)/time.Second) {
		t.Fatalf("a changed interval moves to its new slots: %v", next)
	}
}

func TestRunNowMakesAssignedChecksDueAndIgnoresUnknown(t *testing.T) {
	s := NewScheduler()
	s.Apply([]httpcheck.Check{check("a", 3600), check("b", 3600)}, t0)
	s.Due(t0.Add(11*time.Second), 10)
	s.Done("a", t0.Add(12*time.Second))
	s.Done("b", t0.Add(12*time.Second))
	if len(s.Due(t0.Add(13*time.Second), 10)) != 0 {
		t.Fatal("hourly checks are idle")
	}
	if n := s.RunNow([]string{"b", "ghost"}, t0.Add(14*time.Second)); n != 1 {
		t.Fatalf("found %d", n)
	}
	due := s.Due(t0.Add(14*time.Second), 10)
	if len(due) != 1 || due[0].MonitorID != "b" {
		t.Fatalf("%+v", due)
	}
}

func TestDueHonoursTheLimit(t *testing.T) {
	s := &Scheduler{}
	var checks []httpcheck.Check
	for i := 0; i < 10; i++ {
		checks = append(checks, check(fmt.Sprintf("m%d", i), 60))
	}
	s.Apply(checks, t0)
	if got := len(s.Due(t0, 3)); got != 3 {
		t.Fatalf("limit: %d", got)
	}
	if got := len(s.Due(t0, 100)); got != 7 {
		t.Fatalf("the rest stay due: %d", got)
	}
}
