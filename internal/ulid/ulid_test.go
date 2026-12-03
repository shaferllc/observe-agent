package ulid

import (
	"testing"
	"time"
)

func TestShapeAndOrdering(t *testing.T) {
	a := New(time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC))
	b := New(time.Date(2026, 12, 2, 10, 0, 1, 0, time.UTC))
	if !Valid(a) || !Valid(b) {
		t.Fatalf("%s %s", a, b)
	}
	if a >= b {
		t.Fatalf("later ids sort later: %s %s", a, b)
	}
}

func TestKnownTimestampPrefix(t *testing.T) {
	// 01ARZ3NDEK is the timestamp part of the ULID spec's example (1469922850259 ms).
	got := New(time.UnixMilli(1469922850259))
	if got[:10] != "01ARZ3NDEK" {
		t.Fatalf("timestamp encoding: %s", got)
	}
}

func TestUnique(t *testing.T) {
	seen := map[string]bool{}
	now := time.Now()
	for i := 0; i < 5000; i++ {
		id := New(now)
		if seen[id] {
			t.Fatal("duplicate ULID within one millisecond")
		}
		seen[id] = true
	}
}

func TestValid(t *testing.T) {
	for _, bad := range []string{"", "short", "01ARZ3NDEKTSV4RRFFQ69G5FAI", "81ARZ3NDEKTSV4RRFFQ69G5FAV", "01arz3ndektsv4rrffq69g5fav"} {
		if Valid(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
	if !Valid("01ARZ3NDEKTSV4RRFFQ69G5FAV") {
		t.Fatal("spec example is valid")
	}
}
