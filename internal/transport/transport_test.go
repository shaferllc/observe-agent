package transport

import (
	"net/http"
	"testing"
	"time"
)

func TestBufferDropsOldestPastMax(t *testing.T) {
	b := &Buffer[int]{Max: 3}
	for i := 1; i <= 5; i++ {
		b.Push(i)
	}
	if b.Len() != 3 || b.Items()[0] != 3 {
		t.Fatalf("items = %v", b.Items())
	}
	b.Drop(2)
	if b.Len() != 1 || b.Items()[0] != 5 {
		t.Fatalf("after drop: %v", b.Items())
	}
	b.Drop(10)
	if b.Len() != 0 {
		t.Fatalf("over-drop left %v", b.Items())
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	cases := map[string]time.Duration{
		"":                              time.Minute,
		"120":                           2 * time.Minute,
		"-5":                            time.Minute,
		"soon":                          time.Minute,
		"Wed, 02 Dec 2026 10:05:00 GMT": 5 * time.Minute,
		"Wed, 02 Dec 2026 09:00:00 GMT": time.Minute,
		// A hostile or broken server cannot silence the agent for longer than an hour.
		"86400":                         time.Hour,
		"99999999999999999":             time.Hour,
		"99999999999999999999":          time.Minute, // overflows an int: unusable
		"9223372036854775807":           time.Hour,
		"Fri, 01 Jan 2027 00:00:00 GMT": time.Hour,
	}
	for header, want := range cases {
		h := http.Header{}
		if header != "" {
			h.Set("Retry-After", header)
		}
		if got := RetryAfter(h, now, time.Minute); got != want {
			t.Errorf("Retry-After %q = %v, want %v", header, got, want)
		}
	}
}

func TestThrottleBlocksUntilTheHoldEnds(t *testing.T) {
	var th Throttle
	now := time.Now()
	if th.Blocked(now) {
		t.Fatal("a new throttle blocks nothing")
	}
	th.Hold(now, time.Minute)
	if !th.Blocked(now.Add(30*time.Second)) || th.Blocked(now.Add(61*time.Second)) {
		t.Fatal("hold should last exactly a minute")
	}
}

func TestNewJSONRequest(t *testing.T) {
	req, err := NewJSONRequest(http.MethodPost, "https://example.com/x", []byte(`{}`), UserAgent("observe-agent", "1.2.3"))
	if err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("Content-Type") != "application/json" || req.Header.Get("User-Agent") != "observe-agent/1.2.3" || req.Header.Get("Accept") != "application/json" {
		t.Fatalf("headers = %v", req.Header)
	}
	get, _ := NewJSONRequest(http.MethodGet, "https://example.com/x", nil, "ua")
	if get.Header.Get("Content-Type") != "" || get.Body != nil {
		t.Fatal("a GET carries no body or content type")
	}
}

func TestBufferBoundedByBytes(t *testing.T) {
	b := &Buffer[string]{Max: 100, MaxBytes: 10, Size: func(s string) int { return len(s) }}
	for _, item := range []string{"aaaa", "bbbb", "cccc", "dd"} {
		b.Push(item)
	}
	if got := b.Items(); len(got) != 3 || got[0] != "bbbb" || b.Bytes() != 10 {
		t.Fatalf("items = %v, bytes = %d", got, b.Bytes())
	}
	// One item bigger than the whole budget evicts everything older but is itself kept.
	b.Push("0123456789ABCDEF")
	if got := b.Items(); len(got) != 1 || b.Bytes() != 16 {
		t.Fatalf("after the oversized item: %v (%d bytes)", got, b.Bytes())
	}
	b.Drop(1)
	if b.Len() != 0 || b.Bytes() != 0 {
		t.Fatalf("dropping everything left %d items and %d bytes", b.Len(), b.Bytes())
	}
}

func TestBufferByteCountSurvivesDropsAndCountBound(t *testing.T) {
	b := &Buffer[string]{Max: 2, MaxBytes: 1000, Size: func(s string) int { return len(s) }}
	for _, item := range []string{"a", "bb", "ccc", "dddd"} {
		b.Push(item)
	}
	if b.Len() != 2 || b.Bytes() != 7 {
		t.Fatalf("items = %v, bytes = %d", b.Items(), b.Bytes())
	}
	b.Drop(1)
	if b.Bytes() != 4 {
		t.Fatalf("bytes after drop = %d", b.Bytes())
	}
}
