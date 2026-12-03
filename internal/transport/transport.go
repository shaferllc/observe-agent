// Package transport is what both Observe agents share for talking to Observe: a bounded buffer for results that
// could not be sent yet, Retry-After handling, and the User-Agent and request shape every post uses.
package transport

import (
	"bytes"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// DefaultRetryAfter is how long to wait after a 429 or 5xx that says nothing about it.
const DefaultRetryAfter = 60 * time.Second

// MaxRetryAfter caps how long a server can make an agent wait: a hostile or broken Retry-After of a year must not
// silence the agent for a year.
const MaxRetryAfter = time.Hour

// Buffer holds items not yet sent, oldest first, dropping the oldest past Max items or, when Size and MaxBytes are
// set, past MaxBytes in total.
type Buffer[T any] struct {
	Max int
	// MaxBytes bounds the memory held when Size reports an item's weight in bytes. 0 = no byte bound.
	MaxBytes int
	Size     func(T) int

	items []T
	bytes int
	// weights are the sizes counted for items, so Drop subtracts exactly what Push added.
	weights []int
}

func (b *Buffer[T]) Push(item T) {
	weight := 0
	if b.Size != nil {
		weight = b.Size(item)
	}
	b.items = append(b.items, item)
	b.weights = append(b.weights, weight)
	b.bytes += weight

	// Drop the oldest until both bounds hold, always keeping the newest item.
	drop, freed := 0, 0
	for len(b.items)-drop > 1 {
		tooMany := b.Max > 0 && len(b.items)-drop > b.Max
		tooBig := b.MaxBytes > 0 && b.bytes-freed > b.MaxBytes
		if !tooMany && !tooBig {
			break
		}
		freed += b.weights[drop]
		drop++
	}
	b.Drop(drop)
}

func (b *Buffer[T]) Len() int { return len(b.items) }

// Bytes is the combined weight of the buffered items (0 without a Size function).
func (b *Buffer[T]) Bytes() int { return b.bytes }

// Items is the buffer's contents, oldest first. It is not a copy: do not modify it.
func (b *Buffer[T]) Items() []T { return b.items }

// Drop removes the n oldest items.
func (b *Buffer[T]) Drop(n int) {
	if n > len(b.items) {
		n = len(b.items)
	}
	if n <= 0 {
		return
	}
	for _, w := range b.weights[:n] {
		b.bytes -= w
	}
	var zero T
	for i := 0; i < n; i++ {
		b.items[i] = zero // let the dropped results be collected
	}
	b.items = b.items[n:]
	b.weights = b.weights[n:]
	// Re-home the slices once most of their backing arrays is dead space.
	if cap(b.items) > 1024 && len(b.items) < cap(b.items)/4 {
		b.items = append([]T(nil), b.items...)
		b.weights = append([]int(nil), b.weights...)
	}
}

// ErrRetry means keep the batch and try again later; any other error means the batch was refused for good.
type ErrRetry struct{ Msg string }

func (e ErrRetry) Error() string { return e.Msg }

// RetryAfter is how long a 429 or 5xx asks the sender to wait: the Retry-After header in seconds or as an HTTP
// date (never more than MaxRetryAfter), or fallback when it is missing or unusable.
func RetryAfter(h http.Header, now time.Time, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(h.Get("Retry-After"))
	if s, err := strconv.Atoi(value); err == nil && s > 0 {
		if s > int(MaxRetryAfter/time.Second) {
			return MaxRetryAfter
		}
		return time.Duration(s) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil && at.After(now) {
		return clampRetryAfter(at.Sub(now))
	}
	return fallback
}

func clampRetryAfter(d time.Duration) time.Duration {
	if d > MaxRetryAfter {
		return MaxRetryAfter
	}
	return d
}

// Throttle remembers "do not send before" after a 429 or 503.
type Throttle struct{ notBefore time.Time }

func (t *Throttle) Blocked(now time.Time) bool { return now.Before(t.notBefore) }

func (t *Throttle) Hold(now time.Time, d time.Duration) { t.notBefore = now.Add(d) }

func (t *Throttle) Until() time.Time { return t.notBefore }

// UserAgent is "<product>/<version>", for example observe-agent/1.0.0.
func UserAgent(product, version string) string { return product + "/" + version }

// NewJSONRequest is a request carrying body as JSON (nil body for a GET), asking for JSON back.
func NewJSONRequest(method, url string, body []byte, userAgent string) (*http.Request, error) {
	var reader *bytes.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	var req *http.Request
	var err error
	if reader != nil {
		req, err = http.NewRequest(method, url, reader)
	} else {
		req, err = http.NewRequest(method, url, nil)
	}
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	return req, nil
}
