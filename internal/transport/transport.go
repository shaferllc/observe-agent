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

// Buffer holds items not yet sent, oldest first, dropping the oldest past Max.
type Buffer[T any] struct {
	Max   int
	items []T
}

func (b *Buffer[T]) Push(item T) {
	b.items = append(b.items, item)
	if over := len(b.items) - b.Max; over > 0 {
		b.items = append([]T(nil), b.items[over:]...)
	}
}

func (b *Buffer[T]) Len() int { return len(b.items) }

// Items is the buffer's contents, oldest first. It is not a copy: do not modify it.
func (b *Buffer[T]) Items() []T { return b.items }

// Drop removes the n oldest items.
func (b *Buffer[T]) Drop(n int) {
	if n > len(b.items) {
		n = len(b.items)
	}
	b.items = b.items[n:]
}

// ErrRetry means keep the batch and try again later; any other error means the batch was refused for good.
type ErrRetry struct{ Msg string }

func (e ErrRetry) Error() string { return e.Msg }

// RetryAfter is how long a 429 or 5xx asks the sender to wait: the Retry-After header in seconds or as an HTTP
// date, or fallback when it is missing or unusable.
func RetryAfter(h http.Header, now time.Time, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(h.Get("Retry-After"))
	if s, err := strconv.Atoi(value); err == nil && s > 0 {
		return time.Duration(s) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil && at.After(now) {
		return at.Sub(now)
	}
	return fallback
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
