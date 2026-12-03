package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/shaferllc/observe-agent/internal/transport"
)

// BatchSize matches the most Observe takes in one request.
const BatchSize = 200

// Buffer holds samples not yet sent, oldest first, dropping the oldest past Max (a day at one a minute).
type Buffer = transport.Buffer[Sample]

// Client posts batches to Observe.
type Client struct {
	URL       string // https://observe.live
	Token     string
	Version   string
	Info      map[string]string
	HTTP      *http.Client
	Processes []string           // names Observe asked us to watch (sent back with every reply)
	Interval  time.Duration      // how often Observe wants a sample
	throttle  transport.Throttle // after a 429 or 503, wait until then
}

type reply struct {
	Interval  int      `json:"interval"`
	Processes []string `json:"processes"`
}

// Flush sends the buffer oldest first, a batch at a time, until it is empty or a send fails. A batch Observe
// rejects as invalid is dropped (resending it would fail forever); anything else stays for the next try.
func (c *Client) Flush(b *Buffer, now time.Time) error {
	if c.throttle.Blocked(now) {
		return nil
	}
	for b.Len() > 0 {
		n := min(BatchSize, b.Len())
		err := c.send(b.Items()[:n], now)
		if _, retry := err.(transport.ErrRetry); retry {
			return err
		}
		b.Drop(n)
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) send(samples []Sample, now time.Time) error {
	body, err := json.Marshal(map[string]any{"agent": c.Info, "samples": samples})
	if err != nil {
		return err
	}
	req, err := transport.NewJSONRequest(http.MethodPost, strings.TrimRight(c.URL, "/")+"/api/agent/v1/metrics", body, transport.UserAgent("observe-agent", c.Version))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return transport.ErrRetry{Msg: err.Error()}
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		var r reply
		if json.NewDecoder(resp.Body).Decode(&r) == nil {
			c.Processes = r.Processes
			if r.Interval >= 10 {
				c.Interval = time.Duration(r.Interval) * time.Second
			}
		}
		return nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		wait := transport.RetryAfter(resp.Header, now, transport.DefaultRetryAfter)
		c.throttle.Hold(now, wait)
		return transport.ErrRetry{Msg: fmt.Sprintf("observe answered %d; retrying in %ds", resp.StatusCode, int(wait.Seconds()))}
	case resp.StatusCode == http.StatusUnauthorized:
		// Keep the samples: the heartbeat may be turned back on, or the token fixed, without losing the gap.
		return transport.ErrRetry{Msg: "observe refused the token (401): check OBSERVE_TOKEN and that the server's heartbeat is on"}
	default:
		return fmt.Errorf("observe rejected a batch (%d); dropped it", resp.StatusCode)
	}
}
