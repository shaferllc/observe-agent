package privateagent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shaferllc/observe-agent/internal/httpcheck"
)

func TestNewResultReportsTLSExpiryOnlyWhenKnown(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	expires := time.Date(2027, 1, 5, 12, 30, 0, 0, time.FixedZone("x", 3600))

	with, _ := json.Marshal(NewResult(httpcheck.Check{MonitorID: "m", Type: "http"}, httpcheck.Outcome{Up: true, TLSExpiresAt: &expires}, now))
	if !strings.Contains(string(with), `"tls_expires_at":"2027-01-05T11:30:00Z"`) {
		t.Fatalf("%s", with)
	}

	without, _ := json.Marshal(NewResult(httpcheck.Check{MonitorID: "m", Type: "http"}, httpcheck.Outcome{Up: true}, now))
	if strings.Contains(string(without), "tls_expires_at") {
		t.Fatalf("%s", without)
	}
}
