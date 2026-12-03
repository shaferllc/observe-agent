package privateagent

import (
	"time"

	"github.com/shaferllc/observe-agent/internal/httpcheck"
	"github.com/shaferllc/observe-agent/internal/ulid"
)

// Result is one check's verdict as posted to Observe. Nullable fields are sent as null, as in the API contract.
type Result struct {
	ID                  string            `json:"id"`
	MonitorID           string            `json:"monitor_id"`
	Type                string            `json:"type"`
	CheckedAt           string            `json:"checked_at"`
	Up                  bool              `json:"up"`
	ResponseCode        *int              `json:"response_code"`
	ResponseTimeMs      int               `json:"response_time_ms"`
	TTFBMs              *int              `json:"ttfb_ms"`
	DownloadMs          *int              `json:"download_ms"`
	ErrorMessage        *string           `json:"error_message"`
	FailureReason       *string           `json:"failure_reason"`
	ResponseBodySnippet *string           `json:"response_body_snippet"`
	ResponseHeaders     map[string]string `json:"response_headers"`
	// TLSExpiresAt is when the HTTPS target's certificate expires (RFC 3339, UTC); Observe's SSL expiry alert uses it.
	TLSExpiresAt *string `json:"tls_expires_at,omitempty"`
	// ConfirmToken is set on the answer to a confirm job (ConfirmJob.Token).
	ConfirmToken string `json:"confirm_token,omitempty"`
	// ErrorState is sent only when the check could not run (icmp_unavailable): Observe then records no verdict.
	ErrorState string `json:"error_state,omitempty"`
}

// NewResult turns an outcome into a result for the check, stamped with the time the check started.
func NewResult(check httpcheck.Check, out httpcheck.Outcome, checkedAt time.Time) Result {
	r := Result{
		ID:             ulid.New(checkedAt),
		MonitorID:      check.MonitorID,
		Type:           check.Type,
		CheckedAt:      checkedAt.UTC().Format("2006-01-02T15:04:05Z"),
		Up:             out.Up,
		ResponseCode:   out.ResponseCode,
		ResponseTimeMs: out.ResponseTimeMs,
		TTFBMs:         out.TTFBMs,
		DownloadMs:     out.DownloadMs,
		ErrorMessage:   textOrNil(out.ErrorMessage),
		FailureReason:  textOrNil(out.FailureReason),
		ErrorState:     out.ErrorState,
	}
	if out.BodySnippet != "" {
		r.ResponseBodySnippet = &out.BodySnippet
	}
	if out.TLSExpiresAt != nil {
		expires := out.TLSExpiresAt.UTC().Format("2006-01-02T15:04:05Z")
		r.TLSExpiresAt = &expires
	}
	if len(out.Headers) > 0 {
		r.ResponseHeaders = out.Headers
	}
	return r
}

func textOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
