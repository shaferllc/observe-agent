package httpcheck

import (
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"testing"
)

// The cases in testdata/http-assertions.json are shared with the Pest test that runs them against PHP's
// UptimeCheckRules (tests/Unit/HttpAssertionVectorsTest.php).
type vectors struct {
	Verify []struct {
		Name           string              `json:"name"`
		Body           string              `json:"body"`
		Headers        map[string][]string `json:"headers"`
		CheckString    *string             `json:"check_string"`
		AbsentString   *string             `json:"absent_string"`
		JSONAssertions json.RawMessage     `json:"json_assertions"`
		HeaderPatterns json.RawMessage     `json:"header_patterns"`
		Error          *string             `json:"error"`
	} `json:"verify"`
	ExpectedCodes []struct {
		Input    *string `json:"input"`
		Expected []int   `json:"expected"`
	} `json:"expected_codes"`
	FailureReasons []struct {
		Code     *int    `json:"code"`
		Expected []int   `json:"expected"`
		Error    *string `json:"error"`
		Reason   string  `json:"reason"`
	} `json:"failure_reasons"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/http-assertions.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func str(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func TestSharedAssertionVectors(t *testing.T) {
	v := loadVectors(t)
	if len(v.Verify) < 50 {
		t.Fatalf("only %d vectors loaded", len(v.Verify))
	}
	for _, c := range v.Verify {
		t.Run(c.Name, func(t *testing.T) {
			headers := http.Header{}
			for name, values := range c.Headers {
				headers[name] = values
			}
			got := Verify([]byte(c.Body), headers, Assertions{
				CheckString:   str(c.CheckString),
				AbsentString:  str(c.AbsentString),
				JSON:          c.JSONAssertions,
				HeaderPattern: c.HeaderPatterns,
			})
			if got != str(c.Error) {
				t.Fatalf("got %q, want %q", got, str(c.Error))
			}
		})
	}
}

func TestSharedExpectedCodes(t *testing.T) {
	for _, c := range loadVectors(t).ExpectedCodes {
		if got := ExpectedCodes(str(c.Input)); !reflect.DeepEqual(got, c.Expected) {
			t.Errorf("ExpectedCodes(%q) = %v, want %v", str(c.Input), got, c.Expected)
		}
	}
}

func TestSharedFailureReasons(t *testing.T) {
	for _, c := range loadVectors(t).FailureReasons {
		if got := FailureReason(c.Code, c.Expected, str(c.Error)); got != c.Reason {
			t.Errorf("FailureReason(%v, %v, %q) = %q, want %q", c.Code, c.Expected, str(c.Error), got, c.Reason)
		}
	}
}
