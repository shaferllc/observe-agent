// Package httpcheck runs one HTTP check the way Observe's own probes do (PerformUptimeCheck and UptimeCheckRules),
// so a monitor gives the same verdict whether Observe or a private agent runs it. The assertion code is shared with
// PHP through testdata/http-assertions.json: both sides run the same cases.
package httpcheck

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Rule is one configured assertion's outcome (UptimeCheckRules::evaluate's RuleResult).
type Rule struct {
	Kind    string // contains, absent, json, header
	Target  string
	Passed  bool
	Message string // empty when passed
}

// Assertions are a check's content rules.
type Assertions struct {
	CheckString   string
	AbsentString  string
	JSON          json.RawMessage // a list of {"path", "expected"}
	HeaderPattern json.RawMessage // a list of {"header", "pattern"}
}

// Evaluate returns every rule's outcome in the order the check applies them: the check string, the absent string,
// each JSON assertion, then each header pattern. Malformed entries are skipped, as in PHP.
func Evaluate(body []byte, headers http.Header, a Assertions) []Rule {
	var rules []Rule
	text := string(body)

	if a.CheckString != "" {
		rule := Rule{Kind: "contains", Target: "body", Passed: strings.Contains(text, a.CheckString)}
		if !rule.Passed {
			rule.Message = "Check string not found in response body"
		}
		rules = append(rules, rule)
	}

	if a.AbsentString != "" {
		rule := Rule{Kind: "absent", Target: "body", Passed: !strings.Contains(text, a.AbsentString)}
		if !rule.Passed {
			rule.Message = "Forbidden string found in response body: " + a.AbsentString
		}
		rules = append(rules, rule)
	}

	var decoded *value
	decodedDone := false
	for _, entry := range listItems(decodeConfig(a.JSON)) {
		if entry.kind != kindArray {
			continue
		}
		pathValue, ok := entry.vals["path"]
		if !ok || pathValue.kind != kindString || pathValue.s == "" {
			continue
		}
		path := pathValue.s
		if !decodedDone {
			decodedDone = true
			if v, ok := parseJSON(body); ok && v.kind == kindArray {
				decoded = v
			}
		}
		actual := nullValue
		if decoded != nil {
			actual = dataGet(decoded, path)
		}
		expected, ok := entry.vals["expected"]
		if !ok {
			expected = nullValue
		}
		rule := Rule{Kind: "json", Target: path, Passed: valuesMatch(actual, expected)}
		if !rule.Passed {
			rule.Message = fmt.Sprintf(`JSON assertion failed at "%s" (expected "%s")`, path, stringifyExpected(expected))
		}
		rules = append(rules, rule)
	}

	for _, entry := range listItems(decodeConfig(a.HeaderPattern)) {
		if entry.kind != kindArray {
			continue
		}
		header, pattern := stringField(entry, "header"), stringField(entry, "pattern")
		if header == "" || pattern == "" {
			continue
		}
		value, found := headerValue(headers, header)
		rule := Rule{Kind: "header", Target: header, Passed: found && headerMatchesPattern(value, pattern)}
		if !rule.Passed {
			rule.Message = fmt.Sprintf(`Header "%s" did not match pattern "%s"`, header, pattern)
		}
		rules = append(rules, rule)
	}

	return rules
}

// Verify is the first failing rule's message, or "" when every rule passes (UptimeCheckRules::verify).
func Verify(body []byte, headers http.Header, a Assertions) string {
	for _, rule := range Evaluate(body, headers, a) {
		if !rule.Passed {
			return rule.Message
		}
	}
	return ""
}

// listItems iterates a decoded config list in order; PHP's foreach also walks an object's values.
func listItems(v *value) []*value {
	if v.kind != kindArray {
		return nil
	}
	items := make([]*value, 0, len(v.keys))
	for _, key := range v.keys {
		items = append(items, v.vals[key])
	}
	return items
}

func stringField(entry *value, name string) string {
	if v, ok := entry.vals[name]; ok && v.kind == kindString {
		return v.s
	}
	return ""
}

// headerValue is UptimeCheckRules::headerValue: the first value of the header, name compared without case.
func headerValue(headers http.Header, name string) (string, bool) {
	for key, values := range headers {
		if strings.EqualFold(key, name) {
			if len(values) == 0 {
				return "", false
			}
			return values[0], true
		}
	}
	return "", false
}

// headerMatchesPattern is UptimeCheckRules::headerMatchesPattern: the pattern as a case-insensitive regular
// expression when it is a valid one that matches, otherwise as a case-insensitive substring.
func headerMatchesPattern(value, pattern string) bool {
	if re, ok := compileHeaderPattern(pattern); ok && re.MatchString(value) {
		return true
	}
	return strings.Contains(strings.ToLower(value), strings.ToLower(pattern))
}

// compileHeaderPattern mirrors what PHP does with '/'.str_replace('/', '\/', $pattern).'/i': a backslash that was
// already in front of a slash leaves the slash unescaped, which ends the pattern early and makes it invalid.
func compileHeaderPattern(pattern string) (*regexp.Regexp, bool) {
	delimited := strings.ReplaceAll(pattern, "/", `\/`)
	for i := 0; i < len(delimited); i++ {
		switch delimited[i] {
		case '\\':
			i++
		case '/':
			return nil, false
		}
	}
	re, err := regexp.Compile("(?i)" + delimited)
	if err != nil {
		return nil, false
	}
	return re, true
}

// ExpectedCodes is UptimeCheckRules::expectedCodes: a comma-separated list of numbers (anything else in it is
// ignored), 200 when none are left.
func ExpectedCodes(codes string) []int {
	var parsed []int
	for _, part := range strings.Split(codes, ",") {
		part = strings.TrimSpace(part)
		if part == "" || !numericString.MatchString(part) {
			continue
		}
		f, _ := strconv.ParseFloat(part, 64)
		parsed = append(parsed, int(f))
	}
	if len(parsed) == 0 {
		return []int{200}
	}
	return parsed
}

// FailureReason is UptimeCheckRules::failureReason.
func FailureReason(code *int, expected []int, errorMessage string) string {
	if code == nil {
		if errorMessage != "" {
			return "Request failed: " + errorMessage
		}
		return "Request failed before a response was received"
	}
	if !containsInt(expected, *code) {
		names := make([]string, len(expected))
		for i, c := range expected {
			names[i] = strconv.Itoa(c)
		}
		return fmt.Sprintf("Unexpected response status %d (expected %s)", *code, strings.Join(names, ", "))
	}
	if errorMessage != "" {
		return errorMessage
	}
	return "Content verification failed"
}

func containsInt(list []int, n int) bool {
	for _, v := range list {
		if v == n {
			return true
		}
	}
	return false
}
