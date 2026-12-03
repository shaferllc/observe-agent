package httpcheck

import (
	"bytes"
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// This file models a decoded JSON document the way PHP's json_decode($body, true) does, because the JSON assertions
// have to give the same answer here as UptimeCheckRules does in Observe: PHP arrays are ordered maps (a JSON list is
// the map 0, 1, 2…), integers and floats are different types, and an object keeps the order of its first keys.

type kind int

const (
	kindNull kind = iota
	kindBool
	kindInt
	kindFloat
	kindString
	kindArray // a PHP array: a JSON list or object
)

// maxJSONDepth is json_decode's default nesting limit.
const maxJSONDepth = 512

type value struct {
	kind kind
	b    bool
	i    int64
	f    float64
	s    string
	keys []string // kindArray: keys in order ("0", "1" for a list)
	vals map[string]*value
}

var nullValue = &value{kind: kindNull}

func (v *value) scalarOrNull() bool { return v.kind != kindArray }

// parseJSON decodes a document, or returns false for anything json_decode would refuse.
func parseJSON(data []byte) (*value, bool) {
	if !utf8.Valid(data) || !json.Valid(data) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, ok := decodeValue(dec, 0)
	if !ok {
		return nil, false
	}
	return v, true
}

func decodeValue(dec *json.Decoder, depth int) (*value, bool) {
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	switch t := tok.(type) {
	case nil:
		return nullValue, true
	case bool:
		return &value{kind: kindBool, b: t}, true
	case string:
		return &value{kind: kindString, s: t}, true
	case json.Number:
		return numberValue(t), true
	case json.Delim:
		if depth+1 > maxJSONDepth {
			return nil, false
		}
		arr := &value{kind: kindArray, vals: map[string]*value{}}
		if t == '[' {
			for n := 0; dec.More(); n++ {
				item, ok := decodeValue(dec, depth+1)
				if !ok {
					return nil, false
				}
				key := strconv.Itoa(n)
				arr.keys = append(arr.keys, key)
				arr.vals[key] = item
			}
		} else {
			for dec.More() {
				keyTok, err := dec.Token()
				key, isString := keyTok.(string)
				if err != nil || !isString {
					return nil, false
				}
				item, ok := decodeValue(dec, depth+1)
				if !ok {
					return nil, false
				}
				if _, seen := arr.vals[key]; !seen {
					arr.keys = append(arr.keys, key)
				}
				arr.vals[key] = item
			}
		}
		if _, err := dec.Token(); err != nil { // the closing bracket
			return nil, false
		}
		return arr, true
	}
	return nil, false
}

func numberValue(n json.Number) *value {
	text := n.String()
	if !strings.ContainsAny(text, ".eE") {
		if i, err := strconv.ParseInt(text, 10, 64); err == nil {
			return &value{kind: kindInt, i: i}
		}
	}
	f, _ := strconv.ParseFloat(text, 64)
	return &value{kind: kindFloat, f: f}
}

// dataGet is Laravel's data_get($decoded, $path) for a decoded document: dot segments, "*" to collect every item,
// {first} and {last}. Anything it cannot find is null.
func dataGet(target *value, path string) *value {
	return dataGetSegments(target, strings.Split(path, "."))
}

func dataGetSegments(target *value, segments []string) *value {
	for i, segment := range segments {
		rest := segments[i+1:]
		if segment == "*" {
			if target.kind != kindArray {
				return nullValue
			}
			results := make([]*value, 0, len(target.keys))
			for _, key := range target.keys {
				results = append(results, dataGetSegments(target.vals[key], rest))
			}
			collapse := false
			for _, s := range rest {
				if s == "*" {
					collapse = true
				}
			}
			if collapse {
				return collapseValues(results)
			}
			return listOf(results)
		}
		switch segment {
		case `\*`:
			segment = "*"
		case `\{first}`:
			segment = "{first}"
		case `\{last}`:
			segment = "{last}"
		case "{first}", "{last}":
			if target.kind != kindArray || len(target.keys) == 0 {
				return nullValue
			}
			if segment == "{first}" {
				segment = target.keys[0]
			} else {
				segment = target.keys[len(target.keys)-1]
			}
		}
		if target.kind != kindArray {
			return nullValue
		}
		next, ok := target.vals[segment]
		if !ok {
			return nullValue
		}
		target = next
	}
	return target
}

func listOf(items []*value) *value {
	arr := &value{kind: kindArray, vals: map[string]*value{}}
	for n, item := range items {
		key := strconv.Itoa(n)
		arr.keys = append(arr.keys, key)
		arr.vals[key] = item
	}
	return arr
}

var integerKey = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)

// collapseValues is Arr::collapse: array_merge of every array in the list (integer keys renumbered, string keys
// overwritten), skipping everything that is not an array.
func collapseValues(items []*value) *value {
	out := &value{kind: kindArray, vals: map[string]*value{}}
	next := 0
	for _, item := range items {
		if item.kind != kindArray {
			continue
		}
		for _, key := range item.keys {
			if integerKey.MatchString(key) {
				k := strconv.Itoa(next)
				next++
				out.keys = append(out.keys, k)
				out.vals[k] = item.vals[key]
				continue
			}
			if _, seen := out.vals[key]; !seen {
				out.keys = append(out.keys, key)
			}
			out.vals[key] = item.vals[key]
		}
	}
	return out
}

const phpSpace = " \t\n\r\v\f"

var numericString = regexp.MustCompile(`^[ \t\n\r\v\f]*[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?[ \t\n\r\v\f]*$`)

// isNumeric is PHP's is_numeric.
func (v *value) isNumeric() bool {
	switch v.kind {
	case kindInt, kindFloat:
		return true
	case kindString:
		return numericString.MatchString(v.s)
	}
	return false
}

func (v *value) float() float64 {
	switch v.kind {
	case kindInt:
		return float64(v.i)
	case kindFloat:
		return v.f
	case kindString:
		f, _ := strconv.ParseFloat(strings.Trim(v.s, phpSpace), 64)
		return f
	}
	return 0
}

// truthy is filter_var($v, FILTER_VALIDATE_BOOLEAN): true for true, 1, "1", "true", "on" and "yes" (any case,
// surrounding whitespace ignored), false for everything else.
func (v *value) truthy() bool {
	switch v.kind {
	case kindBool:
		return v.b
	case kindInt:
		return v.i == 1
	case kindFloat:
		return v.f == 1
	case kindString:
		switch strings.ToLower(strings.Trim(v.s, phpSpace)) {
		case "1", "true", "on", "yes":
			return true
		}
	}
	return false
}

// text is the PHP string cast of a scalar or null.
func (v *value) text() string {
	switch v.kind {
	case kindBool:
		if v.b {
			return "1"
		}
		return ""
	case kindInt:
		return strconv.FormatInt(v.i, 10)
	case kindFloat:
		return phpFloat(v.f, 14)
	case kindString:
		return v.s
	}
	return ""
}

// phpFloat formats a float the way PHP prints it with the given precision (14 for a string cast, 17 for var_export
// style; -1 for the shortest round-trip form json_encode uses).
func phpFloat(f float64, precision int) string {
	switch {
	case math.IsNaN(f):
		return "NAN"
	case math.IsInf(f, 1):
		return "INF"
	case math.IsInf(f, -1):
		return "-INF"
	case f == 0:
		if math.Signbit(f) {
			return "-0"
		}
		return "0"
	}
	var text string
	if precision < 0 {
		// PHP's serialize_precision -1 is the shortest round-trip form, in an exponent below 1e-4 and from 1e15.
		exp := int(math.Floor(math.Log10(math.Abs(f))))
		if exp < -4 || exp >= 15 {
			text = strconv.FormatFloat(f, 'e', -1, 64)
		} else {
			text = strconv.FormatFloat(f, 'f', -1, 64)
		}
	} else {
		text = strconv.FormatFloat(f, 'G', precision, 64)
	}
	if i := strings.IndexAny(text, "eE"); i >= 0 {
		mantissa, exponent := text[:i], text[i+1:]
		sign := "+"
		if strings.HasPrefix(exponent, "-") {
			sign = "-"
		}
		exponent = strings.TrimLeft(strings.TrimLeft(exponent, "+-"), "0")
		if exponent == "" {
			exponent = "0"
		}
		if !strings.Contains(mantissa, ".") {
			mantissa += ".0"
		}
		return mantissa + "E" + sign + exponent
	}
	return text
}

// strictEqual is PHP's === for values where at least one side is an array.
func strictEqual(a, b *value) bool {
	if a.kind != b.kind {
		return false
	}
	switch a.kind {
	case kindNull:
		return true
	case kindBool:
		return a.b == b.b
	case kindInt:
		return a.i == b.i
	case kindFloat:
		return a.f == b.f
	case kindString:
		return a.s == b.s
	}
	if len(a.keys) != len(b.keys) {
		return false
	}
	for n, key := range a.keys {
		if b.keys[n] != key || !strictEqual(a.vals[key], b.vals[key]) {
			return false
		}
	}
	return true
}

// valuesMatch is UptimeCheckRules::jsonValuesMatch.
func valuesMatch(actual, expected *value) bool {
	if expected.kind == kindBool || actual.kind == kindBool {
		return actual.truthy() == expected.truthy()
	}
	if expected.isNumeric() && actual.isNumeric() {
		return actual.float() == expected.float()
	}
	if !actual.scalarOrNull() || !expected.scalarOrNull() {
		return strictEqual(actual, expected)
	}
	return actual.text() == expected.text()
}

// stringifyExpected is UptimeCheckRules::stringifyExpected: booleans as true/false, scalars cast to a string,
// anything else as json_encode would print it.
func stringifyExpected(expected *value) string {
	switch expected.kind {
	case kindNull:
		return "null"
	case kindBool:
		if expected.b {
			return "true"
		}
		return "false"
	case kindArray:
		var sb strings.Builder
		encodePHPJSON(&sb, expected)
		return sb.String()
	}
	return expected.text()
}

// encodePHPJSON writes v as PHP's json_encode does by default: "/" and non-ASCII escaped, a list as [..] and any
// other array as {..}, floats in their shortest form with a ".0" kept.
func encodePHPJSON(sb *strings.Builder, v *value) {
	switch v.kind {
	case kindNull:
		sb.WriteString("null")
	case kindBool:
		if v.b {
			sb.WriteString("true")
		} else {
			sb.WriteString("false")
		}
	case kindInt:
		sb.WriteString(strconv.FormatInt(v.i, 10))
	case kindFloat:
		sb.WriteString(strings.Replace(phpFloat(v.f, -1), "E", "e", 1))
	case kindString:
		encodePHPString(sb, v.s)
	case kindArray:
		isList := true
		for n, key := range v.keys {
			if key != strconv.Itoa(n) {
				isList = false
				break
			}
		}
		if isList {
			sb.WriteByte('[')
		} else {
			sb.WriteByte('{')
		}
		for n, key := range v.keys {
			if n > 0 {
				sb.WriteByte(',')
			}
			if !isList {
				encodePHPString(sb, key)
				sb.WriteByte(':')
			}
			encodePHPJSON(sb, v.vals[key])
		}
		if isList {
			sb.WriteByte(']')
		} else {
			sb.WriteByte('}')
		}
	}
}

func encodePHPString(sb *strings.Builder, s string) {
	sb.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			sb.WriteString(`\"`)
		case r == '\\':
			sb.WriteString(`\\`)
		case r == '/':
			sb.WriteString(`\/`)
		case r == '\b':
			sb.WriteString(`\b`)
		case r == '\f':
			sb.WriteString(`\f`)
		case r == '\n':
			sb.WriteString(`\n`)
		case r == '\r':
			sb.WriteString(`\r`)
		case r == '\t':
			sb.WriteString(`\t`)
		case r < 0x20 || r > 0x7e:
			if r > 0xffff {
				r -= 0x10000
				sb.WriteString(`\u` + hex4(0xd800+(r>>10)) + `\u` + hex4(0xdc00+(r&0x3ff)))
			} else {
				sb.WriteString(`\u` + hex4(r))
			}
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('"')
}

func hex4(r rune) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[(r>>12)&0xf], digits[(r>>8)&0xf], digits[(r>>4)&0xf], digits[r&0xf]})
}

// decodeConfig parses the JSON an assignment carries for a setting (a list of assertions, say) into a value.
func decodeConfig(raw json.RawMessage) *value {
	if len(raw) == 0 {
		return nullValue
	}
	v, ok := parseJSON(raw)
	if !ok {
		return nullValue
	}
	return v
}
