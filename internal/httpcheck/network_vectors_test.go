package httpcheck

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// The cases in testdata/network-assignments.json are shared with the Pest test that builds the same assignments in
// PHP (tests/Feature/PrivateAgentNetworkChecksTest.php): what PHP sends must decode to the fields the agent runs.
func TestNetworkAssignmentVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/network-assignments.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Name   string                 `json:"name"`
			Type   string                 `json:"type"`
			Check  map[string]any         `json:"check"`
			Parsed map[string]interface{} `json:"parsed"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) < 6 {
		t.Fatalf("only %d cases loaded", len(file.Cases))
	}
	for _, tc := range file.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			entry := map[string]any{"monitor_id": "m1", "type": tc.Type, "interval_s": 60, "timeout_s": 10}
			for k, v := range tc.Check {
				entry[k] = v
			}
			encoded, _ := json.Marshal(entry)
			var check Check
			if err := json.Unmarshal(encoded, &check); err != nil {
				t.Fatal(err)
			}
			if check.Type != tc.Type {
				t.Fatalf("type %q, want %q", check.Type, tc.Type)
			}
			value := reflect.ValueOf(check)
			for field, want := range tc.Parsed {
				got := value.FieldByName(field).Interface()
				if num, ok := want.(float64); ok {
					want = int(num)
				}
				if got != want {
					t.Errorf("%s = %#v, want %#v", field, got, want)
				}
			}
		})
	}
}
