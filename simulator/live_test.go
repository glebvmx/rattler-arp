package simulator

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestLiveShape(t *testing.T) {
	data, err := os.ReadFile("sample-live.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for _, line := range lines {
		if _, err := liveRecord([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		i        int
		from, to string
	}{
		{0, `"Version":1`, `"Version":1,"Version":1`},
		{0, `"Ports"`, `"ports"`},
		{0, `"TTL":100`, `"TTL":null`},
		{0, `"Epoch":1`, `"Epoch":-1`},
		{1, `"Expected"`, `"unknown"`},
		{1, `"VRF":7`, `"VRF":7,"VRF":7`},
		{1, `"Sequence":1`, `"Sequence":1.2`},
		{1, `"MAC":2199023255554`, `"MAC":"2199023255554"`},
		{1, `"Cancelled":[0]`, `"Cancelled":null`},
		{1, `"Data":""`, `"Data":[0]`},
		{1, `"Data":""`, `"Data":"?"`},
		{1, `"Port":0,`, ``},
		{7, `"Next":7`, `"Next":7,"Input":{}`},
	} {
		bad := strings.Replace(lines[tc.i], tc.from, tc.to, 1)
		if bad == lines[tc.i] {
			t.Fatalf("missing mutation %s", tc.from)
		}
		if _, err := liveRecord([]byte(bad)); err == nil {
			t.Errorf("accepted %s", tc.to)
		}
	}
	for _, bad := range []string{"null", "{}", lines[1] + "{}", strings.Repeat("[", 200)} {
		if _, err := liveRecord([]byte(bad)); err == nil {
			t.Error("accepted malformed record")
		}
	}
	var event LiveEvent
	if err := json.Unmarshal([]byte(lines[1]), &event); err != nil {
		t.Fatal(err)
	}
	event.Sequence = 1<<63 + 9
	raw, _ := json.Marshal(event)
	got, err := liveRecord(raw)
	if err != nil || got.(*LiveEvent).Sequence != event.Sequence {
		t.Fatal("rounded sequence")
	}
}
