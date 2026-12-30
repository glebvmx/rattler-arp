package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/glebvmx/rattler-arp/simulator"
)

func sample(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../simulator/sample-core.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestCaptureValidation(t *testing.T) {
	raw := sample(t)
	c, err := simulator.ReadCoreCapture(strings.NewReader(raw))
	if err != nil || len(c.Trace.Events) != 6 || len(c.Expected) != 6 {
		t.Fatalf("bad sample: %v", err)
	}
	c.Trace.Events[1].Trusted = nil
	c.Expected[0].Action.Data = nil
	encoded, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := simulator.ReadCoreCapture(bytes.NewReader(encoded)); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	for _, tc := range []struct{ old, bad string }{
		{"synthetic", "production"},
		{`"Trace"`, `"trace"`},
		{`"VRF":7`, `"VRF":9,"VRF":7`},
		{`"Kind":18`, `"Kind":256`},
		{`"Kind":0,`, `"Kind":7,`},
		{`"Kind":0,`, `"Kind":255,`},
		{`"Kind":0,`, `"Typo":0,`},
		{`"Replaced":0,`, ""},
		{`"Strict":true`, `"Strict":null`},
		{`"Data":""`, `"Data":"!"`},
		{`"Data":""`, `"Data":[0]`},
		{`"Cancelled":[0]`, `"Cancelled":[]`},
		{`"Cancelled":[0]`, `"Cancelled":null`},
		{`"Peers":[3221225986]`, `"Peers":[` + strings.Repeat("1,", 16) + "2]"},
		{`"Expected": [`, `"Expected": [{"Action":{"Kind":0,"MAC":0,"Data":""},"Replaced":0,"Completed":0,"Cancelled":[0]},`},
	} {
		bad := strings.Replace(raw, tc.old, tc.bad, 1)
		if bad == raw {
			t.Fatalf("invalid case %q", tc.old)
		}
		if _, err := simulator.ReadCoreCapture(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", tc.bad)
		}
	}
	for _, bad := range []string{raw + "{}", raw[:len(raw)-2], strings.Repeat(" ", 16<<20) + raw} {
		if _, err := simulator.ReadCoreCapture(strings.NewReader(bad)); err == nil {
			t.Error("accepted trailing, truncated or oversized input")
		}
	}
	var out bytes.Buffer
	code, err := run(t.Context(), "", strings.NewReader(raw), &out)
	if err == nil || code != 2 || out.Len() != 0 {
		t.Fatal("worker failure released a report")
	}
}

func TestShadowReplay(t *testing.T) {
	worker := os.Getenv("ARP_WORKER")
	if worker == "" {
		t.Skip("set ARP_WORKER for the shadow adapter")
	}
	raw := sample(t)
	var out bytes.Buffer
	invalid := strings.Replace(raw, `"Kind":0,`, `"Kind":255,`, 1)
	if code, err := run(t.Context(), worker, strings.NewReader(invalid), &out); code != 2 || err == nil || out.Len() != 0 {
		t.Fatalf("invalid reference action returned code %d, error %v", code, err)
	}
	code, err := run(t.Context(), worker, strings.NewReader(raw), &out)
	if err != nil || code != 0 {
		t.Fatalf("code %d: %v", code, err)
	}
	var got simulator.CoreReport
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := simulator.CoreCounters{Events: 6, Hits: 1, Misses: 1, Rejected: 1, Requests: 1, Completed: 1}
	if !got.Shadow || got.Source != "synthetic" || len(got.Ports) != 1 || got.Ports[0] != want ||
		len(got.Differences) != 0 || len(got.Snapshots) != 6 || got.Snapshots[2].Now != 11 ||
		got.Snapshots[4].Result.Completed != 11 || got.Snapshots[5].Result.Action.Kind != 2 {
		t.Fatal("incomplete comparison", got)
	}
	c, err := simulator.ReadCoreCapture(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c.Expected[0].Action.Kind = 3
	c.Expected[1].Action.Data[59]++
	c.Expected[2].Replaced = 1
	c.Expected[3].Cancelled[0] = 11
	c.Expected[4].Completed = 12
	c.Expected[5].Action.MAC = 1
	bad, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	code, err = run(t.Context(), worker, bytes.NewReader(bad), &out)
	if code != 1 || err == nil {
		t.Fatalf("mismatch status %d: %v", code, err)
	}
	var diff simulator.CoreReport
	if err := json.Unmarshal(out.Bytes(), &diff); err != nil {
		t.Fatal(err)
	}
	if len(diff.Differences) != 6 || diff.Ports[0] != want {
		t.Fatal("incomplete mismatch report")
	}
	for i, d := range diff.Differences {
		if d.Event != i+1 {
			t.Fatal("wrong comparison index", d)
		}
	}
}
