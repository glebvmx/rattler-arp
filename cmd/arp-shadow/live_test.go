package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/glebvmx/rattler-arp/core"
	"github.com/glebvmx/rattler-arp/simulator"
)

func liveFixture(t *testing.T) (simulator.LiveStart, []simulator.LiveEvent, simulator.LiveEnd) {
	t.Helper()
	c, err := simulator.ReadCoreCapture(strings.NewReader(sample(t)))
	if err != nil {
		t.Fatal(err)
	}
	tr := c.Trace
	start := simulator.LiveStart{Version: 1, Epoch: 1, Source: c.Source, Config: core.Config{TTL: tr.TTL, Capacity: tr.Capacity, Ports: tr.Ports}}
	events := make([]simulator.LiveEvent, len(tr.Events))
	for i, e := range tr.Events {
		events[i] = simulator.LiveEvent{Epoch: 1, Sequence: uint64(i + 1), Input: e, Expected: c.Expected[i]}
	}
	return start, events, simulator.LiveEnd{Epoch: 1, Next: uint64(len(events) + 1)}
}

func lines(t *testing.T, records ...any) string {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, r := range records {
		if err := enc.Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

func liveWorker(t *testing.T) string {
	t.Helper()
	worker := os.Getenv("ARP_WORKER")
	if worker == "" {
		t.Skip("requires ARP_WORKER")
	}
	return worker
}

func compare(t *testing.T, input string, code int) []simulator.LiveReport {
	t.Helper()
	var out bytes.Buffer
	got, err := runLive(t.Context(), liveWorker(t), strings.NewReader(input), &out)
	if got != code || (err == nil) != (code == 0) {
		t.Fatalf("exit %d: %v, want %d", got, err, code)
	}
	if bytes.Contains(out.Bytes(), []byte("322122598")) || bytes.Contains(out.Bytes(), []byte("Data\":")) {
		t.Fatal("raw capture leaked")
	}
	var reports []simulator.LiveReport
	d := json.NewDecoder(&out)
	for {
		var r simulator.LiveReport
		if err := d.Decode(&r); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if !r.Shadow || (code == 2 && r.Status == "complete") {
			t.Fatal(r)
		}
		reports = append(reports, r)
	}
	return reports
}

func TestLiveFeed(t *testing.T) {
	start, events, end := liveFixture(t)
	input := lines(t, start)
	for _, e := range events {
		input += lines(t, e)
	}
	input += lines(t, end)
	raw, err := os.ReadFile("../../simulator/sample-live.jsonl")
	if err != nil || input != string(raw) {
		t.Fatalf("sample drift: %v", err)
	}
	reports := compare(t, input, 0)
	if len(reports) != 8 || reports[0].Status != "ready" || reports[7].Status != "complete" || reports[7].Compared != 6 || reports[7].Next != 7 {
		t.Fatal(reports)
	}
	for i, r := range reports[1:7] {
		if r.Status != "match" || r.Sequence != uint64(i+1) || r.Next != r.Sequence+1 {
			t.Fatal(r)
		}
	}
	b, err := json.Marshal(reports)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("live-evidence %s", b)
}

func TestLiveDifferences(t *testing.T) {
	start, events, _ := liveFixture(t)
	x := events[1]
	x.Expected.Action.Kind = core.SendReply
	x.Expected.Action.MAC++
	x.Expected.Action.Data[59]++
	x.Expected.Replaced = 1
	x.Expected.Completed = 2
	x.Expected.Cancelled[0] = 3
	r := compare(t, lines(t, start, events[0], x, events[2], simulator.LiveEnd{Epoch: 1, Next: 4}), 1)
	fields := []string{"Action.Kind", "Action.MAC", "Action.Data", "Replaced", "Completed", "Cancelled"}
	if len(r) != 5 || r[2].Status != "difference" || !reflect.DeepEqual(r[2].Fields, fields) || r[3].Status != "match" || r[3].Fields != nil || r[4].Differences != 1 {
		t.Fatal(r)
	}
}

func TestLiveRecovery(t *testing.T) {
	start, events, _ := liveFixture(t)
	bind, req := events[0], events[1]
	next := start
	next.Epoch = 9
	fresh, again := bind, req
	fresh.Epoch, again.Epoch = 9, 9
	for _, seq := range []uint64{1, 2, 4, 1<<63 + 19} {
		late := events[2]
		late.Sequence = seq
		// A pending ticket and request cooldown must not leak into the new epoch.
		r := compare(t, lines(t, start, bind, req, late, events[2], next, fresh, again, simulator.LiveEnd{Epoch: 9, Next: 3}), 1)
		if len(r) != 9 || r[3].Status != "lost" || r[3].Next != 3 || r[3].Sequence != seq || r[4].Status != "discarded" || r[5].Status != "ready" || r[7].Status != "match" || r[8].Compared != 4 || r[8].Losses != 1 || r[8].Discarded != 2 || r[8].Differences != 0 {
			t.Fatal(r)
		}
	}
}

func TestLiveInvalid(t *testing.T) {
	start, events, end := liveFixture(t)
	bind, req := events[0], events[1]
	good := lines(t, start, bind)
	done := lines(t, simulator.LiveEnd{Epoch: 1, Next: 2})
	wrongEpoch := req
	wrongEpoch.Epoch = 2
	bad := req
	bad.Expected.Action.Kind = 7
	missing := req
	missing.Expected.Cancelled = nil
	outOfBounds := req
	outOfBounds.Input.Port = 1
	badBind := bind
	badBind.Input.Generation = 0
	wrongFirst := req
	wrongFirst.Sequence = 1
	lost := good + lines(t, bind)
	replacement := start
	replacement.Epoch = 2
	for _, input := range []string{
		"", good, good + strings.TrimSuffix(done, "\n"), good + done + "{}\n", good + done + "\n",
		lines(t, start, wrongFirst), lines(t, start, badBind), lines(t, start, start),
		good + lines(t, wrongEpoch), good + lines(t, bad), good + lines(t, missing), good + lines(t, outOfBounds),
		good + lines(t, end), lost + done, lost + lines(t, start), lost + lines(t, replacement, req),
		good + strings.Replace(lines(t, req), `"Sequence":2`, `"Sequence":2,"Sequence":2`, 1),
		good + strings.Repeat(" ", 64<<10) + done,
	} {
		compare(t, input, 2)
	}
}

func TestLiveCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := simulator.CompareLive(ctx, "", strings.NewReader(""), io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestLiveDisconnect(t *testing.T) {
	start, events, _ := liveFixture(t)
	reader, writer := io.Pipe()
	reader.Close()
	report, err := simulator.CompareLive(t.Context(), liveWorker(t), strings.NewReader(lines(t, start, events[0])), writer)
	if !errors.Is(err, io.ErrClosedPipe) || report.Status != "" {
		t.Fatal(report, err)
	}
}

func TestLivePortOrder(t *testing.T) {
	start, events, _ := liveFixture(t)
	port := start.Config.Ports[0]
	port.VRF = 9
	start.Config.Ports = append(start.Config.Ports, port)
	a, b := events[0], events[0]
	b.Sequence, b.Input.Port, b.Input.VRF = 2, 1, 9
	first, other := events[1], events[1]
	first.Sequence = 3
	other.Sequence, other.Input.Port, other.Input.VRF = 4, 1, 9
	r := compare(t, lines(t, start, a, b, first, other, simulator.LiveEnd{Epoch: 1, Next: 5}), 0)
	if len(r) != 6 || r[3].Port != 0 || r[4].Port != 1 || r[5].Compared != 4 {
		t.Fatal(r)
	}
	compare(t, lines(t, start, a, simulator.LiveEnd{Epoch: 1, Next: 2}), 2)
	other.Sequence = 2
	compare(t, lines(t, start, a, other), 2)
}
