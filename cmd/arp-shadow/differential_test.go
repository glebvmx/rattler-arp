package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/glebvmx/rattler-arp/core"
	"github.com/glebvmx/rattler-arp/simulator"
)

func lan(t *testing.T) ([]byte, simulator.CoreCapture) {
	t.Helper()
	b, err := os.ReadFile("../../simulator/core-linux.json")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(b)) != "9049936df2e3327f5959ddd547cacab842f7b5e58fa2d224afe8048b5c38f6dc" {
		t.Fatal("changed LAN reference")
	}
	c, err := simulator.ReadCoreCapture(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return b, c
}

func encodeDiff(t *testing.T, x any) []byte {
	t.Helper()
	b, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDiffInvalid(t *testing.T) {
	b, c := lan(t)
	bad := [][]byte{b[:len(b)-3], append(bytes.Clone(b), '0'), bytes.Replace(b, []byte("sanitized"), []byte("live"), 1)}
	c.Trace.Events[0].Event.Kind = core.Lookup
	bad = append(bad, encodeDiff(t, c))
	c.Trace.Events[0].Event.Kind = core.Bind
	p := c.Trace.Ports[0]
	p.VRF++
	c.Trace.Ports = append(c.Trace.Ports, p)
	bad = append(bad, encodeDiff(t, c))
	const invalid = "invalid differential capture"
	want := []string{invalid, invalid, invalid, "event 1: expected initial bind", "port 1: missing initial bind"}
	for i, raw := range bad {
		var out bytes.Buffer
		code, err := runDiff(t.Context(), "", bytes.NewReader(raw), &out)
		if code != 2 || err == nil || err.Error() != want[i] || out.Len() != 0 {
			t.Fatal(code, err)
		}
	}
}

func TestDiffFailures(t *testing.T) {
	b, c := lan(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		ctx    context.Context
		worker string
	}{{ctx, liveWorker(t)}, {t.Context(), "/missing-worker"}} {
		var out bytes.Buffer
		if code, err := runDiff(tc.ctx, tc.worker, bytes.NewReader(b), &out); code != 2 || err == nil || out.Len() != 0 {
			t.Fatal(code, err)
		}
	}
	// Change all six reference fields, including only padding in the frame.
	c.Expected[2].Action.Data[59] ^= 1
	c.Expected[4].Action.Kind = core.Miss
	c.Expected[4].Action.MAC++
	c.Expected[4].Completed = 1<<63 + 7
	c.Expected[4].Replaced = 2
	c.Expected[4].Cancelled[0] = 3
	var out bytes.Buffer
	raw := encodeDiff(t, c)
	code, err := runDiff(t.Context(), liveWorker(t), bytes.NewReader(raw), &out)
	want := simulator.DifferentialReport{Shadow: true, Source: c.Source, Compared: 6, WorkerSHA256: core.WorkerSHA256, CaptureSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)),
		Differences: []simulator.DecisionDifference{
			{Event: 3, Kind: core.Resolve, ExpectedAction: core.SendRequest, ProposedAction: core.SendRequest, Fields: []string{"Action.Data"}},
			{Event: 5, Kind: core.Resolve, ExpectedAction: core.Miss, ProposedAction: core.Hit, Fields: []string{"Action.Kind", "Action.MAC", "Replaced", "Completed", "Cancelled"}},
		}}
	if code != 1 || err == nil || !bytes.Equal(out.Bytes(), append(encodeDiff(t, want), '\n')) {
		t.Fatal(code, err, out.String())
	}
}

// Build expectations from explicit ticket/timer rules and separately
// recorded Linux frames. Neither replay engine supplies expected outcomes.
func TestDifferential(t *testing.T) {
	worker := liveWorker(t)
	for _, name := range []string{"renewal", "retry", "timeout", "move", "policy"} {
		t.Run(name, func(t *testing.T) {
			raw, c := lan(t)
			bind, lookup, resolve, reply, poll := c.Trace.Events[0], c.Trace.Events[1], c.Trace.Events[2], c.Trace.Events[3], c.Trace.Events[4]
			ok, miss, request, hit := c.Expected[0], c.Expected[1], c.Expected[2], c.Expected[4]
			rejected := ok
			rejected.Action.Kind = core.Rejected
			cancelled := ok
			cancelled.Cancelled = []uint64{1}
			warm := hit
			warm.Completed = 0
			if name != "renewal" {
				c.Source = "synthetic"
				c.Trace.Events = nil
				c.Expected = nil
				add := func(now uint64, x core.Input, r core.Result) {
					x.Event.Now = now
					c.Trace.Events = append(c.Trace.Events, x)
					c.Expected = append(c.Expected, r)
				}
				add(1, bind, ok)
				add(2, lookup, miss)
				add(3, resolve, request)
				switch name {
				case "retry":
					// Lose the first request. A replacement cannot advance the retry.
					replacement := resolve
					replacement.Event.Data = core.ResolveData(bind.Event.Key.IP, 2)
					replaced := ok
					replaced.Replaced = 1
					add(1002, replacement, replaced)
					add(1003, poll, request)
					peer := bind
					peer.Port = 1
					peer.Event.Key.Interface = 778
					peer.Event.Key.IP = lookup.Event.Key.IP
					peer.Event.MAC = hit.Action.MAC
					c.Trace.Ports = append(c.Trace.Ports, core.Port{Interface: 778, VLAN: 100, Peers: []uint32{bind.Event.Key.IP}})
					add(1003, peer, ok)
					// Feed the actual request and reply to opposite endpoints, after
					// verifying each against the pre-existing LAN bytes.
					steps, err := simulator.RunCore(t.Context(), worker, c.Trace)
					if err != nil {
						t.Fatal(err)
					}
					frame := steps[4].Result.Action.Data
					if !bytes.Equal(frame, request.Action.Data) {
						t.Fatal("retry frame changed")
					}
					peer.Event.Kind = core.Receive
					peer.Event.Data = frame
					add(1004, peer, core.Result{Action: core.Action{Kind: core.SendReply, Data: reply.Event.Data}, Cancelled: []uint64{0}})
					steps, err = simulator.RunCore(t.Context(), worker, c.Trace)
					if err != nil {
						t.Fatal(err)
					}
					received := steps[len(steps)-1].Result.Action.Data
					if !bytes.Equal(received, reply.Event.Data) {
						t.Fatal("peer reply changed")
					}
					reply.Event.Data = received
					add(1005, reply, ok)
					hit.Completed = 2
					add(1006, poll, hit)
					add(1007, poll, ok)
					add(31004, lookup, warm)
					add(31005, lookup, miss)
				case "timeout":
					add(1002, poll, ok)
					add(1003, poll, request)
					add(2003, poll, request)
					add(3002, poll, ok)
					expired := miss
					expired.Completed = 1
					add(3003, poll, expired)
					add(3004, reply, ok)
					add(3005, poll, ok)
					add(3006, lookup, warm)
				case "move":
					fence := bind
					fence.Event.Kind = core.Fence
					add(4, fence, cancelled)
					dst := c.Trace.Ports[0]
					dst.VRF = 7
					c.Trace.Ports = append(c.Trace.Ports, dst)
					move := func(x core.Input) core.Input { x.Port = 1; x.VRF = dst.VRF; return x }
					add(5, move(bind), ok)
					add(6, reply, rejected)
					add(7, move(lookup), miss)
					add(8, move(reply), ok)
					add(9, move(lookup), warm)
					add(10, move(fence), ok)
					bind.Generation = 2
					add(11, bind, ok)
					add(12, reply, rejected)
					lookup.Generation = 2
					add(13, lookup, miss)
					resolve.Generation = 2
					add(14, resolve, rejected)
				case "policy":
					update := bind
					update.Event.Kind = core.Update
					update.Strict = true
					update.Revision = 2
					add(4, update, cancelled)
					add(5, reply, rejected)
					reply.Revision = 2
					add(6, reply, rejected)
					update.Revision = 3
					update.Trusted = []core.Binding{{IP: lookup.Event.Key.IP, MAC: hit.Action.MAC}}
					add(7, update, ok)
					reply.Revision = 3
					add(8, reply, ok)
					lookup.Revision = 3
					add(9, lookup, warm)
					update.Revision = 4
					update.Trusted = nil
					add(10, update, ok)
					lookup.Revision = 4
					add(11, lookup, miss)
					poll.Revision = 4
					add(12, poll, ok)
				}
				raw = encodeDiff(t, c)
			}
			batch, err := simulator.CompareCore(t.Context(), worker, c)
			if err != nil || len(batch.Differences) != 0 {
				t.Fatal(err, batch.Differences)
			}
			var out bytes.Buffer
			code, err := runDiff(t.Context(), worker, bytes.NewReader(raw), &out)
			want := simulator.DifferentialReport{Shadow: true, Source: c.Source, Compared: len(c.Expected), WorkerSHA256: core.WorkerSHA256, CaptureSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Differences: []simulator.DecisionDifference{}}
			if code != 0 || err != nil || !bytes.Equal(out.Bytes(), append(encodeDiff(t, want), '\n')) {
				t.Fatal(code, err, out.String())
			}
			// Run the same events and logical times through the streaming path.
			var feed, results bytes.Buffer
			enc := json.NewEncoder(&feed)
			emit := func(v any) {
				if err := enc.Encode(v); err != nil {
					t.Fatal(err)
				}
			}
			emit(simulator.LiveStart{Version: 1, Epoch: 1, Source: c.Source, Config: core.Config{Ports: c.Trace.Ports, TTL: c.Trace.TTL, Capacity: c.Trace.Capacity}})
			for i, x := range c.Trace.Events {
				emit(simulator.LiveEvent{Epoch: 1, Sequence: uint64(i + 1), Input: x, Expected: c.Expected[i]})
			}
			emit(simulator.LiveEnd{Epoch: 1, Next: uint64(len(c.Expected) + 1)})
			final, err := simulator.CompareLive(t.Context(), worker, &feed, &results)
			if err != nil || final.Compared != uint64(want.Compared) || final.Differences != 0 || final.Status != "complete" {
				t.Fatal(err, final)
			}
			t.Logf("diff-evidence %s", encodeDiff(t, struct {
				Case      string
				Capture   simulator.CoreCapture
				Report    simulator.DifferentialReport
				Snapshots []simulator.CoreSnapshot
			}{name, c, want, batch.Snapshots}))
		})
	}
}
