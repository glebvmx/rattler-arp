package core_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"sync"
	"testing"

	"github.com/glebvmx/rattler-arp/core"
	"github.com/glebvmx/rattler-arp/simulator"
)

func worker(t *testing.T) string {
	t.Helper()
	w := os.Getenv("ARP_WORKER")
	if w == "" {
		t.Skip("requires ARP_WORKER")
	}
	return w
}

func open(t *testing.T, cfg core.Config) *core.Runtime {
	t.Helper()
	rt, err := core.Open(t.Context(), worker(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rt.Close(); err != nil {
			t.Error(err)
		}
	})
	return rt
}

func step(t *testing.T, rt *core.Runtime, x core.Input) core.Snapshot {
	t.Helper()
	got, err := rt.Step(t.Context(), x)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func record(t *testing.T, name string, events []core.Input, results []core.Snapshot) {
	t.Helper()
	b, err := json.Marshal(struct {
		Case    string
		Events  []core.Input
		Results []core.Snapshot
	}{name, events, results})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("sdk-evidence %s", b)
}

func TestSDKReplay(t *testing.T) {
	for _, name := range []string{"sample-core", "core-linux"} {
		t.Run(name, func(t *testing.T) {
			w := worker(t)
			f, err := os.Open("../simulator/" + name + ".json")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			c, err := simulator.ReadCoreCapture(f)
			if err != nil {
				t.Fatal(err)
			}
			tr := c.Trace
			batch, err := simulator.CompareCore(t.Context(), w, c)
			if err != nil {
				t.Fatal(err)
			}
			rt := open(t, core.Config{TTL: tr.TTL, Capacity: tr.Capacity, Ports: tr.Ports})
			var results []core.Snapshot
			for i, x := range tr.Events {
				got := step(t, rt, x)
				if len(batch.Differences) != 0 || !reflect.DeepEqual(got, batch.Snapshots[i]) {
					t.Fatalf("event %d: %+v", i, got)
				}
				results = append(results, got)
			}
			record(t, name, tr.Events, results)
		})
	}
}

func TestSDKPeers(t *testing.T) {
	for _, v := range []struct {
		name string
		vlan uint16
	}{{"untagged", core.Untagged}, {"tagged", 100}} {
		t.Run(v.name, func(t *testing.T) {
			ports := []core.Port{{VRF: 7, Interface: 1, VLAN: v.vlan, Peers: []uint32{2}}, {VRF: 7, Interface: 2, VLAN: v.vlan, Peers: []uint32{1}}}
			rt := open(t, core.Config{TTL: 1000, Capacity: 2, Ports: ports})
			var events []core.Input
			var results []core.Snapshot
			send := func(x core.Input, kind uint8) core.Snapshot {
				t.Helper()
				got := step(t, rt, x)
				if got.Result.Action.Kind != kind {
					t.Fatalf("event %d got %+v", len(events), got)
				}
				events = append(events, x)
				results = append(results, got)
				return got
			}
			a := core.Input{VRF: 7, Generation: 1, Revision: 1, Event: core.Event{Kind: core.Bind, Key: core.Key{Interface: 1, VLAN: v.vlan, IP: 1}, MAC: 0x020000000001}}
			b := a
			b.Port = 1
			b.Event.Key.Interface, b.Event.Key.IP, b.Event.MAC = 2, 2, 0x020000000002
			send(a, core.OK)
			send(b, core.OK)
			request := a
			request.Event.Kind, request.Event.Key.IP = core.Resolve, 2
			request.Event.Data = core.ResolveData(1, 11)
			frame := send(request, core.SendRequest).Result.Action.Data
			b.Event.Kind, b.Event.Data, b.Event.Now = core.Receive, frame, 1
			reply := send(b, core.SendReply).Result.Action.Data
			rx := a
			rx.Event.Kind, rx.Event.Data, rx.Event.Now = core.Receive, reply, 2
			rx.Generation = 2
			if got := send(rx, core.Rejected); got.Now != 0 || len(got.Cache) != 0 {
				t.Fatal("stale frame mutated state")
			}
			rx.Generation = 1
			send(rx, core.OK)
			request.Event.Now, request.Event.Data = 3, core.ResolveData(1, 0)
			if got := send(request, core.Hit); got.Result.Completed != 11 || got.Result.Action.MAC != b.Event.MAC {
				t.Fatal(got)
			}
			request.Event.Now, request.Event.Data = 2000, core.ResolveData(1, 12)
			send(request, core.SendRequest)
			a.Event.Kind = core.Fence
			if got := send(a, core.OK); got.Core.Active || got.Result.Cancelled[0] != 12 {
				t.Fatal(got)
			}
			a.Event.Kind, a.Event.Now, a.Generation = core.Bind, 2001, 2
			if got := send(a, core.OK); !got.Core.Active || got.Core.Slots[0].High != 12 {
				t.Fatal(got)
			}
			send(request, core.Rejected)
			record(t, v.name, events, results)
		})
	}
}

func TestSDKLifetime(t *testing.T) {
	cfg := core.Config{TTL: 1000, Capacity: 2, Ports: []core.Port{{Interface: 1, Peers: []uint32{2}}, {VRF: 1, Interface: 1, Peers: []uint32{2}}}}
	rt := open(t, cfg)
	cfg.Ports[0].Peers[0] = 99
	bind := core.Input{Generation: 1, Revision: 1, Strict: true, Trusted: []core.Binding{{IP: 2, MAC: 4}}, Event: core.Event{Kind: core.Bind, Key: core.Key{Interface: 1, IP: 1}, MAC: 2}}
	got := step(t, rt, bind)
	if !got.Core.Active || len(got.Trusted) != 1 {
		t.Fatal(got)
	}
	got.Core.Slots[0].High = 123
	got.Trusted[0].MAC = 99
	bind.Trusted[0].MAC = 99
	if _, err := rt.Step(t.Context(), core.Input{Port: 2}); !errors.Is(err, core.ErrInput) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := rt.Step(ctx, bind); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	x := core.Input{Generation: 1, Revision: 1, Event: core.Event{Kind: core.Lookup, Key: core.Key{Interface: 1, IP: 2}}}
	other := x
	other.Port, other.VRF = 1, 1
	if step(t, rt, other).Result.Action.Kind != core.Rejected {
		t.Fatal("VRF leak")
	}
	for i := range 4097 {
		x.Event.Now = uint64(i)
		got = step(t, rt, x)
		if got.Now != uint64(i) || got.Trusted[0].MAC != 4 || got.Core.Slots[0].High != 0 {
			t.Fatal(got)
		}
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			snap, err := rt.Step(t.Context(), x)
			if err != nil || snap.Result.Action.Kind != core.Miss {
				t.Errorf("%+v %v", snap, err)
			}
		}()
	}
	wg.Wait()
	bind.Event.Kind, bind.Revision = core.Update, 2
	if got := step(t, rt, bind); got.Core.Active || got.Core.Revision != 2 || got.Result.Action.Kind != core.Rejected {
		t.Fatal(got)
	}
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Step(t.Context(), x); !errors.Is(err, core.ErrClosed) {
		t.Fatal(err)
	}
}

func TestSDKLimits(t *testing.T) {
	cfg := core.Config{TTL: 1000, Capacity: 64, Ports: make([]core.Port, 32)}
	for i := range cfg.Ports {
		p := core.Port{Interface: uint32(i + 1), VLAN: 4094}
		for j := range 16 {
			p.Peers = append(p.Peers, uint32(j+2))
		}
		cfg.Ports[i] = p
	}
	rt := open(t, cfg)
	x := core.Input{Port: 31, Generation: 1, Revision: 1, Event: core.Event{Kind: core.Bind, Key: core.Key{Interface: 32, VLAN: 4094, IP: 1}, MAC: 2}}
	for j := range 64 {
		x.Trusted = append(x.Trusted, core.Binding{IP: uint32(j + 2), MAC: uint64(j + 4)})
	}
	policy := x.Trusted
	if got := step(t, rt, x); !got.Core.Active || len(got.Trusted) != 64 {
		t.Fatal("full policy rejected")
	}
	x.Trusted = nil
	x.Event.Kind = core.InstallStatic
	for i, b := range policy {
		x.Event.Key.IP, x.Event.MAC = b.IP, b.MAC
		if got := step(t, rt, x); got.Result.Action.Kind != core.OK || len(got.Cache) != i+1 {
			t.Fatalf("entry %d: %+v", i, got)
		}
	}
	x.Event = core.Event{Kind: core.Receive, Key: core.Key{Interface: 32, VLAN: 4094, IP: 1}, MAC: 2, Data: make([]byte, 2049)}
	if _, err := rt.Step(t.Context(), x); !errors.Is(err, core.ErrInput) {
		t.Fatal(err)
	}
	x.Event.Data = x.Event.Data[:2048]
	got := step(t, rt, x)
	if got.Result.Action.Kind != core.Rejected || len(got.Cache) != 64 || len(got.Core.Slots) != 16 || len(got.Trusted) != 64 {
		t.Fatal("full snapshot lost")
	}
}
