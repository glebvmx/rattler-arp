package simulator

import (
	"bytes"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

// Each exchange starts with real Ethernet requests from a single IPv4
// address. Some scenarios change the sender MAC while keeping that address.
type inspectionExchange struct {
	worker string
	client Trace
	server Trace
	port   oracle.Inspector
	sent   []oracle.Action
}

func startInspection(t *testing.T, worker string, vlan uint16, senders ...uint8) inspectionExchange {
	t.Helper()
	a, b := host(1), host(2)
	a.VLAN, b.VLAN = vlan, vlan
	x := inspectionExchange{
		worker: worker,
		client: Trace{TTL: 7, Capacity: 1, Strict: true, Trusted: []Binding{{b, mac(2)}}},
		server: Trace{TTL: 2000, Capacity: 1},
		port:   oracle.Inspector{Local: b, MAC: mac(2), Limit: 16},
	}
	var kinds []uint8
	for i, id := range senders {
		x.client.Events = append(x.client.Events, oracle.Event{
			Kind: frameRequest, Now: uint64(i + 1), Key: a, MAC: mac(id), Data: target(2),
		})
		kinds = append(kinds, 5)
	}
	x.sent = replayInspectionClient(t, worker, x.client, kinds...)
	return x
}

func (x inspectionExchange) rx(now uint64, request int) inspectionEvent {
	return inspectionEvent{Event: oracle.Event{
		Kind: frameReceive, Now: now, Key: x.port.Local, MAC: x.port.MAC, Data: x.sent[request].Data,
	}}
}

func (x inspectionExchange) lookup(now uint64) inspectionEvent {
	return inspectionEvent{Event: oracle.Event{Kind: lookup, Now: now, Key: x.client.Events[0].Key}}
}

func leaseUpdate(now, version uint64, rows ...oracle.Lease) inspectionEvent {
	return inspectionEvent{Event: oracle.Event{Kind: inspectionPublish, Now: now}, Version: version, Rows: rows}
}

// Replay the original sender trace with the final accepted reply. The
// requester must learn the server MAC and lose the hit exactly at its TTL.
func (x inspectionExchange) exchange(t *testing.T, events []inspectionEvent, kinds ...uint8) []oracle.Action {
	t.Helper()
	got := replayInspection(t, x.worker, x.server, x.port, events, kinds...)
	var reply []byte
	var at uint64
	for i, action := range got {
		if action.Kind == 6 {
			reply, at = action.Data, events[i].Event.Now+1
		}
	}
	if len(reply) != 60 {
		t.Fatal("missing Ethernet reply after recovery")
	}
	last := x.client.Events[len(x.client.Events)-1]
	x.client.Events = append(x.client.Events,
		oracle.Event{Kind: frameReceive, Now: at, Key: last.Key, MAC: last.MAC, Data: reply},
		oracle.Event{Kind: lookup, Now: at + x.client.TTL - 1, Key: x.port.Local},
		oracle.Event{Kind: lookup, Now: at + x.client.TTL, Key: x.port.Local})
	want := append(bytes.Repeat([]byte{5}, len(x.sent)), 0, 1, 2)
	done := replayInspectionClient(t, x.worker, x.client, want...)
	for i, request := range x.sent {
		if !bytes.Equal(request.Data, done[i].Data) {
			t.Fatalf("request %d changed on replay", i+1)
		}
	}
	if done[len(done)-2].MAC != x.port.MAC {
		t.Fatal("requester learned the wrong MAC")
	}
	return got
}

func TestInspectionPeers(t *testing.T) {
	worker := workerPath(t)
	t.Run("untrusted-expiry", func(t *testing.T) {
		x := startInspection(t, worker, 100, 1)
		a := x.client.Events[0].Key
		x.server.Strict, x.server.Trusted = true, []Binding{{a, mac(1)}}
		wrongPort := x.rx(6, 0)
		wrongPort.Event.Key.Interface++
		wrongTag := x.rx(7, 0)
		wrongTag.Event.Data = bytes.Clone(wrongTag.Event.Data)
		wrongTag.Event.Data[15] ^= 1
		// The cache entry learned at 8 is still fresh at 20, but the DHCP
		// lease is not. Renewal requires a fresh receive before a hit.
		got := x.exchange(t, []inspectionEvent{
			x.rx(3, 0), x.lookup(4),
			leaseUpdate(5, 1, oracle.Lease{Key: a, MAC: mac(1), Until: 20}),
			wrongPort, wrongTag, x.rx(8, 0), x.lookup(19), x.lookup(20), x.rx(20, 0),
			leaseUpdate(21, 2, oracle.Lease{Key: a, MAC: mac(1), Until: 50}),
			x.lookup(21), x.rx(22, 0), x.lookup(22),
		}, 3, 2, 0, 3, 3, 6, 1, 2, 3, 0, 2, 6, 1)
		if !bytes.Equal(got[11].Data, frameBytes(t, toLocal+vlan100+peerReply)) {
			t.Fatal("unexpected tagged reply after renewal")
		}
	})

	t.Run("replacement-revocation", func(t *testing.T) {
		x := startInspection(t, worker, 65535, 1, 4)
		a := x.client.Events[0].Key
		old := oracle.Lease{Key: a, MAC: mac(1), Until: 100}
		next := oracle.Lease{Key: a, MAC: mac(4), Until: 100}
		got := x.exchange(t, []inspectionEvent{
			leaseUpdate(3, 1, old), x.rx(4, 0), x.lookup(4), x.rx(5, 1),
			leaseUpdate(6, 2, next), x.lookup(6), leaseUpdate(7, 1, old),
			x.rx(8, 0), x.rx(9, 1), x.lookup(10),
			// Duplicates invalidate the whole new snapshot and fence version 3.
			leaseUpdate(11, 3, next, next), x.lookup(11), x.rx(12, 1), leaseUpdate(13, 3, next),
			leaseUpdate(14, 4, next), x.rx(15, 1),
			// Explicit withdrawal must also prevent rollback to a valid table.
			leaseUpdate(16, 5), x.lookup(16), leaseUpdate(17, 4, next), x.rx(18, 1),
			leaseUpdate(19, 6, next), x.rx(20, 1), x.lookup(21),
		}, 0, 6, 1, 3, 0, 2, 3, 3, 6, 1, 3, 2, 3, 3, 0, 6, 0, 2, 3, 3, 0, 6, 1)
		if got[2].MAC != old.MAC || got[9].MAC != next.MAC || got[22].MAC != next.MAC {
			t.Fatal("inspected cache did not follow the MAC replacement")
		}
	})

	t.Run("trusted-strict", func(t *testing.T) {
		x := startInspection(t, worker, 100, 4, 1)
		x.port.Trusted = true
		x.server.Strict = true
		x.server.Trusted = []Binding{{x.client.Events[0].Key, mac(1)}}
		got := x.exchange(t, []inspectionEvent{
			x.rx(3, 0), x.lookup(4), x.rx(5, 1), x.rx(6, 0), x.lookup(7),
		}, 3, 2, 6, 3, 1)
		if got[4].MAC != mac(1) {
			t.Fatal("trusted ingress bypassed strict policy")
		}
	})

	t.Run("trusted-static", func(t *testing.T) {
		x := startInspection(t, worker, 65535, 1)
		x.port.Trusted = true
		a := x.client.Events[0].Key
		got := x.exchange(t, []inspectionEvent{
			{Event: oracle.Event{Kind: configureStatic, Now: 3, Key: a, MAC: mac(4)}},
			leaseUpdate(4, 1), x.rx(5, 0), x.lookup(6),
			{Event: oracle.Event{Kind: removeStatic, Now: 7, Key: a}},
			x.lookup(7), x.rx(8, 0), x.lookup(9),
		}, 0, 0, 4, 1, 0, 2, 6, 1)
		if got[3].MAC != mac(4) || got[7].MAC != mac(1) {
			t.Fatal("only administrative removal may release the static binding")
		}
	})

	t.Run("rate-recovery", func(t *testing.T) {
		x := startInspection(t, worker, 100, 1)
		x.port.Trusted, x.port.Limit = true, 1
		bad := x.rx(3, 0)
		bad.Event.Data = bad.Event.Data[:59]
		// A malformed frame spends the only allowance in the first second.
		// Publishing a new table cannot replenish it before the boundary.
		x.exchange(t, []inspectionEvent{
			bad, leaseUpdate(998, 1), x.rx(999, 0), x.lookup(999),
			x.rx(1000, 0), x.rx(1001, 0), x.lookup(1001),
		}, 3, 0, 3, 2, 6, 3, 1)
	})
}
