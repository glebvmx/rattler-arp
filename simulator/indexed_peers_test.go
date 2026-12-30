package simulator

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

type indexedSnapshot struct {
	Now    uint64
	Action oracle.Action
	Cache  []resolverRow
}

// indexedReplay has already checked every field, row and length against
// oracle.Step. Retain the checked worker bytes so peers never exchange frames
// synthesized from expectations. Worker row order keeps the log deterministic.
func indexedPeer(t *testing.T, worker, phase string, tr Trace, kinds ...uint8) []indexedSnapshot {
	t.Helper()
	if len(tr.Events) != len(kinds) {
		t.Fatal("expected one action per indexed event")
	}
	out := bytes.NewBuffer(indexedReplay(t, worker, tr))
	le := binary.LittleEndian
	steps := make([]indexedSnapshot, len(kinds))
	for i, kind := range kinds {
		h := out.Next(21)
		if h[8] != kind {
			t.Fatalf("%s event %d got action %d, want %d", phase, i+1, h[8], kind)
		}
		step := &steps[i]
		step.Now = le.Uint64(h)
		step.Action = oracle.Action{Kind: kind, MAC: le.Uint64(h[9:])}
		if n := le.Uint32(h[17:]); n != 0 {
			step.Action.Data = bytes.Clone(out.Next(int(n)))
		}
		step.Cache = make([]resolverRow, le.Uint32(out.Next(4)))
		if err := binary.Read(out, le, step.Cache); err != nil {
			t.Fatal(err)
		}
	}
	record, err := json.Marshal(struct {
		Case, Phase string
		Trace       Trace
		Expected    []indexedSnapshot
	}{t.Name(), phase, tr, steps})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("indexed-evidence %s", record)
	return steps
}

func TestIndexedPeers(t *testing.T) {
	worker := workerPath(t)
	for _, vlan := range []uint16{65535, 100} {
		for _, strict := range []bool{false, true} {
			t.Run(fmt.Sprintf("vlan=%d/strict=%t", vlan, strict), func(t *testing.T) {
				testIndexedExchange(t, worker, vlan, strict)
			})
		}
	}
}

func testIndexedExchange(t *testing.T, worker string, vlan uint16, strict bool) {
	key := func(id uint8) oracle.Key {
		k := host(id)
		k.VLAN = vlan
		return k
	}
	ask := func(now uint64, id, addr uint8) oracle.Event {
		return oracle.Event{Kind: frameRequest, Now: now, Key: key(id), MAC: mac(addr), Data: target(2)}
	}
	query := func(now uint64, id uint8) oracle.Event {
		return oracle.Event{Kind: lookup, Now: now, Key: key(id)}
	}

	// A request generator supplies three sender IPs on one link. Address 1
	// later uses the MAC of 17. Address 33 tries the original MAC of 1.
	requests := Trace{
		TTL: 6, Capacity: 2, Strict: true,
		Trusted: []Binding{{key(18), mac(18)}, {key(2), mac(2)}},
		Events: []oracle.Event{
			{Kind: configureStatic, Key: key(18), MAC: mac(18)},
			ask(1, 1, 1), ask(3, 17, 17), ask(5, 1, 17), ask(6, 33, 1), ask(7, 17, 17),
		},
	}
	sent := indexedPeer(t, worker, "requests", requests, 0, 5, 5, 5, 5, 5)
	rx := func(now uint64, index int) oracle.Event {
		return oracle.Event{Kind: frameReceive, Now: now, Key: key(2), MAC: mac(2), Data: sent[index].Action.Data}
	}

	// Slot pressure denies 17 until the exact expiry of 1. Strict policy
	// rejects a new MAC even when that MAC belongs to another trusted key
	// in the same bucket. Only permissive learning renews the deadline.
	expires, current := uint64(11), mac(17)
	change, conflict := uint8(6), uint8(4)
	if strict {
		expires, current = 8, mac(1)
		change, conflict = 3, 3
	}
	server := Trace{
		TTL: 6, Capacity: 2, Strict: strict,
		Trusted: []Binding{{key(33), mac(33)}, {key(1), mac(1)}, {key(17), mac(17)}},
		Events: []oracle.Event{
			{Kind: configureStatic, Key: key(33), MAC: mac(33)},
			rx(2, 1), rx(4, 2), query(4, 1), query(4, 17), query(4, 33),
			rx(5, 3), query(5, 1), rx(6, 4), query(6, 33),
			query(expires-1, 1), query(expires, 1),
			rx(expires, 5), query(expires, 17), query(expires, 33),
			query(expires, 1), query(expires, 49),
			query(expires+6, 17), query(expires+6, 33),
		},
	}
	got := indexedPeer(t, worker, "pressure", server,
		0, 6, 3, 1, 2, 1, change, 1, conflict, 1, 1, 2, 6, 1, 1, 2, 2, 2, 1)
	if got[3].Action.MAC != mac(1) || got[7].Action.MAC != current || got[10].Action.MAC != current ||
		got[9].Action.MAC != mac(33) || got[13].Action.MAC != mac(17) || got[18].Action.MAC != mac(33) {
		t.Fatal("a colliding lookup returned the wrong MAC")
	}

	// Deliver the successful retry's reply to 17. The requester's static
	// neighbor 18 must remain distinct from 2, including after expiry.
	at := expires + 1
	requests.Events = append(requests.Events,
		oracle.Event{Kind: frameReceive, Now: at, Key: key(17), MAC: mac(17), Data: got[12].Action.Data},
		query(at, 2), query(at, 18), query(at, 34), query(at+6, 2), query(at+6, 18))
	done := indexedPeer(t, worker, "recovery", requests, 0, 5, 5, 5, 5, 5, 0, 1, 1, 2, 2, 1)
	for i := range sent {
		if !bytes.Equal(done[i].Action.Data, sent[i].Action.Data) {
			t.Fatalf("request %d changed during replay", i)
		}
	}
	if done[7].Action.MAC != mac(2) || done[11].Action.MAC != mac(18) {
		t.Fatal("wrong neighbor after the retry")
	}
}
