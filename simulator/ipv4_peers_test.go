package simulator

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

type ipv4PeerSnapshot struct {
	Now    uint64
	Action oracle.Action
	Cache  []resolverRow
}

// RunIPv4 checks the worker's clock, actions and cache at each step. Keep
// the Go snapshots for replay and pass only worker actions to the next peer.
func ipv4Peer(t *testing.T, worker, phase string, tr Trace, kinds ...uint8) []oracle.Action {
	t.Helper()
	actual, err := RunIPv4(t.Context(), worker, tr)
	if err != nil {
		t.Fatalf("%s: %v", phase, err)
	}
	if len(actual) != len(tr.Events) || len(actual) != len(kinds) {
		t.Fatalf("%s: %d events, %d actions, %d expected", phase, len(tr.Events), len(actual), len(kinds))
	}
	s := oracle.State{TTL: tr.TTL, Capacity: tr.Capacity, Strict: tr.Strict, Trusted: make(map[oracle.Key]uint64)}
	for _, b := range tr.Trusted {
		s.Trusted[b.Key] = b.MAC
	}
	expected := make([]ipv4PeerSnapshot, len(actual))
	for i, e := range tr.Events {
		var want oracle.Action
		s, want = oracle.IPv4Step(s, e)
		got := actual[i]
		if got.Kind != kinds[i] || got.Kind != want.Kind || got.MAC != want.MAC || !bytes.Equal(got.Data, want.Data) {
			t.Fatalf("%s event %d got %+v, oracle %+v, expected kind %d", phase, i+1, got, want, kinds[i])
		}
		// Each peer has a single cache slot, so row order is deterministic.
		rows := make([]resolverRow, 0, len(s.Cache))
		for key, entry := range s.Cache {
			rows = append(rows, resolverRow{Key: key, Entry: entry})
		}
		expected[i] = ipv4PeerSnapshot{Now: s.Now, Action: want, Cache: rows}
	}
	record, err := json.Marshal(struct {
		Case, Phase string
		Trace       Trace
		Expected    []ipv4PeerSnapshot
		Actual      []oracle.Action
	}{t.Name(), phase, tr, expected, actual})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("ipv4-evidence %s", record)
	return actual
}

func TestIPv4Peers(t *testing.T) {
	worker := workerPath(t)
	for _, vlan := range []uint16{65535, 0, 4094} {
		for _, strict := range []bool{false, true} {
			t.Run(fmt.Sprintf("vlan=%d/strict=%t", vlan, strict), func(t *testing.T) {
				testIPv4Exchange(t, worker, vlan, strict)
			})
		}
	}
}

func testIPv4Exchange(t *testing.T, worker string, vlan uint16, strict bool) {
	local, peer := host(1), host(2)
	local.VLAN, peer.VLAN = vlan, vlan
	header, offset := untagged, 14
	switch vlan {
	case 0:
		header, offset = "810000000806", 18
	case 4094:
		header, offset = "81000ffe0806", 18
	}
	ask := func(now uint64, addr uint8) oracle.Event {
		return oracle.Event{Kind: frameRequest, Now: now, Key: local, MAC: mac(addr), Data: target(2)}
	}
	client := Trace{
		TTL: 4, Capacity: 1, Strict: strict, Trusted: []Binding{{peer, mac(2)}},
		Events: []oracle.Event{
			{Kind: request, Now: 100, Key: local, MAC: mac(1), Data: target(2)},
			{Kind: announce, Now: 100, Key: local, MAC: mac(1)},
			ask(1, 1), {Kind: frameAnnounce, Now: 2, Key: local, MAC: mac(1)},
			ask(3, 3), ask(5, 3), ask(9, 1),
		},
	}
	sent := ipv4Peer(t, worker, "requests", client, 3, 3, 5, 7, 5, 5, 5)
	if !bytes.Equal(sent[2].Data, frameBytes(t, fromLocal+header+localRequest)) ||
		!bytes.Equal(sent[3].Data, frameBytes(t, fromLocal+header+localAnnounce)) ||
		!bytes.Equal(sent[6].Data, sent[2].Data) {
		t.Fatal("request, announcement or retry differs from the Ethernet vector")
	}

	rx := func(now uint64, frame []byte) oracle.Event {
		return oracle.Event{Kind: frameReceive, Now: now, Key: peer, MAC: mac(2), Data: frame}
	}
	query := func(now uint64) oracle.Event {
		return oracle.Event{Kind: lookup, Now: now, Key: local}
	}
	first := sent[2].Data
	forged := bytes.Clone(first)
	forged[11] ^= 2 // Ethernet source differs from ARP SHA.
	invalid := local
	invalid.Interface = 0
	server := Trace{
		TTL: 4, Capacity: 1, Strict: strict, Trusted: []Binding{{local, mac(1)}},
		Events: []oracle.Event{
			rx(1, first),
			// Invalid envelopes preserve the learned binding and clock.
			{Kind: receive, Now: 100, Key: peer, MAC: mac(2), Data: first[offset : offset+28]},
			rx(100, first[:59]), {Kind: lookup, Now: 100, Key: invalid}, query(1),
			// A well-sized forgery advances the clock, so the old lookup fails.
			rx(2, forged), query(1), rx(3, sent[3].Data),
			rx(4, sent[4].Data), query(4),
			{Kind: configureStatic, Now: 5, Key: local, MAC: mac(1)},
			rx(6, sent[5].Data), query(9),
			{Kind: removeStatic, Now: 9, Key: local}, query(9), rx(10, sent[6].Data),
		},
	}
	change, pinned, current := uint8(6), uint8(4), mac(3)
	if strict {
		change, pinned, current = 3, 3, mac(1)
	}
	replies := ipv4Peer(t, worker, "admission", server,
		6, 3, 3, 3, 1, 3, 3, 0, change, 1, 0, pinned, 1, 0, 2, 6)
	if replies[4].MAC != mac(1) || replies[9].MAC != current || replies[12].MAC != mac(1) {
		t.Fatal("unexpected binding after envelope rejection, MAC change or static conflict")
	}
	reply := replies[15].Data
	if !bytes.Equal(reply, frameBytes(t, toLocal+header+peerReply)) || !bytes.Equal(reply, replies[0].Data) {
		t.Fatal("initial or retry reply differs from the Ethernet vector")
	}

	// A raw copy of the reply cannot seed the cache. Only its complete
	// Ethernet frame reaches the requester, with expiry exactly at t=15.
	client.Events = append(client.Events,
		oracle.Event{Kind: receive, Now: 100, Key: local, MAC: mac(1), Data: reply[offset : offset+28]},
		oracle.Event{Kind: lookup, Now: 10, Key: peer},
		oracle.Event{Kind: frameReceive, Now: 11, Key: local, MAC: mac(1), Data: reply},
		oracle.Event{Kind: lookup, Now: 14, Key: peer},
		oracle.Event{Kind: lookup, Now: 15, Key: peer},
		oracle.Event{Kind: tick, Now: 15},
		oracle.Event{Kind: lookup, Now: 15, Key: peer})
	done := ipv4Peer(t, worker, "recovery", client, 3, 3, 5, 7, 5, 5, 5, 3, 2, 0, 1, 2, 0, 2)
	for i := range sent {
		if !bytes.Equal(done[i].Data, sent[i].Data) {
			t.Fatalf("outgoing bytes changed at event %d during replay", i+1)
		}
	}
	if done[10].MAC != mac(2) {
		t.Fatal("wrong neighbor after retry")
	}
}

// Replay only the Ethernet decisions in the independently captured Linux
// exchange. V1 has no tickets, so use Request and Lookup for submit and poll.
func TestIPv4LinuxTrace(t *testing.T) {
	worker := workerPath(t)
	f, err := os.Open("core-linux.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c, err := ReadCoreCapture(f)
	if err != nil || len(c.Trace.Events) != 6 {
		t.Fatalf("expected the six-event LAN reference: %v", err)
	}
	e := c.Trace.Events
	local, peer := e[0].Event, e[1].Event
	tr := Trace{TTL: c.Trace.TTL, Capacity: c.Trace.Capacity, Events: []oracle.Event{
		peer,
		{Kind: frameRequest, Now: e[2].Event.Now, Key: local.Key, MAC: local.MAC, Data: target(2)},
		e[3].Event,
		{Kind: lookup, Now: e[4].Event.Now, Key: peer.Key},
		e[5].Event,
	}}
	actual := ipv4Peer(t, worker, "linux", tr, 2, 5, 0, 1, 6)
	for i, got := range actual {
		a := c.Expected[i+1].Action
		if a.Kind != got.Kind || a.MAC != got.MAC || !bytes.Equal(a.Data, got.Data) {
			t.Fatalf("LAN action %d got %+v, expected %+v", i+1, got, a)
		}
	}
}
