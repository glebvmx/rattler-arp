package simulator

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

// Append a new delivery to a peer's input and replay from the original
// configuration. A later phase must reproduce all earlier worker proposals.
type shadowPeer struct {
	trace  CoreTrace
	kinds  []uint8
	prefix []CoreSnapshot
}

func shadowPeerNew(ports ...oracle.CorePort) *shadowPeer {
	return &shadowPeer{trace: CoreTrace{Version: 1, TTL: 100, Capacity: 1, Ports: ports}}
}

func (p *shadowPeer) add(x oracle.CoreEvent, want uint8) int {
	p.trace.Events = append(p.trace.Events, x)
	p.kinds = append(p.kinds, want)
	return len(p.kinds) - 1
}

func (p *shadowPeer) replay(t *testing.T, worker, phase string) []CoreSnapshot {
	t.Helper()
	steps, err := RunCore(t.Context(), worker, p.trace)
	if err != nil {
		t.Fatalf("%s: %v", phase, err)
	}
	if len(steps) != len(p.kinds) {
		t.Fatalf("%s: got %d snapshots for %d events", phase, len(steps), len(p.kinds))
	}
	for i, want := range p.kinds {
		if got := steps[i].Result.Action.Kind; got != want {
			t.Fatalf("%s event %d: got action %d, want %d", phase, i+1, got, want)
		}
		if i < len(p.prefix) && !reflect.DeepEqual(steps[i], p.prefix[i]) {
			t.Fatalf("%s event %d changed on replay", phase, i+1)
		}
	}
	p.prefix = steps
	record, err := json.Marshal(struct {
		Case, Phase string
		Trace       CoreTrace
		Expected    []CoreSnapshot
	}{t.Name(), phase, p.trace, steps})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("core-evidence %s", record)
	return steps
}

func shadowPeerBind(port uint16, p oracle.CorePort, id uint8) oracle.CoreEvent {
	local := oracle.Key{Interface: p.Interface, VLAN: p.VLAN, IP: host(id).IP}
	return oracle.CoreEvent{Port: port, VRF: p.VRF, Generation: 1, Revision: 1,
		Event: oracle.Event{Kind: oracle.CoreBind, Key: local, MAC: mac(id)}}
}

// Preserve the external delivery stamp independently of the current binding.
func shadowPeerInput(stamp oracle.CoreEvent, e oracle.Event) oracle.CoreEvent {
	stamp.Strict, stamp.Trusted, stamp.Event = false, nil, e
	return stamp
}

func shadowPeerReceive(stamp oracle.CoreEvent, now uint64, frame []byte) oracle.CoreEvent {
	return shadowPeerInput(stamp, resolverReceive(stamp.Event.Key, stamp.Event.MAC, now, frame))
}

func shadowPeerKey(stamp oracle.CoreEvent, id uint8) oracle.Key {
	k := stamp.Event.Key
	k.IP = host(id).IP
	return k
}

func shadowPeerResolve(stamp oracle.CoreEvent, id uint8, now, ticket uint64) oracle.CoreEvent {
	// Host 1 owns all resolver submissions in these exchanges.
	return shadowPeerInput(stamp, resolveEvent(shadowPeerKey(stamp, id), now, ticket))
}

func shadowPeerLookup(stamp oracle.CoreEvent, id uint8, now uint64) oracle.CoreEvent {
	return shadowPeerInput(stamp, oracle.Event{Kind: lookup, Now: now, Key: shadowPeerKey(stamp, id)})
}

func TestCorePeers(t *testing.T) {
	worker := workerPath(t)
	for _, vlan := range []uint16{65535, 100} {
		for _, strict := range []bool{false, true} {
			t.Run(fmt.Sprintf("vlan=%d/strict=%t", vlan, strict), func(t *testing.T) {
				shadowPeerExchange(t, worker, vlan, strict)
			})
		}
	}
	t.Run("move", func(t *testing.T) { shadowPeerMove(t, worker) })
}

func shadowPeerExchange(t *testing.T, worker string, vlan uint16, strict bool) {
	port := oracle.CorePort{Interface: 1, VLAN: vlan, Peers: []uint32{host(2).IP, host(3).IP}}
	vrf, link, tag := port, port, port
	vrf.VRF, link.Interface, tag.VLAN = 42, 2, 0
	client := shadowPeerNew(port, vrf, link, tag)
	a := shadowPeerBind(0, port, 1)
	a.Strict = strict
	a.Trusted = []oracle.CoreBinding{{IP: host(2).IP, MAC: mac(2)}, {IP: host(4).IP, MAC: mac(4)}}
	client.add(a, 0)
	client.add(shadowPeerInput(a, oracle.Event{Kind: configureStatic, Key: shadowPeerKey(a, 4), MAC: mac(4)}), 0)

	// The same remote IPv4 has three distinct static MACs outside this port.
	var others []oracle.CoreEvent
	for i, p := range []oracle.CorePort{vrf, link, tag} {
		b := shadowPeerBind(uint16(i+1), p, 1)
		addr := mac(uint8(5 + i))
		b.Strict = true
		b.Trusted = []oracle.CoreBinding{{IP: host(2).IP, MAC: addr}}
		client.add(b, 0)
		client.add(shadowPeerInput(b, oracle.Event{Kind: configureStatic, Key: shadowPeerKey(b, 2), MAC: addr}), 0)
		others = append(others, b)
	}

	// Lose both initial requests. Replace the first ticket before its retry.
	client.add(shadowPeerResolve(a, 2, 0, 100), 5)
	client.add(shadowPeerResolve(a, 3, 1, 200), 5)
	replaced := client.add(shadowPeerResolve(a, 2, 2, 101), 0)
	client.add(shadowPeerResolve(a, 2, 999, 0), 0)
	retry := client.add(shadowPeerResolve(a, 2, 1000, 0), 5)
	first := client.replay(t, worker, "retry")
	if first[replaced].Result.Replaced != 100 || first[retry].Core.Slots[0].Attempts != 2 {
		t.Fatal("wrong replacement or retry count")
	}
	serverPort := port
	serverPort.Peers = []uint32{host(1).IP}
	server := shadowPeerNew(serverPort)
	b := shadowPeerBind(0, serverPort, 2)
	b.Strict = true
	b.Trusted = []oracle.CoreBinding{{IP: host(1).IP, MAC: mac(1)}}
	server.add(b, 0)
	response := server.add(shadowPeerReceive(b, 1001, first[retry].Result.Action.Data), 6)
	old := server.replay(t, worker, "first-reply")[response].Result.Action.Data

	// The full cache rejects the answer. Reconfiguration drains the static
	// mapping and both pending tickets, retaining each slot's cooldown.
	client.add(shadowPeerReceive(a, 1002, old), 3)
	client.add(shadowPeerLookup(a, 2, 1002), 2)
	client.add(shadowPeerLookup(a, 4, 1002), 1)
	update := a
	update.Revision, update.Event.Kind, update.Event.Now = 2, oracle.CoreUpdate, 1003
	update.Trusted = []oracle.CoreBinding{{IP: host(2).IP, MAC: mac(8)}}
	drain := client.add(update, 0)
	late := client.add(shadowPeerReceive(a, 9000, old), 3)
	client.add(shadowPeerResolve(update, 2, 1004, 101), 3)
	client.add(shadowPeerResolve(update, 2, 1005, 102), 0)
	client.add(shadowPeerResolve(update, 3, 1006, 201), 5)
	fence := shadowPeerInput(update, oracle.Event{Kind: oracle.CoreFence, Key: a.Event.Key, Now: 1000})
	stop := client.add(fence, 0)
	client.add(shadowPeerLookup(update, 2, 1007), 3)
	restart := update
	restart.Generation, restart.Revision = 2, 1
	restart.Event.Kind, restart.Event.Now = oracle.CoreBind, 1010
	client.add(restart, 0)
	client.add(fence, 3)
	client.add(shadowPeerResolve(restart, 2, 1011, 103), 0)
	client.add(shadowPeerResolve(restart, 2, 1999, 0), 0)
	again := client.add(shadowPeerResolve(restart, 2, 2000, 0), 5)
	second := client.replay(t, worker, "policy-and-restart")
	if !slices.Equal(second[drain].Result.Cancelled, []uint64{101, 200}) ||
		len(second[drain].Cache) != 0 || second[late].Now != 1003 ||
		!slices.Equal(second[stop].Result.Cancelled, []uint64{102, 201}) ||
		second[stop].Now != 1006 || second[stop].Core.Active || len(second[stop].Trusted) != 0 {
		t.Fatal("wrong ticket cancellation, clock or state across revision and restart")
	}

	b.Generation, b.Event.Now, b.Event.MAC = 2, 2000, mac(8)
	server.add(b, 0)
	fresh := server.add(shadowPeerReceive(b, 2001, second[again].Result.Action.Data), 6)
	reply := server.replay(t, worker, "changed-mac")[fresh].Result.Action.Data

	// Metadata can fence a late delivery. Presenting the old bytes as a
	// current frame instead exercises the receiver's actual learning policy.
	stale := client.add(shadowPeerReceive(a, 9001, old), 3)
	oldAction := uint8(0)
	if strict {
		oldAction = 3
	}
	replayed := client.add(shadowPeerReceive(restart, 2002, old), oldAction)
	client.add(shadowPeerReceive(restart, 2003, reply), 0)
	hit := client.add(shadowPeerResolve(restart, 2, 2004, 0), 1)
	client.add(shadowPeerLookup(restart, 2, 2102), 1)
	client.add(shadowPeerLookup(restart, 2, 2103), 2)
	for _, other := range others {
		client.add(shadowPeerLookup(other, 2, 2103), 1)
	}
	done := client.replay(t, worker, "recovery")
	if done[stale].Now != 2000 || len(done[stale].Cache) != 0 ||
		(len(done[replayed].Cache) == 0) != strict ||
		done[hit].Result.Completed != 103 || done[hit].Result.Action.MAC != mac(8) {
		t.Fatal("stale delivery affected resolution or the current reply failed")
	}
	for i, snapshot := range done[len(done)-len(others):] {
		if snapshot.Result.Action.MAC != mac(uint8(5+i)) {
			t.Fatal("another VRF, interface or VLAN lost its independent mapping")
		}
	}
}

// Move an endpoint between VRFs while a reply is in flight. Both clients
// use the same link, IP, MAC and ticket number, with different lifetimes.
func shadowPeerMove(t *testing.T, worker string) {
	from := oracle.CorePort{VRF: 9, Interface: 7, VLAN: 4094, Peers: []uint32{host(2).IP}}
	to := from
	to.VRF = 10
	client := shadowPeerNew(from, to)
	a, next := shadowPeerBind(0, from, 1), shadowPeerBind(1, to, 1)
	next.Generation, next.Event.Now = 2, 1001
	client.add(a, 0)
	before := client.add(shadowPeerResolve(a, 2, 1, 7), 5)
	stop := client.add(shadowPeerInput(a, oracle.Event{Kind: oracle.CoreFence, Key: a.Event.Key, Now: 3}), 0)
	client.add(next, 0)
	after := client.add(shadowPeerResolve(next, 2, 1002, 7), 5)
	requests := client.replay(t, worker, "move")
	if !slices.Equal(requests[stop].Result.Cancelled, []uint64{7}) {
		t.Fatal("old VRF retained its ticket")
	}

	from.Peers, to.Peers = []uint32{host(1).IP}, []uint32{host(1).IP}
	server := shadowPeerNew(from, to)
	b, other := shadowPeerBind(0, from, 2), shadowPeerBind(1, to, 2)
	other.Event.MAC = mac(8)
	server.add(b, 0)
	server.add(other, 0)
	old := server.add(shadowPeerReceive(b, 2, requests[before].Result.Action.Data), 6)
	fresh := server.add(shadowPeerReceive(other, 1003, requests[after].Result.Action.Data), 6)
	answers := server.replay(t, worker, "two-owners")

	client.add(shadowPeerReceive(a, 1004, answers[old].Result.Action.Data), 3)
	wrong := shadowPeerReceive(next, 1005, answers[old].Result.Action.Data)
	wrong.VRF = from.VRF
	denied := client.add(wrong, 3)
	client.add(shadowPeerLookup(next, 2, 1006), 2)
	client.add(shadowPeerReceive(next, 1007, answers[fresh].Result.Action.Data), 0)
	hit := client.add(shadowPeerResolve(next, 2, 1008, 0), 1)
	done := client.replay(t, worker, "moved")
	if done[denied].Now != 1002 || !done[denied].Core.Slots[0].Pending ||
		done[hit].Result.Completed != 7 || done[hit].Result.Action.MAC != mac(8) {
		t.Fatal("reply crossed VRFs or completed the wrong ticket")
	}
}
