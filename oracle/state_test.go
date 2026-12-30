package oracle

import (
	"bytes"
	"maps"
	"reflect"
	"testing"
	"testing/quick"
)

const (
	localMAC = 0x020000000001
	peerMAC  = 0x021122334455
	otherMAC = 0x040102030405
)

var (
	local = Key{1, 10, 0xc0000001}
	peer  = Key{1, 10, 0xc0000002}
	other = Key{1, 10, 0xc0000003}
)

func checkStep(t *testing.T, s State, e Event, want Action, cache map[Key]Entry) State {
	t.Helper()
	before, trusted, data := maps.Clone(s.Cache), maps.Clone(s.Trusted), bytes.Clone(e.Data)
	next, got := Step(s, e)
	if !maps.Equal(s.Cache, before) || !maps.Equal(s.Trusted, trusted) || !bytes.Equal(e.Data, data) {
		t.Fatal("Step modified its input")
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("event %+v produced %+v, want %+v", e, got, want)
	}
	if next.Now != max(s.Now, e.Now) || next.TTL != s.TTL || next.Strict != s.Strict || next.Capacity != s.Capacity ||
		!maps.Equal(next.Trusted, trusted) || !maps.Equal(next.Cache, cache) {
		t.Fatalf("event %+v produced state %+v, want clock %d and cache %+v", e, next, max(s.Now, e.Now), cache)
	}
	return next
}

func incoming(t *testing.T, now uint64, p Packet) Event {
	t.Helper()
	data, err := Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	return Event{Kind: 6, Now: now, Key: local, MAC: localMAC, Data: data[:]}
}

func TestSendAndLearn(t *testing.T) {
	s := State{TTL: 10, Capacity: 1}
	checkStep(t, s, Event{4, 1, local, localMAC, wire(t, "c0000002")}, Action{Kind: 5, Data: wire(t, requestHex)}, nil)
	checkStep(t, s, Event{5, 1, local, localMAC, nil}, Action{Kind: 7, Data: wire(t, announceHex)}, nil)
	s = checkStep(t, s, Event{6, 1, local, localMAC, wire(t, receiveHex)},
		Action{Kind: 6, Data: wire(t, replyHex)}, map[Key]Entry{peer: {peerMAC, 1, false}})
	checkStep(t, s, Event{Kind: 1, Now: 10, Key: peer}, Action{Kind: 1, MAC: peerMAC}, s.Cache)
	checkStep(t, s, Event{Kind: 1, Now: 11, Key: peer}, Action{Kind: 2}, s.Cache)
	p := Packet{2, otherMAC, peer.IP, 0xffffffffffff, local.IP}
	checkStep(t, s, incoming(t, 11, p), Action{}, map[Key]Entry{peer: {otherMAC, 11, false}})
}

func TestForeignTargets(t *testing.T) {
	for _, op := range []uint8{1, 2} {
		s := State{TTL: 10, Capacity: 3}
		e := incoming(t, 10, Packet{op, peerMAC, peer.IP, 0, other.IP})
		checkStep(t, s, e, Action{Kind: 3}, nil)
		s.Cache = map[Key]Entry{peer: {otherMAC, 0, false}}
		checkStep(t, s, e, Action{Kind: 3}, s.Cache)
		s.Cache[peer] = Entry{otherMAC, 1, false}
		checkStep(t, s, e, Action{}, map[Key]Entry{peer: {peerMAC, 10, false}})
		s.Cache[peer] = Entry{peerMAC, 0, true}
		checkStep(t, s, e, Action{}, s.Cache)
	}
}

func TestStaticAndConflicts(t *testing.T) {
	s := State{TTL: 10, Capacity: 1, Cache: map[Key]Entry{peer: {otherMAC, 1, false}}}
	remove := Event{Kind: 3, Now: 6, Key: peer}
	checkStep(t, s, remove, Action{Kind: 3}, s.Cache)
	s = checkStep(t, s, Event{2, 2, peer, peerMAC, nil}, Action{}, map[Key]Entry{peer: {peerMAC, 2, true}})
	checkStep(t, s, incoming(t, 3, Packet{2, otherMAC, peer.IP, localMAC, local.IP}), Action{Kind: 4}, s.Cache)
	s.TTL = 0
	checkStep(t, s, Event{6, 4, local, localMAC, wire(t, receiveHex)}, Action{Kind: 6, Data: wire(t, replyHex)}, s.Cache)
	s = checkStep(t, s, Event{2, 5, peer, otherMAC, nil}, Action{}, map[Key]Entry{peer: {otherMAC, 5, true}})
	s = checkStep(t, s, remove, Action{}, nil)
	checkStep(t, s, remove, Action{Kind: 3}, nil)
	checkStep(t, s, Event{6, 7, local, localMAC, wire(t, receiveHex)}, Action{Kind: 3}, nil)
	s.Strict = true
	checkStep(t, s, incoming(t, 8, Packet{1, peerMAC, local.IP, 0, local.IP}), Action{Kind: 4}, nil)
	checkStep(t, s, incoming(t, 8, Packet{1, localMAC, local.IP, 0, local.IP}), Action{Kind: 3}, nil)
}

func TestStrictBindings(t *testing.T) {
	s := State{Strict: true, TTL: 10, Capacity: 1, Trusted: map[Key]uint64{{2, 10, peer.IP}: peerMAC}}
	config := Event{2, 1, peer, peerMAC, nil}
	rx := Event{6, 2, local, localMAC, wire(t, receiveHex)}
	checkStep(t, s, config, Action{Kind: 3}, nil)
	checkStep(t, s, rx, Action{Kind: 3}, nil)
	s.Trusted[peer] = peerMAC
	checkStep(t, s, rx, Action{Kind: 6, Data: wire(t, replyHex)}, map[Key]Entry{peer: {peerMAC, 2, false}})
	s = checkStep(t, s, config, Action{}, map[Key]Entry{peer: {peerMAC, 1, true}})
	checkStep(t, s, rx, Action{Kind: 6, Data: wire(t, replyHex)}, s.Cache)
	checkStep(t, s, Event{Kind: 1, Now: 2, Key: peer}, Action{Kind: 1, MAC: peerMAC}, s.Cache)
	changed := incoming(t, 2, Packet{1, otherMAC, peer.IP, 0, local.IP})
	checkStep(t, s, changed, Action{Kind: 3}, s.Cache)
	s.Trusted[peer] = otherMAC
	checkStep(t, s, rx, Action{Kind: 3}, s.Cache)
	checkStep(t, s, changed, Action{Kind: 4}, s.Cache)
	checkStep(t, s, Event{Kind: 1, Now: 2, Key: peer}, Action{Kind: 2}, s.Cache)
	checkStep(t, s, config, Action{Kind: 3}, s.Cache)
}

func TestCapacityAndPurge(t *testing.T) {
	expired := Entry{otherMAC, 0, false}
	fixed := Entry{peerMAC, 0, true}
	s := State{TTL: 10, Capacity: 2, Cache: map[Key]Entry{peer: fixed, other: expired}}
	add := Event{2, 10, local, localMAC, nil}
	checkStep(t, s, add, Action{}, map[Key]Entry{peer: fixed, local: {localMAC, 10, true}})
	checkStep(t, s, Event{2, 10, peer, otherMAC, nil}, Action{}, map[Key]Entry{peer: {otherMAC, 10, true}, other: expired})
	s.Capacity = 3
	checkStep(t, s, add, Action{}, map[Key]Entry{peer: fixed, other: expired, local: {localMAC, 10, true}})
	s.Capacity = 1
	checkStep(t, s, add, Action{Kind: 3}, s.Cache)
	s.Cache = map[Key]Entry{other: fixed}
	x := Event{6, 10, local, localMAC, wire(t, receiveHex)}
	checkStep(t, s, x, Action{Kind: 3}, s.Cache)
	s.Cache[other] = expired
	checkStep(t, s, x, Action{Kind: 6, Data: wire(t, replyHex)}, map[Key]Entry{peer: {peerMAC, 10, false}})
	s.Capacity, s.Cache = 0, nil
	checkStep(t, s, add, Action{Kind: 3}, nil)
	checkStep(t, s, x, Action{Kind: 3}, nil)
}

func TestClockAndExpiry(t *testing.T) {
	const end = ^uint64(0)
	s := State{Now: end - 2, TTL: 10, Capacity: 2, Cache: map[Key]Entry{
		peer:  {peerMAC, end - 10, false},
		other: {otherMAC, 0, true},
	}}
	for kind := uint8(0); kind <= 9; kind++ {
		checkStep(t, s, Event{kind, end - 3, peer, peerMAC, nil}, Action{Kind: 3}, s.Cache)
	}
	checkStep(t, s, Event{Kind: 255, Now: end}, Action{Kind: 3}, s.Cache)
	checkStep(t, s, Event{Now: end - 1}, Action{}, s.Cache)
	checkStep(t, s, Event{Now: end}, Action{}, map[Key]Entry{other: {otherMAC, 0, true}})
	s.TTL = 0
	checkStep(t, s, Event{Now: s.Now}, Action{}, map[Key]Entry{other: {otherMAC, 0, true}})
	if _, ok := Lookup(s, other, s.Now-1); ok {
		t.Fatal("lookup allowed time regression")
	}
}

func TestScopesAndIsolation(t *testing.T) {
	s := State{TTL: 10, Capacity: 3, Strict: true, Cache: map[Key]Entry{}, Trusted: map[Key]uint64{}}
	for i, key := range []Key{{1, 0, peer.IP}, {1, 65535, peer.IP}, {2, 0, peer.IP}} {
		mac := peerMAC + uint64(i)
		s.Cache[key] = Entry{mac, 0, false}
		s.Trusted[key] = mac
	}
	for key, binding := range s.Cache {
		next := checkStep(t, s, Event{Kind: 1, Now: 1, Key: key}, Action{Kind: 1, MAC: binding.MAC}, s.Cache)
		delete(next.Cache, key)
		delete(next.Trusted, key)
		if s.Cache[key] != binding || s.Trusted[key] != binding.MAC {
			t.Fatal("output aliases an input map")
		}
	}
	checkStep(t, s, Event{Kind: 1, Now: 1, Key: peer}, Action{Kind: 2}, s.Cache)
}

func TestValidation(t *testing.T) {
	s := State{TTL: 10, Capacity: 1}
	reject := Action{Kind: 3}
	for _, k := range []Key{{0, 10, 1}, {1, 4095, 1}, {1, 65534, 1}, {1, 10, 0}, {1, 10, 0xe0000000}, {1, 10, 0xffffffff}} {
		checkStep(t, s, Event{Kind: 1, Now: 1, Key: k}, reject, nil)
	}
	for _, k := range []Key{{1, 0, 1}, {1, 4094, 0x7f000001}, {1, 65535, 0xdfffffff}} {
		checkStep(t, s, Event{Kind: 1, Now: 1, Key: k}, Action{Kind: 2}, nil)
	}
	for _, mac := range []uint64{0, 0x010000000000, 0xffffffffffff, 1 << 48} {
		for _, kind := range []uint8{2, 4, 5, 6, 7, 8, 9} {
			data := wire(t, receiveHex)
			if kind == 4 || kind == 8 {
				data = wire(t, "c0000002")
			} else if kind == 7 {
				data = wire(t, taggedRequestHex)
			}
			checkStep(t, s, Event{kind, 1, local, mac, data}, reject, nil)
		}
		if mac < 1<<48 {
			checkStep(t, s, incoming(t, 1, Packet{1, mac, peer.IP, 0, local.IP}), reject, nil)
		}
	}
	for _, target := range []string{"", "000001", "0000000001", "00000000", "e0000000", "ffffffff"} {
		checkStep(t, s, Event{4, 1, local, localMAC, wire(t, target)}, reject, nil)
	}
	for _, ip := range []uint32{0, 0xe0000000, 0xffffffff} {
		checkStep(t, s, incoming(t, 1, Packet{1, peerMAC, ip, 0, local.IP}), reject, nil)
		checkStep(t, s, incoming(t, 1, Packet{1, peerMAC, peer.IP, 0, ip}), reject, nil)
	}
	checkStep(t, s, Event{6, 1, local, localMAC, nil}, reject, nil)
}

// Lookups agree with the live, permitted subset before and after a tick.
func TestLookupTickProperty(t *testing.T) {
	property := func(a, b, ttl uint64, static, strict, trusted bool) bool {
		at, now := min(a, b), max(a, b)
		s := State{TTL: ttl, Strict: strict, Capacity: 1, Cache: map[Key]Entry{peer: {peerMAC, at, static}}}
		if trusted {
			s.Trusted = map[Key]uint64{peer: peerMAC}
		}
		mac, hit := Lookup(s, peer, now)
		next, action := Step(s, Event{Now: now})
		after, hitAfter := Lookup(next, peer, now)
		_, kept := next.Cache[peer]
		live := static || now-at < ttl
		return action.Kind == 0 && kept == live && hit == (live && (!strict || trusted)) &&
			hitAfter == hit && after == mac && ((hit && mac == peerMAC) || (!hit && mac == 0))
	}
	if err := quick.Check(property, &quick.Config{MaxCount: 1000}); err != nil {
		t.Fatal(err)
	}
}

func FuzzStep(f *testing.F) {
	f.Add(uint8(7), uint64(10), uint64(10), false, wire(f, taggedRequestHex))
	f.Add(uint8(8), uint64(10), uint64(10), true, wire(f, "c0000002"))
	f.Add(uint8(9), uint64(10), uint64(10), true, []byte{})
	f.Add(uint8(6), uint64(10), uint64(10), false, wire(f, receiveHex))
	f.Add(uint8(6), uint64(4), uint64(20), true, wire(f, replyHex))
	f.Add(uint8(4), uint64(7), uint64(0), false, wire(f, "c0000002"))
	f.Add(uint8(0), uint64(1), uint64(0), true, []byte{})
	f.Fuzz(func(t *testing.T, kind uint8, now, ttl uint64, strict bool, data []byte) {
		s := State{Now: 2, TTL: ttl, Capacity: 2, Strict: strict,
			Cache:   map[Key]Entry{other: {otherMAC, 1, true}},
			Trusted: map[Key]uint64{peer: peerMAC}}
		next, a := Step(s, Event{kind, now, local, localMAC, data})
		if next.Now != max(now, s.Now) || len(next.Cache) > 2 || next.Cache[other] != (Entry{otherMAC, 1, true}) {
			t.Fatalf("invalid state %+v", next)
		}
		if now < s.Now && a.Kind != 3 {
			t.Fatalf("regressed event produced %+v", a)
		}
		if (a.Kind == 3 || a.Kind == 4) && !maps.Equal(s.Cache, next.Cache) {
			t.Fatal("rejection or conflict changed the cache")
		}
		if a.Kind > 7 || (a.Kind == 1) != (a.MAC != 0) || (a.Kind >= 5) != (a.Data != nil) {
			t.Fatalf("invalid action %+v", a)
		}
		if a.Kind >= 5 {
			payload := a.Data
			if kind >= 7 {
				if len(a.Data) != 60 {
					t.Fatalf("outbound frame length %d", len(a.Data))
				}
				// The test endpoint always uses VLAN 10.
				payload = a.Data[18:46]
			}
			p, err := Decode(payload)
			if err != nil || p.SHA != localMAC || p.SPA != local.IP || (a.Kind == 6) != (p.Op == 2) {
				t.Fatalf("invalid outbound packet %+v, %v", p, err)
			}
		}
	})
}

func TestFullCachePurgesOnlySameSegment(t *testing.T) {
	otherInterface := Key{2, 10, peer.IP}
	otherVLAN := Key{1, 11, peer.IP}
	expired := Entry{peerMAC, 0, false}
	s := State{TTL: 10, Capacity: 2, Cache: map[Key]Entry{otherInterface: expired, otherVLAN: expired}}
	add := Event{2, 10, local, localMAC, nil}
	checkStep(t, s, add, Action{Kind: 3}, s.Cache)
	s.Capacity++
	s.Cache[peer] = expired
	checkStep(t, s, add, Action{}, map[Key]Entry{
		otherInterface: expired, otherVLAN: expired, local: {localMAC, 10, true},
	})
	checkStep(t, s, Event{Now: 10}, Action{}, nil)
}

func TestFutureTimestamp(t *testing.T) {
	s := State{TTL: ^uint64(0), Capacity: 2, Cache: map[Key]Entry{
		peer:  {peerMAC, 11, false},
		other: {otherMAC, 11, true},
	}}
	checkStep(t, s, Event{Kind: 1, Now: 10, Key: peer}, Action{Kind: 2}, s.Cache)
	checkStep(t, s, Event{Kind: 1, Now: 10, Key: other}, Action{Kind: 1, MAC: otherMAC}, s.Cache)
	checkStep(t, s, Event{Now: 10}, Action{}, map[Key]Entry{other: {otherMAC, 11, true}})
}

func TestReplaceAfterCapacityReduction(t *testing.T) {
	// The caller may supply a cache larger than its current capacity.
	s := State{TTL: 10, Capacity: 0, Cache: map[Key]Entry{peer: {peerMAC, 1, true}}}
	replace := Event{Kind: eventConfigureStatic, Now: 11, Key: peer, MAC: otherMAC}
	checkStep(t, s, replace, Action{Kind: actionRejected}, s.Cache)

	s.Capacity = 1
	s.Cache[other] = Entry{MAC: otherMAC, At: 2}
	checkStep(t, s, replace, Action{Kind: actionRejected}, s.Cache)
	replace.Now = 12
	checkStep(t, s, replace, Action{}, map[Key]Entry{peer: {otherMAC, 12, true}})
}
