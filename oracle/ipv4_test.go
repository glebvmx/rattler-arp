package oracle

import (
	"bytes"
	"maps"
	"reflect"
	"testing"
)

func checkIPv4(t *testing.T, e Event, admitted bool) {
	t.Helper()
	s := State{
		Now: 5, TTL: 10, Capacity: 3, Strict: true,
		Cache:   map[Key]Entry{peer: {MAC: peerMAC, Static: true}, other: {MAC: otherMAC, At: 2}},
		Trusted: map[Key]uint64{peer: peerMAC, other: otherMAC},
	}
	cache, trust, data := maps.Clone(s.Cache), maps.Clone(s.Trusted), bytes.Clone(e.Data)
	want, action := s, Action{Kind: actionRejected}
	if admitted {
		want, action = Step(s, e)
	}
	next, got := IPv4Step(s, e)
	if !reflect.DeepEqual(next, want) || !reflect.DeepEqual(got, action) {
		t.Fatalf("kind=%d key=%+v MAC=%x length=%d admitted=%t: got %+v %+v, want %+v %+v",
			e.Kind, e.Key, e.MAC, len(e.Data), admitted, next, got, want, action)
	}
	// A caller is free to modify either result map, including on rejection.
	delete(next.Cache, other)
	delete(next.Trusted, peer)
	if !maps.Equal(s.Cache, cache) || !maps.Equal(s.Trusted, trust) || !bytes.Equal(e.Data, data) {
		t.Fatal("input mutated or result aliases input")
	}
}

func TestIPv4Envelope(t *testing.T) {
	target := wire(t, "c0000002")
	frame := wire(t, taggedRequestHex)
	for _, e := range []Event{
		{Kind: eventTick, Now: 12},
		{eventLookup, 12, peer, 0, nil},
		{eventConfigureStatic, 12, other, otherMAC, nil},
		{eventRemoveStatic, 12, peer, 0, nil},
		{eventFrameReceive, 12, local, localMAC, frame},
		{eventFrameRequest, 12, local, localMAC, target},
		{eventFrameAnnounce, 12, local, localMAC, []byte{}},
	} {
		checkIPv4(t, e, true)
		bad := e
		if e.Kind == eventTick {
			bad.Key.VLAN = 1
		} else {
			bad.Key.IP = 0
		}
		checkIPv4(t, bad, false)
		bad = e
		if e.MAC == 0 {
			bad.MAC = peerMAC
		} else {
			bad.MAC = 0
			checkIPv4(t, bad, false)
			bad.MAC = 1 << 40
		}
		checkIPv4(t, bad, false)
		bad = e
		bad.Data = []byte{1}
		checkIPv4(t, bad, false)
	}
	for _, e := range []Event{
		{eventTick, 12, Key{Interface: 1}, 0, nil},
		{eventTick, 12, Key{IP: local.IP}, 0, nil},
		{eventLookup, 12, Key{1, 4095, peer.IP}, 0, nil},
		{eventConfigureStatic, 12, peer, 1 << 48, nil},
		{eventRequest, 12, local, localMAC, target},
		{eventAnnounce, 12, local, localMAC, nil},
		{eventReceive, 12, local, localMAC, wire(t, receiveHex)},
		{eventFrameRequest, 12, local, localMAC, target[:3]},
		{eventFrameRequest, 12, local, localMAC, make([]byte, 5)},
	} {
		checkIPv4(t, e, false)
	}
	for kind := 10; kind <= 255; kind++ {
		checkIPv4(t, Event{Kind: uint8(kind), Now: 12, Key: local, MAC: localMAC}, false)
	}
}

func TestIPv4FrameBounds(t *testing.T) {
	for _, tc := range []struct {
		vlan uint16
		max  int
	}{{65535, 1514}, {0, 1518}, {4094, 1518}} {
		key, sender := local, peer
		key.VLAN, sender.VLAN = tc.vlan, tc.vlan
		frame, err := EncodeFrame(Packet{Op: arpRequest, SHA: peerMAC, SPA: peer.IP, TPA: local.IP}, tc.vlan)
		if err != nil {
			t.Fatal(err)
		}
		data := make([]byte, tc.max+1)
		copy(data, frame)
		for _, n := range []int{59, 60, tc.max, tc.max + 1} {
			s := State{Now: 5, TTL: 10, Capacity: 1}
			e := Event{eventFrameReceive, 12, key, localMAC, data[:n]}
			next, a := IPv4Step(s, e)
			if n == 59 || n > tc.max {
				if !reflect.DeepEqual(next, s) || !reflect.DeepEqual(a, Action{Kind: actionRejected}) {
					t.Fatalf("admitted %d bytes for VLAN %d", n, tc.vlan)
				}
			} else if next.Now != 12 || next.Cache[sender].MAC != peerMAC || a.Kind != actionSendReply || len(a.Data) != 60 {
				t.Fatalf("VLAN %d length %d: got %+v %+v", tc.vlan, n, next, a)
			}
		}
	}
}

func TestIPv4Admission(t *testing.T) {
	// Correct envelopes can still fail on frame contents, target or policy.
	for _, e := range []Event{
		{eventFrameReceive, 12, local, localMAC, make([]byte, 60)},
		{eventFrameRequest, 12, local, localMAC, make([]byte, 4)},
		{eventConfigureStatic, 12, peer, otherMAC, nil},
	} {
		s := State{Now: 5, Capacity: 1, Strict: true, Trusted: map[Key]uint64{peer: peerMAC}}
		next, a := IPv4Step(s, e)
		if next.Now != e.Now || a.Kind != actionRejected || len(next.Cache) != 0 {
			t.Fatalf("semantic rejection of kind %d: %+v %+v", e.Kind, next, a)
		}
	}
	checkIPv4(t, Event{eventRemoveStatic, 4, peer, 0, nil}, true)
}

func FuzzIPv4Step(f *testing.F) {
	f.Add(uint8(eventFrameReceive), uint64(12), uint16(10), uint64(localMAC), wire(f, taggedRequestHex))
	f.Add(uint8(eventFrameRequest), uint64(10), uint16(65535), uint64(peerMAC), []byte{0, 0, 0, 0})
	f.Add(uint8(eventLookup), uint64(10), uint16(0), uint64(0), []byte{})
	f.Fuzz(func(t *testing.T, kind uint8, now uint64, vlan uint16, mac uint64, data []byte) {
		key := local
		key.VLAN = vlan
		e := Event{kind, now, key, mac, data}
		s := State{Now: 5, TTL: 10, Capacity: 1}
		next, a := IPv4Step(s, e)
		if next.Now != s.Now && next.Now != now || next.Now < s.Now {
			t.Fatal("invalid clock")
		}
		if kind >= 4 && kind <= 6 || kind > 9 || !key.valid() || kind == eventTick {
			if !reflect.DeepEqual(next, s) || !reflect.DeepEqual(a, Action{Kind: actionRejected}) {
				t.Fatal("unadmitted envelope changed state or emitted output")
			}
		}
		if a.Kind != actionRejected || next.Now != s.Now {
			want, action := Step(s, e)
			if !reflect.DeepEqual(next, want) || !reflect.DeepEqual(a, action) {
				t.Fatal("admitted signal diverged from Step")
			}
		}
	})
}
