package oracle

import (
	"maps"
	"reflect"
	"slices"
	"testing"
)

func coreFixture() (State, Core) {
	s := State{
		Now: 50, TTL: 200, Capacity: 2, Strict: true,
		Cache:   map[Key]Entry{peer: {MAC: peerMAC, At: 30}, other: {MAC: otherMAC, Static: true}},
		Trusted: map[Key]uint64{peer: peerMAC, other: otherMAC},
	}
	q := Core{
		VRF: 7, Generation: 4, Revision: 6, Active: true, Local: local, MAC: localMAC,
		Slots: []Slot{
			{Key: peer, High: 11, Pending: true, Attempts: 2, Sent: true, At: 20},
			{Key: other, High: 12, Sent: true, At: 10},
		},
	}
	return s, q
}

func TestCoreRetirement(t *testing.T) {
	for _, tc := range []struct {
		kind uint8
		gen  uint64
		rev  uint64
		now  uint64
		ip   uint32
		mac  uint64
		data []byte
		ok   bool
	}{
		{CoreBind, 5, 1, 50, other.IP, otherMAC, nil, true},
		{CoreBind, ^uint64(0), 1, 49, local.IP, localMAC, nil, false},
		{CoreUpdate, 4, 7, 51, local.IP, localMAC, nil, true},
		{CoreUpdate, 4, 7, 49, local.IP, localMAC, nil, false},
		{CoreUpdate, 4, ^uint64(0), 51, 0, localMAC, nil, false},
		{CoreUpdate, 4, 7, 51, local.IP, 1 << 40, nil, false},
		{CoreUpdate, 4, 7, 51, local.IP, localMAC, []byte{1}, false},
		{CoreFence, 4, 6, 0, 0, 0, nil, true},
	} {
		s, q := coreFixture()
		x := CoreEvent{
			VRF: q.VRF, Generation: tc.gen, Revision: tc.rev,
			Strict: tc.kind != CoreFence,
			Event:  Event{Kind: tc.kind, Now: tc.now, Key: local, MAC: tc.mac, Data: tc.data},
		}
		x.Event.Key.IP = tc.ip
		if x.Strict {
			x.Trusted = []CoreBinding{{peer.IP, otherMAC}}
		}
		next, current, got := CoreStep(s, q, x)
		active := tc.ok && tc.kind != CoreFence
		want := CoreResult{Cancelled: []uint64{11, 0}}
		if !tc.ok {
			want.Action.Kind = actionRejected
		}
		port := q
		port.Active, port.Generation, port.Revision = active, tc.gen, tc.rev
		port.Slots = slices.Clone(q.Slots)
		port.Slots[0].Pending, port.Slots[0].Attempts = false, 0
		if tc.kind != CoreFence {
			port.Local, port.MAC = x.Event.Key, tc.mac
		}
		var trust map[Key]uint64
		if active {
			trust = map[Key]uint64{peer: otherMAC}
		}
		if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(current, port) ||
			len(next.Cache) != 0 || !maps.Equal(next.Trusted, trust) || next.Strict != active ||
			next.Now != max(tc.now, s.Now) || next.TTL != s.TTL || next.Capacity != s.Capacity {
			t.Fatalf("%+v: got %+v %+v %+v", tc, next, current, got)
		}
		before, previous := coreFixture()
		if !reflect.DeepEqual(s, before) || !reflect.DeepEqual(q, previous) {
			t.Fatal("retirement modified the input")
		}
		// Neither the same update nor a duplicate fence may cancel again.
		x.Event = Event{Kind: tc.kind, Now: 100, Key: local, MAC: localMAC}
		assertCoreRefused(t, next, current, x)
	}
}

func assertCoreRefused(t *testing.T, s State, q Core, x CoreEvent) {
	t.Helper()
	next, current, got := CoreStep(s, q, x)
	want := CoreResult{Action: Action{Kind: actionRejected}, Cancelled: make([]uint64, len(q.Slots))}
	if !reflect.DeepEqual(next, s) || !reflect.DeepEqual(current, q) || !reflect.DeepEqual(got, want) {
		t.Fatalf("unadmitted event %+v changed state or produced output: %+v %+v %+v", x, next, current, got)
	}
}

func TestCoreScope(t *testing.T) {
	s, q := coreFixture()
	for _, kind := range []uint8{eventTick, eventLookup, eventConfigureStatic, eventRemoveStatic, eventFrameReceive,
		eventResolve, CoreBind, CoreUpdate, CoreFence} {
		x := CoreEvent{VRF: q.VRF, Generation: q.Generation, Revision: q.Revision, Event: resolveEvent(200, 15)}
		x.Event.Kind = kind
		if kind != eventResolve {
			x.Event.Key, x.Event.Data = local, nil
		}
		if kind == CoreBind {
			x.Generation++
		}
		if kind == CoreUpdate {
			x.Revision++
		}
		bad := x
		bad.VRF++
		assertCoreRefused(t, s, q, bad)
		bad = x
		bad.Event.Key.VLAN++
		assertCoreRefused(t, s, q, bad)
		bad = x
		bad.Event.Key.Interface++
		assertCoreRefused(t, s, q, bad)
		bad = x
		bad.Revision = 0
		assertCoreRefused(t, s, q, bad)
		x.Generation--
		assertCoreRefused(t, s, q, x)
	}
	for _, e := range []Event{
		{Kind: eventFrameReceive, Now: 200, Key: peer, MAC: localMAC},
		{Kind: eventFrameReceive, Now: 200, Key: local, MAC: otherMAC},
		{Kind: eventFrameRequest, Now: 200, Key: local, MAC: localMAC},
		{Kind: eventResolve, Now: 200, Key: peer, MAC: localMAC, Data: make([]byte, 12)},
		{Kind: eventResolve, Now: 200, Key: peer, MAC: localMAC, Data: []byte{1}},
		{Kind: eventResolve, Now: 200, Key: peer, MAC: peerMAC, Data: resolveEvent(200, 15).Data},
		{Kind: eventResolve, Now: 200, Key: Key{1, 10, peer.IP + 2}, MAC: localMAC, Data: resolveEvent(200, 15).Data},
	} {
		assertCoreRefused(t, s, q, CoreEvent{VRF: q.VRF, Generation: q.Generation, Revision: q.Revision, Event: e})
	}
}

func TestCoreRecovery(t *testing.T) {
	s := State{Capacity: 2, TTL: 2000}
	q := NewCore(CorePort{Interface: local.Interface, VLAN: local.VLAN, Peers: []uint32{other.IP, peer.IP}})
	x := CoreEvent{Generation: 1, Revision: 1}
	apply := func(e Event, kind uint8) CoreResult {
		t.Helper()
		x.Event = e
		var r CoreResult
		s, q, r = CoreStep(s, q, x)
		if r.Action.Kind != kind {
			t.Fatalf("event %+v produced %+v, want action %d", x, r, kind)
		}
		return r
	}
	bind := Event{Kind: CoreBind, Now: 100, Key: local, MAC: localMAC}
	apply(bind, actionOK)
	apply(resolveEvent(100, 2), actionSendRequest)
	first := resolveEvent(101, 7)
	first.Key = other
	apply(first, actionSendRequest)
	if r := apply(resolveEvent(102, 3), actionOK); r.Replaced != 2 || r.Completed != 0 {
		t.Fatal("lost replacement", r)
	}
	r := apply(Event{Kind: CoreFence, Key: local, Now: 99}, actionOK)
	if !slices.Equal(r.Cancelled, []uint64{7, 3}) || s.Now != 102 {
		t.Fatal("incorrect cancellation order or clock", r)
	}
	x.Generation++
	bind.Now = 103
	apply(bind, actionOK)
	apply(resolveEvent(104, 3), actionRejected)
	apply(resolveEvent(1099, 4), actionOK)
	apply(resolveEvent(1100, 0), actionSendRequest)
	apply(Event{Kind: eventFrameReceive, Now: 1101, Key: local, MAC: localMAC, Data: wire(t, incomingReplyHex)}, actionOK)
	r = apply(resolveEvent(1101, 0), actionHit)
	if r.Completed != 4 || r.Action.MAC != peerMAC || q.Slots[1].Pending {
		t.Fatal("ticket completion after restart", r)
	}
}

func FuzzCoreStep(f *testing.F) {
	f.Add(CoreBind, uint64(5), uint64(1), uint64(49), []byte{})
	f.Add(CoreUpdate, uint64(4), uint64(7), uint64(50), []byte{})
	f.Add(CoreFence, uint64(4), uint64(6), uint64(0), []byte{})
	f.Add(uint8(eventResolve), uint64(4), uint64(6), uint64(100), resolveEvent(100, 13).Data)
	f.Fuzz(func(t *testing.T, kind uint8, generation, revision, now uint64, data []byte) {
		s, q := coreFixture()
		x := CoreEvent{VRF: q.VRF, Generation: generation, Revision: revision,
			Event: Event{Kind: kind, Now: now, Key: local, MAC: localMAC, Data: data}}
		if kind == eventResolve {
			x.Event.Key = peer
		}
		next, current, r := CoreStep(s, q, x)
		if next.Now < s.Now || current.Generation < q.Generation ||
			(current.Generation == q.Generation && current.Revision < q.Revision) {
			t.Fatal("clock or lifetime regression")
		}
		if generation < q.Generation || (generation == q.Generation && revision < q.Revision) {
			assertCoreRefused(t, s, q, x)
		}
		if !current.Active || current.Generation != q.Generation || current.Revision != q.Revision {
			if len(next.Cache) != 0 || !slices.Equal(r.Cancelled, []uint64{11, 0}) ||
				r.Replaced != 0 || r.Completed != 0 || len(r.Action.Data) != 0 {
				t.Fatal("cache, ticket or frame crossed an epoch")
			}
		} else if !maps.Equal(s.Trusted, next.Trusted) || next.Strict != s.Strict || r.Cancelled[0] != 0 {
			t.Fatal("data path changed policy or cancelled a ticket")
		}
	})
}
