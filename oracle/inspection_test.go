package oracle

import (
	"bytes"
	"maps"
	"reflect"
	"testing"
)

func TestInspectLeaseAndCacheDeadlines(t *testing.T) {
	rx := Event{eventFrameReceive, 10, local, localMAC, wire(t, taggedRequestHex)}
	for _, ttl := range []uint64{3, 7, 30} {
		s := State{TTL: ttl, Capacity: 1, Strict: true, Trusted: map[Key]uint64{peer: peerMAC}}
		q := Inspector{Local: local, MAC: localMAC, Limit: 5}
		s, q, a := Inspect(s, q, rx)
		if a.Kind != actionRejected || q.Used != 1 || len(s.Cache) != 0 {
			t.Fatal("untrusted port admitted a sender without a lease")
		}
		s, q, a = Publish(s, q, 10, 1, []Lease{{peer, peerMAC, 17}})
		if a.Kind != actionOK || q.Used != 1 {
			t.Fatal("publication failed or reset the frame budget")
		}
		s, q, a = Inspect(s, q, rx)
		if a.Kind != actionSendReply || !bytes.Equal(a.Data, wire(t, taggedReplyHex)) ||
			s.Cache[peer] != (Entry{peerMAC, 10, false}) {
			t.Fatalf("bad reply or learning result %+v %+v", a, s)
		}
		end := min(10+ttl, 17)
		for _, at := range []uint64{end - 1, end} {
			_, _, got := Inspect(s, q, Event{Kind: eventLookup, Now: at, Key: peer})
			want := Action{Kind: actionMiss}
			if at < end {
				want = Action{Kind: actionHit, MAC: peerMAC}
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("TTL=%d at %d got %+v, want %+v", ttl, at, got, want)
			}
		}
		expired := rx
		expired.Now = 17
		next, after, a := Inspect(s, q, expired)
		if a.Kind != actionRejected || !maps.Equal(next.Cache, s.Cache) || after.Used != 3 {
			t.Fatal("expired sender refreshed the cache or avoided accounting")
		}
		clear(next.Cache)
		clear(next.Trusted)
		clear(after.Leases)
		if len(s.Cache) != 1 || len(s.Trusted) != 1 || len(q.Leases) != 1 {
			t.Fatal("Inspect returned maps aliasing an input")
		}
	}
}

func TestPublishVersionAndInvalidation(t *testing.T) {
	const last = ^uint64(0)
	row := Lease{peer, peerMAC, 100}
	q := Inspector{Local: local, MAC: localMAC, Version: 7, Leases: map[Key]Lease{peer: row}}
	s := State{Now: 5, TTL: 10, Capacity: 2, Cache: map[Key]Entry{
		peer: {peerMAC, 1, false}, other: {otherMAC, 1, true},
	}}
	for _, tc := range []struct{ now, version uint64 }{{4, 8}, {6, 7}, {7, 6}, {9, 0}} {
		next, got, a := Publish(s, q, tc.now, tc.version, nil)
		if a.Kind != actionRejected || !reflect.DeepEqual(got, q) ||
			!maps.Equal(next.Cache, s.Cache) || next.Now != max(s.Now, tc.now) {
			t.Fatal("stale snapshot retired a live binding")
		}
	}
	for _, rows := range [][]Lease{nil, {{peer, otherMAC, 20}}} {
		next, got, a := Publish(s, q, 6, last, rows)
		if a.Kind != actionOK || got.Version != last || len(got.Leases) != len(rows) ||
			len(next.Cache) != 1 || next.Cache[other] != s.Cache[other] || len(s.Cache) != 2 || q.Leases[peer] != row {
			t.Fatal("replacement failed to flush only dynamic entries")
		}
		if len(rows) > 0 {
			rows[0].MAC = peerMAC
			if got.Leases[peer].MAC != otherMAC {
				t.Fatal("published binding changed with the caller's row")
			}
		}
		_, retained, a := Publish(next, got, 7, 0, []Lease{row})
		if a.Kind != actionRejected || !reflect.DeepEqual(retained, got) {
			t.Fatal("version wraparound")
		}
	}
}

func TestPublishInvalidSnapshot(t *testing.T) {
	s := State{TTL: 90, Capacity: 2, Cache: map[Key]Entry{
		peer: {peerMAC, 1, false}, other: {otherMAC, 1, true},
	}}
	first, second := Lease{peer, peerMAC, 30}, Lease{other, otherMAC, 30}
	q := Inspector{Local: local, MAC: localMAC, Version: 3, Leases: map[Key]Lease{peer: first}}
	rows := make([]Lease, 257)
	for i := range rows {
		rows[i] = Lease{Key{1, 10, uint32(i + 1)}, peerMAC, 20}
	}
	if _, got, a := Publish(s, q, 10, 4, rows[:256]); a.Kind != actionOK || len(got.Leases) != 256 {
		t.Fatal("rejected a full snapshot")
	}
	for name, input := range map[string][]Lease{
		"too many":  rows,
		"duplicate": {first, first},
		"unsorted":  {second, first},
		"expired":   {first, {other, otherMAC, 10}},
		"old":       {{peer, peerMAC, 9}},
		"interface": {{Key{2, 10, peer.IP}, peerMAC, 30}},
		"vlan":      {{Key{1, 11, peer.IP}, peerMAC, 30}},
		"zero IP":   {{Key{1, 10, 0}, peerMAC, 30}},
		"local IP":  {{local, peerMAC, 30}},
		"local MAC": {{peer, localMAC, 30}},
		"group MAC": {{peer, 1 << 40, 30}},
	} {
		t.Run(name, func(t *testing.T) {
			next, got, a := Publish(s, q, 10, 4, input)
			if a.Kind != actionRejected || got.Version != 4 || len(got.Leases) != 0 ||
				len(next.Cache) != 1 || next.Cache[other] != s.Cache[other] {
				t.Fatal("malformed newer snapshot did not fail closed")
			}
			_, stale, a := Publish(next, got, 11, 4, []Lease{first})
			if a.Kind != actionRejected || len(stale.Leases) != 0 {
				t.Fatal("the failed version could be replayed")
			}
			_, recovered, a := Publish(next, got, 12, 5, []Lease{first})
			if a.Kind != actionOK || recovered.Leases[peer] != first {
				t.Fatal("failed to recover on a newer version")
			}
		})
	}
}

func TestInspectTrustedAndStatic(t *testing.T) {
	q := Inspector{Local: local, MAC: localMAC, Limit: 8}
	s := State{Capacity: 1, TTL: 10}
	s, q, a := Inspect(s, q, Event{eventConfigureStatic, 1, peer, otherMAC, nil})
	if a.Kind != actionOK || s.Cache[peer] != (Entry{otherMAC, 1, true}) {
		t.Fatal("failed to install static entry")
	}
	lookup := Event{Kind: eventLookup, Now: 2, Key: peer}
	if _, _, a := Inspect(s, q, lookup); a.Kind != actionMiss {
		t.Fatal("untrusted lookup used static entry without lease")
	}
	rx := Event{eventFrameReceive, 2, local, localMAC, wire(t, taggedRequestHex)}
	s, q, _ = Publish(s, q, 2, 1, []Lease{{peer, peerMAC, 30}})
	for _, trusted := range []bool{false, true} {
		q.Trusted = trusted
		next, _, a := Inspect(s, q, rx)
		if a.Kind != actionConflict || !maps.Equal(next.Cache, s.Cache) {
			t.Fatal("admitted sender overwrote static entry")
		}
		_, _, a = Inspect(s, q, lookup)
		if (trusted && (a.Kind != actionHit || a.MAC != otherMAC)) || (!trusted && a.Kind != actionMiss) {
			t.Fatalf("unexpected static lookup %+v, trusted=%v", a, trusted)
		}
	}
	s, q, a = Inspect(s, q, Event{Kind: eventRemoveStatic, Now: 2, Key: peer})
	if a.Kind != actionOK || len(s.Cache) != 0 {
		t.Fatal("failed to remove static entry")
	}
	q.Leases = nil
	s.Strict = true
	if _, _, a := Inspect(s, q, rx); a.Kind != actionRejected {
		t.Fatal("trusted port bypassed strict policy")
	}
	s.Trusted = map[Key]uint64{peer: peerMAC}
	if _, _, a := Inspect(s, q, rx); a.Kind != actionSendReply {
		t.Fatal("trusted port required a DHCP lease")
	}
}

func TestInspectBudget(t *testing.T) {
	q := Inspector{Local: local, MAC: localMAC, Trusted: true, Limit: 1}
	s := State{TTL: 10, Capacity: 1}
	rx := Event{eventFrameReceive, 999, local, localMAC, wire(t, taggedRequestHex)}
	for _, e := range []Event{
		{eventReceive, 999, local, localMAC, wire(t, receiveHex)},
		{eventFrameReceive, 999, other, localMAC, rx.Data},
		{eventFrameReceive, 999, local, otherMAC, rx.Data},
		{eventConfigureStatic, 999, Key{1, 11, peer.IP}, peerMAC, nil},
	} {
		if next, got, a := Inspect(s, q, e); a.Kind != actionRejected || got.Used != 0 || next.Now != 999 {
			t.Fatal("out-of-scope event admitted or charged")
		}
	}
	bad := rx
	bad.Data = rx.Data[:59]
	s, q, a := Inspect(s, q, bad)
	if a.Kind != actionRejected || q.Used != 1 {
		t.Fatal("malformed frame did not consume the budget")
	}
	s, q, a = Inspect(s, q, rx)
	if a.Kind != actionRejected || q.Used != 1 || len(s.Cache) != 0 {
		t.Fatal("over-limit frame was processed")
	}
	rx.Now++
	s, q, a = Inspect(s, q, rx)
	if a.Kind != actionSendReply || q.Window != 1 || q.Used != 1 {
		t.Fatal("budget did not recover at the next second")
	}
	if next, got, a := Inspect(s, q, bad); a.Kind != actionRejected || !reflect.DeepEqual(got, q) || next.Now != 1000 {
		t.Fatal("clock regression reset the budget")
	}
	q.Limit, rx.Now = 0, ^uint64(0)
	if _, got, a := Inspect(s, q, rx); a.Kind != actionRejected || got.Used != 0 || got.Window != rx.Now/1000 {
		t.Fatal("zero limit allowed a frame")
	}
}

func FuzzInspect(f *testing.F) {
	f.Add(uint64(1), uint64(10), uint64(1), uint16(1), false, wire(f, taggedRequestHex))
	f.Add(uint64(1000), uint64(1000), uint64(2), uint16(1), false, wire(f, incomingReplyHex))
	f.Add(^uint64(0), uint64(0), uint64(0), uint16(0), true, []byte{})
	f.Fuzz(func(t *testing.T, now, until, version uint64, limit uint16, trusted bool, data []byte) {
		s := State{Now: 1, TTL: 100, Capacity: 1}
		q := Inspector{Local: local, MAC: localMAC, Trusted: trusted, Limit: limit, Version: version,
			Leases: map[Key]Lease{peer: {peer, peerMAC, until}}}
		next, got, a := Inspect(s, q, Event{eventFrameReceive, now, local, localMAC, data})
		if next.Now != max(now, s.Now) || got.Used > limit || got.Version != version ||
			!maps.Equal(got.Leases, q.Leases) || (a.Kind == actionRejected && len(next.Cache) != 0) {
			t.Fatal("invalid receive state")
		}
		if now < s.Now || limit == 0 || (!trusted && (now >= until || version == 0)) {
			if a.Kind != actionRejected || len(next.Cache) != 0 {
				t.Fatal("received without permission")
			}
		}
		if !trusted {
			for k, row := range next.Cache {
				if k != peer || row.MAC != peerMAC {
					t.Fatal("unleased pair learned")
				}
			}
		}
	})
}
