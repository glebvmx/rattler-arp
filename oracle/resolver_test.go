package oracle

import (
	"bytes"
	"encoding/binary"
	"maps"
	"reflect"
	"testing"
	"testing/quick"
)

func resolveEvent(now, ticket uint64) Event {
	data := binary.BigEndian.AppendUint32(nil, local.IP)
	data = binary.BigEndian.AppendUint64(data, ticket)
	return Event{10, now, peer, localMAC, data}
}

func checkResolve(t *testing.T, s State, q Slot, e Event, want Resolution) (State, Slot) {
	t.Helper()
	cache, trust, data := maps.Clone(s.Cache), maps.Clone(s.Trusted), bytes.Clone(e.Data)
	next, got := Resolve(s, q, e)
	if !maps.Equal(cache, s.Cache) || !maps.Equal(trust, s.Trusted) || !bytes.Equal(data, e.Data) {
		t.Fatal("Resolve modified its input")
	}
	s.Now = max(s.Now, e.Now)
	if !reflect.DeepEqual(next, s) || !reflect.DeepEqual(got, want) {
		t.Fatalf("slot %+v event %+v gave %+v %+v, want %+v %+v", q, e, next, got, s, want)
	}
	return next, got.Slot
}

func TestResolvePacingAndTimeout(t *testing.T) {
	request := Action{Kind: 5, Data: wire(t, "ffffffffffff0200000000018100000a0806"+requestHex+pad14)}
	s, q := State{}, Slot{Key: peer}
	for _, tc := range []struct {
		now, ticket uint64
		want        Resolution
	}{
		{0, 0, Resolution{Slot: Slot{Key: peer}}},
		{0, 1, Resolution{Slot: Slot{peer, 1, true, 1, true, 0}, Action: request}},
		{999, 4, Resolution{Slot: Slot{peer, 4, true, 1, true, 0}, Replaced: 1}},
		{1000, 0, Resolution{Slot: Slot{peer, 4, true, 2, true, 1000}, Action: request}},
		{1000, 5, Resolution{Slot: Slot{peer, 5, true, 2, true, 1000}, Replaced: 4}},
		{9000, 0, Resolution{Slot: Slot{peer, 5, true, 3, true, 9000}, Action: request}},
		{9999, 7, Resolution{Slot: Slot{peer, 7, true, 3, true, 9000}, Replaced: 5}},
		{10000, 0, Resolution{Slot: Slot{peer, 7, false, 0, true, 9000}, Action: Action{Kind: 2}, Completed: 7}},
		{10000, 0, Resolution{Slot: Slot{peer, 7, false, 0, true, 9000}}},
		{10000, 7, Resolution{Slot: Slot{peer, 7, false, 0, true, 9000}, Action: Action{Kind: 3}}},
		{10000, 8, Resolution{Slot: Slot{peer, 8, true, 1, true, 10000}, Action: request}},
	} {
		s, q = checkResolve(t, s, q, resolveEvent(tc.now, tc.ticket), tc.want)
	}
}

func TestResolveReplacementAtDeadline(t *testing.T) {
	q := Slot{peer, 10, true, 3, true, 2100}
	s := State{Now: 2100}
	request := Action{Kind: 5, Data: wire(t, "ffffffffffff0200000000018100000a0806"+requestHex+pad14)}
	// The old ticket retires exactly when the fresh cycle can send.
	checkResolve(t, s, q, resolveEvent(3100, 11), Resolution{
		Slot: Slot{peer, 11, true, 1, true, 3100}, Replaced: 10, Action: request,
	})
	// Before exhaustion, a replacement shares the current attempt budget.
	q.Attempts = 2
	checkResolve(t, s, q, resolveEvent(3100, 11), Resolution{
		Slot: Slot{peer, 11, true, 3, true, 3100}, Replaced: 10, Action: request,
	})
}

func TestResolveReplyAndExplicitPoll(t *testing.T) {
	s := State{TTL: 50, Capacity: 1, Strict: true, Trusted: map[Key]uint64{peer: peerMAC}}
	q := Slot{Key: peer}
	request := Action{Kind: 5, Data: wire(t, "ffffffffffff0200000000018100000a0806"+requestHex+pad14)}
	hit := Action{Kind: 1, MAC: peerMAC}
	s, q = checkResolve(t, s, q, resolveEvent(0, 1), Resolution{
		Slot: Slot{peer, 1, true, 1, true, 0}, Action: request,
	})
	reply := Event{7, 10, local, localMAC, wire(t, incomingReplyHex)}
	checkResolve(t, s, q, reply, Resolution{Slot: q, Action: Action{Kind: 3}})
	s = checkStep(t, s, reply, Action{}, map[Key]Entry{peer: {peerMAC, 10, false}})
	s, q = checkResolve(t, s, q, resolveEvent(10, 0), Resolution{
		Slot: Slot{peer, 1, false, 0, true, 0}, Action: hit, Completed: 1,
	})
	s, q = checkResolve(t, s, q, resolveEvent(10, 0), Resolution{Slot: q})
	s, q = checkResolve(t, s, q, resolveEvent(59, 2), Resolution{
		Slot: Slot{peer, 2, false, 0, true, 0}, Action: hit, Completed: 2,
	})
	// Cache expiry exposes the rate limit retained across both completions.
	s, q = checkResolve(t, s, q, resolveEvent(60, 3), Resolution{Slot: Slot{peer, 3, true, 0, true, 0}})
	checkResolve(t, s, q, resolveEvent(1000, 0), Resolution{
		Slot: Slot{peer, 3, true, 1, true, 1000}, Action: request,
	})
}

func TestResolveLastInstantAndStrictLookup(t *testing.T) {
	const end = ^uint64(0)
	s := State{
		Now: end - 1, Strict: true,
		Cache:   map[Key]Entry{peer: {peerMAC, 0, true}},
		Trusted: map[Key]uint64{{2, 10, peer.IP}: peerMAC},
	}
	q := Slot{peer, 5, true, 1, true, end - 1}
	// Even an unexpired static entry needs an exact trusted binding.
	checkResolve(t, s, q, resolveEvent(end, 0), Resolution{
		Slot: Slot{peer, 5, false, 0, true, end - 1}, Action: Action{Kind: 2}, Completed: 5,
	})
	s.Trusted[peer] = otherMAC
	checkResolve(t, s, q, resolveEvent(end, end), Resolution{
		Slot: Slot{peer, end, false, 0, true, end - 1}, Action: Action{Kind: 2}, Replaced: 5, Completed: end,
	})
	s.Trusted[peer] = peerMAC
	q.Attempts, q.At = 3, end-1000
	next, done := checkResolve(t, s, q, resolveEvent(end, end), Resolution{
		Slot: Slot{peer, end, false, 0, true, end - 1000}, Action: Action{Kind: 1, MAC: peerMAC}, Replaced: 5, Completed: end,
	})
	checkResolve(t, next, done, resolveEvent(end, end), Resolution{Slot: done, Action: Action{Kind: 3}})
	checkResolve(t, next, done, resolveEvent(end, 0), Resolution{Slot: done})
	delete(next.Cache, peer)
	delete(next.Trusted, peer)
	if s.Cache[peer].MAC != peerMAC || s.Trusted[peer] != peerMAC {
		t.Fatal("Resolve returned aliases of the input maps")
	}
}

func TestResolveRejectsInvalidInput(t *testing.T) {
	q := Slot{peer, 10, true, 2, true, 1000}
	s := State{Now: 1000, Cache: map[Key]Entry{peer: {peerMAC, 0, true}}}
	reject := func(slot Slot, e Event) {
		t.Helper()
		checkResolve(t, s, slot, e, Resolution{Slot: slot, Action: Action{Kind: 3}})
	}
	reject(q, resolveEvent(999, 11))
	reject(q, resolveEvent(2000, 9))
	reject(q, resolveEvent(2000, 10))
	for _, kind := range []uint8{0, 6, 7, 8, 9, 11, 255} {
		e := resolveEvent(2000, 11)
		e.Kind = kind
		reject(q, e)
	}
	for _, k := range []Key{{2, 10, peer.IP}, {1, 0, peer.IP}, other} {
		e := resolveEvent(2000, 11)
		e.Key = k
		reject(q, e)
	}
	for _, k := range []Key{{0, 10, peer.IP}, {1, 4095, peer.IP}, {1, 10, 0}, {1, 10, 0xe0000000}} {
		e := resolveEvent(2000, 11)
		e.Key = k
		reject(Slot{Key: k}, e)
	}
	for _, mac := range []uint64{0, 0x010000000000, 0xffffffffffff, 1 << 48} {
		e := resolveEvent(2000, 0)
		e.MAC = mac
		reject(q, e)
	}
	for _, ip := range []uint32{0, peer.IP, 0xe0000000, 0xffffffff} {
		e := resolveEvent(2000, 11)
		binary.BigEndian.PutUint32(e.Data, ip)
		reject(q, e)
	}
	for _, n := range []int{0, 4, 11, 13} {
		e := resolveEvent(2000, 11)
		e.Data = append(e.Data, 0)[:n]
		reject(q, e)
	}
	checkStep(t, s, resolveEvent(2000, 11), Action{Kind: 3}, s.Cache)
}

func TestResolveWireAndScope(t *testing.T) {
	for _, tc := range []struct {
		vlan     uint16
		tag, pad string
	}{
		{65535, "", pad18},
		{0, "81000000", pad14},
		{4094, "81000ffe", pad14},
	} {
		key := Key{2, tc.vlan, 0xc6336463}
		s := State{Cache: map[Key]Entry{
			{1, tc.vlan, key.IP}: {peerMAC, 0, true},
			{2, 10, key.IP}:      {peerMAC, 0, true},
		}}
		e := Event{10, 7, key, otherMAC, wire(t, "cb0071090102030405060708")}
		want := "ffffffffffff040102030405" + tc.tag + "0806" +
			"0001080006040001040102030405cb007109000000000000c6336463" + tc.pad
		checkResolve(t, s, Slot{Key: key}, e, Resolution{
			Slot: Slot{key, 0x0102030405060708, true, 1, true, 7}, Action: Action{Kind: 5, Data: wire(t, want)},
		})
	}
}

// Each byte chooses a time increment, a submission or poll and cache presence.
// A final poll at the end of the clock must leave every issued ticket retired.
func resolverTrace(trace []byte) bool {
	s, q := State{}, Slot{Key: peer}
	var issued, retired, active, earliest uint64
	for i := 0; i <= len(trace); i++ {
		var code byte
		now := ^uint64(0)
		if i < len(trace) {
			code = trace[i]
			now = s.Now + [...]uint64{0, 1, 499, 998, 999, 1000, 1001, 60000}[code&7]
		}
		var ticket, replaced uint64
		if code&8 != 0 {
			issued++
			ticket, replaced, active = issued, active, issued
		}
		cached := code&16 != 0
		s.Cache = nil
		if cached {
			s.Cache = map[Key]Entry{peer: {peerMAC, 0, true}}
		}
		next, r := Resolve(s, q, resolveEvent(now, ticket))
		if next.Now != now || r.Slot.Key != peer || r.Slot.High != issued || r.Slot.Attempts > 3 || r.Replaced != replaced {
			return false
		}
		if replaced != 0 {
			retired++
		}
		switch r.Action.Kind {
		case 0:
			if active != 0 && (cached || now >= earliest) {
				return false
			}
		case 1, 2:
			if active == 0 || r.Completed != active || r.Slot.Attempts != 0 || cached != (r.Action.Kind == 1) {
				return false
			}
			if cached && r.Action.MAC != peerMAC {
				return false
			}
			if !cached && i < len(trace) && (q.Attempts != 3 || now < earliest || replaced != 0) {
				return false
			}
			retired++
			active = 0
		case 5:
			if active == 0 || cached || now < earliest || i == len(trace) || !r.Slot.Sent || r.Slot.At != now {
				return false
			}
			if q.Attempts == 3 {
				if replaced == 0 || r.Slot.Attempts != 1 {
					return false
				}
			} else if r.Slot.Attempts != q.Attempts+1 {
				return false
			}
			earliest = now + 1000
		default:
			return false
		}
		if r.Slot.Pending != (active != 0) || (r.Completed != 0) != (r.Action.Kind == 1 || r.Action.Kind == 2) {
			return false
		}
		if r.Action.Kind != 5 && (q.At != r.Slot.At || q.Sent != r.Slot.Sent) {
			return false
		}
		s, q = next, r.Slot
	}
	return active == 0 && issued == retired
}

func TestResolveTicketAndRateProperties(t *testing.T) {
	if err := quick.Check(resolverTrace, &quick.Config{MaxCount: 1000}); err != nil {
		t.Fatal(err)
	}
}

func FuzzResolve(f *testing.F) {
	f.Add([]byte{8, 4, 1, 5, 5})
	f.Add([]byte{8, 13, 13, 13, 24, 8, 0, 5})
	f.Add([]byte{8, 16, 8, 4, 1})
	f.Fuzz(func(t *testing.T, trace []byte) {
		if len(trace) <= 256 && !resolverTrace(trace) {
			t.Fatalf("ticket or rate invariant failed for trace %x", trace)
		}
	})
}
