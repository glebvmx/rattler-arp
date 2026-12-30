package oracle

import (
	"bytes"
	"encoding/binary"
	"maps"
	"reflect"
	"testing"
	"testing/quick"
)

const (
	acdLocalHeader  = "ffffffffffff0200000000018100000a0806"
	acdRemoteHeader = "ffffffffffff0211223344558100000a0806"
	acdProbeHex     = acdLocalHeader + "000108000604000102000000000100000000000000000000c0000001" + pad14
	acdAnnounceHex  = acdLocalHeader + announceHex + pad14
	acdForeignProbe = acdRemoteHeader + "000108000604000102112233445500000000ffffffffffffc0000001" + pad14
	acdProbeReply   = "0211223344550200000000018100000a0806" +
		"0001080006040002020000000001c000000102112233445500000000" + pad14
	acdClaimHex = acdRemoteHeader + "0001080006040001021122334455c0000001000000000000c0000002" + pad14
)

// Only the active ordinary receive path may modify the cache. It is compared
// directly with Step in TestACDOrdinaryReceive.
func checkACD(t *testing.T, s State, q ACD, e Event, want ACD, action Action) (State, ACD) {
	t.Helper()
	cache, trust, data := maps.Clone(s.Cache), maps.Clone(s.Trusted), bytes.Clone(e.Data)
	next, got, a := ACDStep(s, q, e)
	if !maps.Equal(cache, s.Cache) || !maps.Equal(trust, s.Trusted) || !bytes.Equal(data, e.Data) {
		t.Fatal("ACDStep mutated input data")
	}
	s.Now = max(s.Now, e.Now)
	if !reflect.DeepEqual(next, s) || got != want || !reflect.DeepEqual(a, action) {
		t.Fatalf("phase %d event %+v gave %+v %+v %+v, want %+v %+v %+v", q.Phase, e, next, got, a, s, want, action)
	}
	return next, got
}

func TestACDTimeline(t *testing.T) {
	s := State{TTL: 1, Cache: map[Key]Entry{peer: {peerMAC, 0, false}}}
	q := ACD{Key: Key{1, 10, 0}, MAC: localMAC}
	s, q = checkACD(t, s, q, Event{11, 4, local, localMAC, []byte{3, 232}},
		ACD{Key: local, MAC: localMAC, Phase: 1, At: 4, Wait: 1000, RateAt: 4}, Action{})
	probe := Action{Kind: 5, Data: wire(t, acdProbeHex)}
	announce := Action{Kind: 7, Data: wire(t, acdAnnounceHex)}
	for _, tc := range []struct {
		now    uint64
		jitter uint16
		phase  uint8
		at     uint64
		wait   uint16
		action Action
	}{
		{1003, 0, 1, 4, 1000, Action{}},
		{1004, 1000, 2, 1004, 2000, probe},
		{3003, 1000, 2, 1004, 2000, Action{}},
		{3004, 0, 3, 3004, 1000, probe},
		{4004, 550, 4, 4004, 2000, probe},
		{6003, 1, 4, 4004, 2000, Action{}},
		{6004, 777, 5, 6004, 2000, announce},
		{8004, 0, 6, 8004, 0, announce},
		{99999, 12, 6, 8004, 0, Action{}},
	} {
		e := Event{12, tc.now, local, localMAC, binary.BigEndian.AppendUint16(nil, tc.jitter)}
		want := ACD{Key: local, MAC: localMAC, Phase: tc.phase, At: tc.at, Wait: tc.wait, RateAt: 4}
		if tc.phase >= 2 {
			want.RateAt = 1004
		}
		s, q = checkACD(t, s, q, e, want, tc.action)
	}
}

func TestACDRejectsInvalidInput(t *testing.T) {
	s := State{Now: 5, TTL: 1, Cache: map[Key]Entry{peer: {peerMAC, 0, false}}}
	q := ACD{Key: local, MAC: localMAC}
	reject := func(q ACD, e Event) {
		t.Helper()
		checkACD(t, s, q, e, q, Action{Kind: 3})
	}
	begin := Event{11, 6, local, localMAC, []byte{0, 0}}
	poll := Event{12, 6, local, localMAC, []byte{0, 0}}
	rx := Event{7, 6, local, localMAC, wire(t, acdClaimHex)}
	reject(q, Event{11, 4, local, localMAC, []byte{0, 0}})
	for _, kind := range []uint8{0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 13, 15, 255} {
		reject(q, Event{kind, 6, local, localMAC, nil})
	}
	for _, k := range []Key{{2, 10, peer.IP}, {1, 11, local.IP}, {1, 10, 0}, {1, 10, 0xe0000000}} {
		reject(q, Event{11, 6, k, localMAC, []byte{0, 0}})
	}
	for _, mac := range []uint64{0, 0x010000000000, 1 << 48, 0xffffffffffff} {
		reject(ACD{Key: local, MAC: mac}, Event{11, 6, local, mac, []byte{0, 0}})
	}
	reject(q, Event{11, 6, local, peerMAC, []byte{0, 0}})
	reject(q, Event{14, 6, local, localMAC, []byte{0}})
	reject(q, Event{14, 6, other, localMAC, nil})
	for _, phase := range []uint8{0, 7, 255} {
		q.Phase = phase
		reject(q, poll)
		reject(q, rx)
	}
	for _, data := range [][]byte{nil, {0}, {0, 0, 0}, {3, 233}, {255, 255}} {
		q.Phase = 0
		reject(q, Event{11, 6, local, localMAC, data})
		q.Phase = 6
		reject(q, Event{12, 6, local, localMAC, data})
	}
	q.Phase = 1
	reject(q, begin)
	reject(q, Event{12, 6, other, localMAC, []byte{0, 0}})
	reject(q, Event{7, 6, peer, localMAC, rx.Data})
}

func TestACDProbesAndTentativeClaims(t *testing.T) {
	probe := Event{7, 20, local, localMAC, wire(t, acdForeignProbe)}
	self := Event{7, 20, local, localMAC, wire(t, acdProbeHex)}
	for phase := uint8(1); phase <= 6; phase++ {
		q := ACD{Key: local, MAC: localMAC, Phase: phase, At: 10, Wait: 1000, RateAt: 1}
		for _, strict := range []bool{false, true} {
			s := State{Strict: strict, Capacity: 2, TTL: 100, Cache: map[Key]Entry{peer: {otherMAC, 0, false}}}
			checkACD(t, s, q, self, q, Action{})
			if phase <= 4 {
				lost := ACD{Key: local, MAC: localMAC, At: 20, Conflicts: 1, RateAt: 20}
				checkACD(t, s, q, probe, lost, Action{Kind: 4})
				for _, claim := range []string{acdClaimHex, acdAnnounceHex} {
					checkACD(t, s, q, Event{7, 20, local, localMAC, wire(t, claim)}, lost, Action{Kind: 4})
				}
				checkACD(t, s, q, Event{7, 20, local, localMAC, wire(t, taggedRequestHex)}, q, Action{})
			} else if strict {
				checkACD(t, s, q, probe, q, Action{Kind: 3})
			} else {
				checkACD(t, s, q, probe, q, Action{Kind: 6, Data: wire(t, acdProbeReply)})
			}
		}
	}
}

func TestACDDefenseAndReset(t *testing.T) {
	s := State{Strict: true, Cache: map[Key]Entry{peer: {peerMAC, 1, true}}}
	q := ACD{Key: local, MAC: localMAC, Phase: 5, Wait: 2000, Conflicts: 9}
	claim := Event{7, 0, local, localMAC, wire(t, acdClaimHex)}
	defense := Action{Kind: 9, Data: wire(t, acdAnnounceHex)}
	first := q
	first.Defended, first.Conflicts = true, 10
	s, q = checkACD(t, s, q, claim, first, defense)
	claim.Now = 9999
	checkACD(t, s, q, claim, ACD{Key: local, MAC: localMAC, At: 9999, Conflicts: 10, RateAt: 9999}, Action{Kind: 4})
	claim.Now = 10000
	second := first
	second.RateAt, second.DefenseAt = 10000, 10000
	s, q = checkACD(t, s, q, claim, second, defense)
	// Neither defense consumes the overdue second announcement.
	active := second
	active.Phase, active.At, active.Wait = 6, 10000, 0
	s, q = checkACD(t, s, q, Event{12, 10000, local, localMAC, []byte{0, 0}}, active, Action{Kind: 7, Data: wire(t, acdAnnounceHex)})
	reset := ACD{Key: local, MAC: localMAC, At: 11000, Conflicts: 10, RateAt: 10000}
	s, q = checkACD(t, s, q, Event{14, 11000, local, localMAC, nil}, reset, Action{})
	// A new candidate and a link reset cannot bypass the per-link rate limit.
	begin := Event{11, 69999, other, localMAC, []byte{0, 0}}
	checkACD(t, s, q, begin, q, Action{Kind: 3})
	begin.Now = 70000
	restart := ACD{Key: other, MAC: localMAC, Phase: 1, At: 70000, Conflicts: 10, RateAt: 70000}
	s, q = checkACD(t, s, q, begin, restart, Action{})
	restart.Phase = 0
	s, q = checkACD(t, s, q, Event{14, 70000, other, localMAC, nil}, restart, Action{})
	checkACD(t, s, q, begin, q, Action{Kind: 3})
}

func TestACDObservesClaimsBeforeReplyPolicy(t *testing.T) {
	for _, dst := range []string{"020000000001", "ffffffffffff"} {
		frame := wire(t, incomingReplyHex)
		copy(frame[:6], wire(t, dst))
		copy(frame[32:46], wire(t, "c0000001040102030405c0000002"))
		if _, err := DecodeFrame(frame, localMAC, 10); err == nil {
			t.Fatal("ordinary receive policy accepted a mismatched reply")
		}
		e := Event{7, 100, local, localMAC, frame}
		s := State{Strict: true}
		q := ACD{Key: local, MAC: localMAC, Phase: 4}
		checkACD(t, s, q, e, ACD{Key: local, MAC: localMAC, At: 100, RateAt: 100, Conflicts: 1}, Action{Kind: 4})
		q.Phase = 6
		want := ACD{Key: local, MAC: localMAC, Phase: 6, RateAt: 100, Conflicts: 1, Defended: true, DefenseAt: 100}
		checkACD(t, s, q, e, want, Action{Kind: 9, Data: wire(t, acdAnnounceHex)})
	}
}

func TestACDMalformedFrames(t *testing.T) {
	var frames [][]byte
	for _, tc := range []struct {
		off int
		hex string
	}{
		{0, "020000000001"}, // unicast zero-SPA request
		{0, "040102030405"}, // other receiver
		{6, "040102030405"}, // source differs from SHA
		{12, "88a8"},
		{14, "000b"},
		{16, "8100"},
		{16, "0800"},
		{18, "0002"},
		{24, "0002"}, // zero-SPA reply
		{42, "c0000002"},
	} {
		frame := wire(t, acdForeignProbe)
		copy(frame[tc.off:], wire(t, tc.hex))
		frames = append(frames, frame)
	}
	multicast := wire(t, acdClaimHex)
	multicast[6], multicast[26] = 1, 1
	frames = append(frames, nil, multicast, wire(t, acdClaimHex)[:59], append(wire(t, acdClaimHex), make([]byte, 1459)...))
	for _, phase := range []uint8{1, 5} {
		q := ACD{Key: local, MAC: localMAC, Phase: phase}
		for _, data := range frames {
			checkACD(t, State{}, q, Event{7, 10, local, localMAC, data}, q, Action{Kind: 3})
		}
	}
}

func TestACDOrdinaryReceive(t *testing.T) {
	for _, s := range []State{
		{Capacity: 1, TTL: 100},
		{Capacity: 1, TTL: 100, Strict: true},
		{Capacity: 1, TTL: 100, Strict: true, Trusted: map[Key]uint64{peer: peerMAC}},
		{Capacity: 1, Cache: map[Key]Entry{peer: {otherMAC, 0, true}}},
	} {
		mismatch := wire(t, incomingReplyHex)
		mismatch[41] ^= 1
		for _, data := range [][]byte{wire(t, taggedRequestHex), wire(t, incomingReplyHex), mismatch, wire(t, acdAnnounceHex)} {
			e := Event{7, 30, local, localMAC, data}
			wantState, wantAction := Step(s, e)
			for _, phase := range []uint8{5, 6} {
				q := ACD{Key: local, MAC: localMAC, Phase: phase}
				next, got, action := ACDStep(s, q, e)
				if got != q || !reflect.DeepEqual(next, wantState) || !reflect.DeepEqual(action, wantAction) {
					t.Fatalf("ordinary receive differs from Step for phase %d, event %+v", phase, e)
				}
			}
		}
	}
}

func TestACDGuardedElapsedTime(t *testing.T) {
	const end = ^uint64(0)
	q := ACD{Key: local, MAC: localMAC, Phase: 2, At: end - 1000, Wait: 1000}
	poll := Event{12, end - 1, local, localMAC, []byte{0, 0}}
	checkACD(t, State{}, q, poll, q, Action{})
	poll.Now = end
	want := q
	want.At, want.Phase = end, 3
	checkACD(t, State{}, q, poll, want, Action{Kind: 5, Data: wire(t, acdProbeHex)})
	checkACD(t, State{}, want, poll, want, Action{})
	poll.Now = 1
	checkACD(t, State{}, want, poll, want, Action{})
	q = ACD{Key: local, MAC: localMAC, Conflicts: 10, RateAt: end - 59999}
	checkACD(t, State{}, q, Event{11, end, local, localMAC, []byte{0, 0}}, q, Action{Kind: 3})
}

func TestACDScheduleProperty(t *testing.T) {
	property := func(start uint64, vlan uint16, tagged bool, samples [6]uint16, late [5]uint16) bool {
		key := local
		key.VLAN = 65535
		if tagged {
			key.VLAN = vlan % 4095
		}
		now := start >> 1
		event := func(kind uint8, sample uint16) Event {
			return Event{kind, now, key, localMAC, binary.BigEndian.AppendUint16(nil, sample%1001)}
		}
		s, q, a := ACDStep(State{}, ACD{Key: key, MAC: localMAC}, event(11, samples[0]))
		if a.Kind != 0 || q.Phase != 1 || q.Wait != samples[0]%1001 {
			return false
		}
		waits := [...]uint16{1000 + samples[1]%1001, 1000 + samples[2]%1001, 2000, 2000, 0}
		for i, wait := range waits {
			now += uint64(q.Wait) + uint64(late[i])
			s, q, a = ACDStep(s, q, event(12, samples[i+1]))
			if s.Now != now || q.At != now || q.Phase != uint8(i+2) || q.Wait != wait || len(a.Data) != 60 {
				return false
			}
			p, err := DecodeFrame(a.Data, peerMAC, key.VLAN)
			if err != nil || p.Op != 1 || p.SHA != localMAC || p.THA != 0 || p.TPA != key.IP {
				return false
			}
			if i < 3 && (a.Kind != 5 || p.SPA != 0) || i >= 3 && (a.Kind != 7 || p.SPA != key.IP) {
				return false
			}
		}
		return true
	}
	if err := quick.Check(property, &quick.Config{MaxCount: 1000}); err != nil {
		t.Fatal(err)
	}
}

func FuzzACD(f *testing.F) {
	f.Add(uint8(11), uint8(0), uint64(5), false, []byte{0, 0})
	f.Add(uint8(12), uint8(1), uint64(1005), false, []byte{3, 232})
	f.Add(uint8(14), uint8(6), uint64(5), false, []byte{})
	for _, frame := range []string{acdForeignProbe, acdProbeHex, acdClaimHex, taggedRequestHex, incomingReplyHex} {
		for _, phase := range []uint8{3, 5} {
			f.Add(uint8(7), phase, uint64(20), false, wire(f, frame))
		}
	}
	f.Fuzz(func(t *testing.T, kind, phase uint8, now uint64, strict bool, data []byte) {
		s := State{Now: 5, TTL: 100, Capacity: 2, Strict: strict,
			Cache:   map[Key]Entry{other: {otherMAC, 0, true}},
			Trusted: map[Key]uint64{peer: peerMAC}}
		q := ACD{Key: local, MAC: localMAC, Phase: phase, At: 5, Wait: 1000, Conflicts: 9}
		next, got, a := ACDStep(s, q, Event{kind, now, local, localMAC, data})
		if next.Now != max(now, s.Now) || got.Key != q.Key || got.MAC != q.MAC || got.Conflicts > 10 {
			t.Fatalf("scope, clock or counter changed unexpectedly: %+v %+v", next, got)
		}
		if now < s.Now && a.Kind != 3 || a.Kind == 3 && (got != q || !maps.Equal(s.Cache, next.Cache)) {
			t.Fatalf("invalid rejection: %+v %+v", got, a)
		}
		// VLAN 10 always puts the sender IP at offset 32. Probes, claims
		// and tentative traffic cannot trigger cache writes or reclamation.
		if !maps.Equal(s.Cache, next.Cache) {
			if kind != 7 || (phase != 5 && phase != 6) || len(data) < 60 {
				t.Fatal("cache changed outside active receive")
			}
			if ip := binary.BigEndian.Uint32(data[32:36]); ip == 0 || ip == local.IP {
				t.Fatal("cache changed on a probe or local claim")
			}
		}
		if _, ok := next.Cache[Key{local.Interface, local.VLAN, 0}]; ok {
			t.Fatal("learned a zero sender IP")
		}
		send := a.Kind == 5 || a.Kind == 6 || a.Kind == 7 || a.Kind == 9
		if a.MAC != 0 || send != (a.Data != nil) || (send && len(a.Data) != 60) {
			t.Fatalf("unexpected action %+v", a)
		}
		if send {
			receiver := uint64(peerMAC)
			if a.Kind == 6 {
				receiver = readMAC(a.Data[:6])
			}
			p, err := DecodeFrame(a.Data, receiver, local.VLAN)
			if err != nil || p.SHA != localMAC || (p.SPA == 0) != (a.Kind == 5) || (p.Op == 2) != (a.Kind == 6) {
				t.Fatalf("invalid outbound frame %+v, %v", p, err)
			}
		}
	})
}

func TestACDNewCandidateAfterDelayedFirstProbe(t *testing.T) {
	for _, delay := range []uint64{1000, 120000} {
		q := ACD{Key: local, MAC: localMAC, Conflicts: 10}
		s, q, _ := ACDStep(State{}, q, Event{11, 60000, local, localMAC, []byte{3, 232}})
		when := 60000 + delay
		s, q, a := ACDStep(s, q, Event{12, when, local, localMAC, []byte{0, 0}})
		if a.Kind != 5 || q.RateAt != when {
			t.Fatalf("expected the first probe at %d, got %+v and %+v", when, q, a)
		}
		s, q, _ = ACDStep(s, q, Event{14, when + 1, local, localMAC, nil})
		next := local
		next.IP++
		for _, gap := range []uint64{59000, 59999} {
			checkACD(t, s, q, Event{11, when + gap, next, localMAC, []byte{0, 0}}, q, Action{Kind: 3})
		}
		allowed := when + 60000
		want := ACD{Key: next, MAC: localMAC, Phase: 1, At: allowed, Conflicts: 10, RateAt: allowed}
		checkACD(t, s, q, Event{11, allowed, next, localMAC, []byte{0, 0}}, want, Action{})
	}
}
