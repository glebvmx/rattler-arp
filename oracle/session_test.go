package oracle

import (
	"maps"
	"reflect"
	"testing"
)

func TestSessionRetirement(t *testing.T) {
	s := State{
		Now: 5, TTL: 10, Capacity: 2, Strict: true,
		Cache:   map[Key]Entry{peer: {MAC: peerMAC, Static: true}, other: {MAC: otherMAC, At: 4}},
		Trusted: map[Key]uint64{peer: peerMAC},
	}
	q := Session{Generation: 7, Active: true, Local: local, MAC: localMAC}
	for _, tc := range []struct {
		g      uint64
		e      Event
		active bool
		action uint8
	}{
		{7, Event{Kind: SessionFence, Now: 4}, false, actionOK},
		{8, Event{Kind: SessionBind, Now: 4, Key: local, MAC: localMAC}, false, actionRejected},
		{8, Event{Kind: SessionBind, Now: 5, Key: local, MAC: localMAC}, true, actionOK},
		{8, Event{Kind: SessionBind, Now: 6, Key: local, MAC: localMAC, Data: []byte{0}}, false, actionRejected},
		{8, Event{Kind: SessionBind, Now: 6, Key: local, MAC: 1 << 40}, false, actionRejected},
		{8, Event{Kind: SessionBind, Now: 7, MAC: localMAC}, false, actionRejected},
	} {
		next, current, a := SessionStep(s, q, tc.g, tc.e)
		want := Session{Generation: tc.g, Active: tc.active, Local: tc.e.Key, MAC: tc.e.MAC}
		if tc.e.Kind == SessionFence {
			want.Local, want.MAC = q.Local, q.MAC
		}
		if current != want || a.Kind != tc.action ||
			next.Now != max(s.Now, tc.e.Now) || next.Capacity != s.Capacity || next.TTL != s.TTL ||
			!next.Strict || len(next.Cache) != 0 || len(next.Trusted) != 0 {
			t.Fatalf("retire %+v: got state=%+v session=%+v action=%+v", tc, next, current, a)
		}
		if len(s.Cache) != 2 || s.Trusted[peer] != peerMAC {
			t.Fatal("retirement modified the previous state")
		}
		// Even a failed rebind consumes its generation.
		bind := Event{Kind: SessionBind, Now: 10, Key: local, MAC: localMAC}
		after, retried, a := SessionStep(next, current, tc.g, bind)
		if retried != current || !reflect.DeepEqual(next, after) || a.Kind != actionRejected {
			t.Fatal("reused generation")
		}
	}
}

func FuzzSessionStep(f *testing.F) {
	f.Add(uint8(SessionBind), uint64(8), uint64(10), []byte{})
	f.Add(uint8(SessionFence), uint64(7), uint64(0), []byte{})
	f.Add(uint8(eventFrameRequest), uint64(7), uint64(9), []byte{192, 0, 0, 2})
	f.Add(uint8(eventLookup), uint64(6), ^uint64(0), []byte{})
	f.Fuzz(func(t *testing.T, kind uint8, g, now uint64, data []byte) {
		s := State{
			Now: 5, TTL: 100, Capacity: 2,
			Cache:   map[Key]Entry{peer: {MAC: peerMAC, At: 4}},
			Trusted: map[Key]uint64{peer: peerMAC},
		}
		q := Session{Generation: 7, Active: true, Local: local, MAC: localMAC}
		e := Event{Kind: kind, Now: now, Key: local, MAC: localMAC, Data: data}
		next, current, a := SessionStep(s, q, g, e)
		if next.Now < s.Now || current.Generation < q.Generation {
			t.Fatal("clock or generation went backwards")
		}
		if g < q.Generation || (g != q.Generation && kind != SessionBind) {
			if current != q || !reflect.DeepEqual(s, next) || !reflect.DeepEqual(a, Action{Kind: actionRejected}) {
				t.Fatal("out-of-generation event affected the session")
			}
		}
		if current.Generation != q.Generation || !current.Active {
			if len(next.Cache) != 0 || len(next.Trusted) != 0 || len(a.Data) != 0 {
				t.Fatal("state or frame crossed an interface lifetime")
			}
		} else if !maps.Equal(s.Trusted, next.Trusted) || current != q {
			t.Fatal("data path changed session policy")
		}
	})
}
