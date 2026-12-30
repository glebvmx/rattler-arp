package simulator

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

func TestIPv4Transcript(t *testing.T) {
	tr := Trace{TTL: 10, Capacity: 1, Strict: true, Trusted: []Binding{{host(2), mac(2)}},
		Events: []oracle.Event{
			{Kind: frameReceive, Now: 1, Key: host(1), MAC: mac(1), Data: frameBytes(t, fromPeer+untagged+peerRequest)},
			{Kind: frameAnnounce, Now: 2, Key: host(1), MAC: mac(1)},
			{Kind: lookup, Now: 3, Key: host(2)},
		},
	}
	want := []oracle.Action{
		{Kind: 6, Data: frameBytes(t, toPeer+untagged+localReply)},
		{Kind: 7, Data: frameBytes(t, fromLocal+untagged+localAnnounce)},
		{Kind: 1, MAC: mac(2)},
	}
	var out bytes.Buffer
	var ends []int
	for i, a := range want {
		for _, field := range []any{
			uint64(i + 1), a.Kind, a.MAC, uint32(len(a.Data)), a.Data,
			uint32(1), host(2), mac(2), uint64(1), false,
		} {
			if err := binary.Write(&out, binary.LittleEndian, field); err != nil {
				t.Fatal(err)
			}
		}
		ends = append(ends, out.Len())
	}
	b := out.Bytes()
	got, err := compareIPv4(bytes.NewReader(b), tr)
	if err != nil || len(got) != len(want) {
		t.Fatalf("valid transcript returned %d actions, %v", len(got), err)
	}
	for i, a := range got {
		if a.Kind != want[i].Kind || a.MAC != want[i].MAC || !bytes.Equal(a.Data, want[i].Data) {
			t.Fatalf("action %d got %+v, want %+v", i+1, a, want[i])
		}
	}
	reject := func(data []byte, message string) {
		t.Helper()
		got, err := compareIPv4(bytes.NewReader(data), tr)
		if got != nil || err == nil || !strings.Contains(err.Error(), message) {
			t.Fatalf("expected no partial output and %q, got %d actions, %v", message, len(got), err)
		}
	}
	for event, i := 0, 0; i < len(b); i++ {
		if i == ends[event] {
			event++
		}
		message := fmt.Sprintf("IPv4 event %d (", event+1)
		reject(b[:i], message)
		b[i] ^= 0xff
		reject(b, message)
		b[i] ^= 0xff
	}
	reject(append(b, 0), "trailing")
}

func TestIPv4Boundaries(t *testing.T) {
	worker := workerPath(t)
	for _, link := range []int{0, 1, 3, 4} {
		local, peer := scope(host(1), link), scope(host(2), link)
		t.Run(fmt.Sprintf("vlan=%d", local.VLAN), func(t *testing.T) {
			limit := 1518
			if local.VLAN == 65535 {
				limit = 1514
			}
			frame := incomingFrame(1, 2, local.VLAN)
			padded := append(bytes.Clone(frame), make([]byte, limit+1-len(frame))...)
			bad := bytes.Clone(frame)
			bad[6] ^= 2 // Ethernet source no longer matches the ARP sender.
			tr := Trace{TTL: 20, Capacity: 1, Strict: true, Trusted: []Binding{{peer, mac(2)}}}
			var kinds []byte
			add := func(now uint64, kind uint8, key oracle.Key, addr uint64, data []byte, want byte) {
				tr.Events = append(tr.Events, oracle.Event{Kind: kind, Now: now, Key: key, MAC: addr, Data: data})
				kinds = append(kinds, want)
			}
			add(1, frameReceive, local, mac(1), frame, 6)
			// A malformed envelope at time 999 cannot advance the clock,
			// purge the row, replace it or cause a retrograde rejection at 2.
			add(999, tick, peer, 0, nil, 3)
			add(999, lookup, peer, mac(2), nil, 3)
			add(999, configureStatic, peer, mac(2), []byte{0}, 3)
			add(999, removeStatic, peer, 0, []byte{0}, 3)
			add(999, request, local, mac(1), target(2), 3)
			add(999, announce, local, mac(1), nil, 3)
			add(999, receive, local, mac(1), packet(1, 2, 1), 3)
			add(999, frameReceive, local, mac(1), frame[:59], 3)
			add(999, frameReceive, local, mac(1), padded, 3)
			add(999, frameRequest, local, mac(1), target(2)[:3], 3)
			add(999, frameAnnounce, local, mac(1), []byte{1}, 3)
			add(999, 255, oracle.Key{}, 0, nil, 3)
			add(2, lookup, peer, 0, nil, 1)
			// Invalid contents inside an admitted envelope consume time.
			add(4, frameRequest, local, mac(1), make([]byte, 4), 3)
			add(3, lookup, peer, 0, nil, 3)
			add(4, lookup, peer, 0, nil, 1)
			add(6, frameReceive, local, mac(1), bad, 3)
			add(5, lookup, peer, 0, nil, 3)
			add(7, frameReceive, local, mac(1), padded[:limit], 6)
			add(26, lookup, peer, 0, nil, 1)
			add(27, lookup, peer, 0, nil, 2)
			add(27, tick, oracle.Key{}, 0, nil, 0)
			got, err := RunIPv4(t.Context(), worker, tr)
			if err != nil {
				t.Fatal(err)
			}
			for i, kind := range kinds {
				if got[i].Kind != kind || (kind == 1 && got[i].MAC != mac(2)) {
					t.Fatalf("event %d got %+v, want kind %d", i+1, got[i], kind)
				}
			}
		})
	}
}

// The low bits select the operation. The other bits vary time, ingress
// scope, sender identity and damage to otherwise valid frames.
func ipv4Program(program []byte, ttl uint64, capacity uint32, strict bool) Trace {
	tr := Trace{TTL: ttl, Capacity: capacity, Strict: strict}
	for link := range 5 {
		tr.Trusted = append(tr.Trusted, Binding{scope(host(2), link), mac(2)})
	}
	var now uint64
	for i := 0; i+1 < len(program); i += 2 {
		op, sel := program[i], program[i+1]
		now += uint64(op >> 5)
		link, id := int(sel>>4)%5, 2+(sel&1)
		local, peer := scope(host(1), link), scope(host(id), link)
		e := oracle.Event{Kind: lookup, Now: now, Key: peer}
		switch op & 15 {
		case 0:
			e.Kind, e.Key = tick, oracle.Key{}
		case 1:
			e.Kind, e.MAC = configureStatic, mac(id)
		case 2:
			e.Kind = removeStatic
		case 3:
			e.Kind, e.Key, e.MAC, e.Data = frameRequest, local, mac(1), target(id)
		case 4:
			e.Kind, e.Key, e.MAC = frameAnnounce, local, mac(1)
		case 5, 6, 7, 8, 9:
			e.Kind, e.Key, e.MAC = frameReceive, local, mac(1)
			e.Data = incomingFrame(1+((sel>>1)&1), id, local.VLAN)
			switch op & 15 {
			case 7:
				e.Data[int(sel)%len(e.Data)] ^= 1 << (op >> 5)
			case 8:
				e.Data = e.Data[:int(sel)%60]
			case 9:
				e.Data = program[i:min(i+60, len(program))]
			}
		case 10:
			e.MAC = mac(id)
		case 11:
			e.Now = 0
		case 12:
			e.Key.VLAN = 4095
		case 13:
			e.Kind, e.Key, e.MAC, e.Data = receive, local, mac(1), packet(1, id, 1)
		}
		tr.Events = append(tr.Events, e)
	}
	return tr
}

func TestIPv4Differential(t *testing.T) {
	worker := workerPath(t)
	r := rand.New(rand.NewPCG(826, 100))
	program := make([]byte, 2*10000)
	for i := range program {
		program[i] = byte(r.Uint32())
	}
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict=%t", strict), func(t *testing.T) {
			tr := ipv4Program(program, 37, 4, strict)
			actions, err := RunIPv4(t.Context(), worker, tr)
			if err != nil {
				t.Fatal(err)
			}
			if len(actions) != len(tr.Events) {
				t.Fatalf("got %d actions for %d events", len(actions), len(tr.Events))
			}
			t.Logf("checked %d events", len(actions))
		})
	}
}

func FuzzIPv4Worker(f *testing.F) {
	worker := workerPath(f)
	f.Add([]byte{5, 0, 14, 0, 7, 2, 0, 0}, uint64(1), uint8(1), true)
	f.Add([]byte{1, 16, 2, 16, 8, 16, 3, 16}, ^uint64(0), uint8(0), false)
	f.Fuzz(func(t *testing.T, data []byte, ttl uint64, capacity uint8, strict bool) {
		program := append([]byte{5, 0, 14, 0}, data[:min(len(data), 256)]...)
		tr := ipv4Program(program, ttl, uint32(capacity%9), strict)
		if _, err := RunIPv4(t.Context(), worker, tr); err != nil {
			t.Fatal(err)
		}
	})
}
