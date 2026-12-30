package simulator

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"

	"github.com/glebvmx/rattler-arp/oracle"
)

const (
	tick uint8 = iota
	lookup
	configureStatic
	removeStatic
	request
	announce
	receive
	frameReceive
	frameRequest
	frameAnnounce
)

// Hosts 1..8 use the documentation subnet 192.0.2.0/24. Host 1 is local.
func host(id uint8) oracle.Key {
	return oracle.Key{Interface: 1, VLAN: 65535, IP: 0xc0000200 + uint32(id)}
}

func mac(id uint8) uint64 { return 0x020000000000 + uint64(id) }

func scope(k oracle.Key, n int) oracle.Key {
	switch n {
	case 1:
		k.VLAN = 100
	case 2:
		k.Interface = 2
	case 3:
		k.VLAN = 0
	case 4:
		k.VLAN = 4094
	}
	return k
}

func target(id uint8) []byte {
	return binary.BigEndian.AppendUint32(nil, host(id).IP)
}

func arpPacket(op, from, to uint8) oracle.Packet {
	p := oracle.Packet{Op: op, SHA: mac(from), SPA: host(from).IP, TPA: host(to).IP}
	if op == 2 && from != to {
		p.THA = mac(to)
	}
	return p
}

func packet(op, from, to uint8) []byte {
	p := arpPacket(op, from, to)
	b, err := oracle.Encode(p)
	if err != nil {
		panic(fmt.Sprintf("invalid simulator packet %+v: %v", p, err))
	}
	return b[:]
}

func incomingFrame(op, from uint8, vlan uint16) []byte {
	b, err := oracle.EncodeFrame(arpPacket(op, from, 1), vlan)
	if err != nil {
		panic(fmt.Sprintf("invalid simulator frame on VLAN %d: %v", vlan, err))
	}
	return b
}

// Generate begins with a stable boundary-case sequence, then explores state
// transitions and malformed payloads with a private, reproducible PRNG.
func Generate(seed uint64, steps int, strict bool) (Trace, error) {
	if steps < 1 || steps > MaxSteps {
		return Trace{}, fmt.Errorf("steps must be between 1 and %d", MaxSteps)
	}
	t := Trace{TTL: 7, Capacity: 4, Strict: strict}
	for id := uint8(2); id <= 6; id++ {
		t.Trusted = append(t.Trusted, Binding{Key: host(id), MAC: mac(id)})
	}
	for i := 1; i <= 4; i++ {
		t.Trusted = append(t.Trusted, Binding{Key: scope(host(2), i), MAC: mac(2)})
	}
	t.Events = boundaryCases()
	if steps <= len(t.Events) {
		t.Events = t.Events[:steps]
		return t, nil
	}
	r := rand.New(rand.NewPCG(seed, 0x617270))
	now := t.Events[len(t.Events)-1].Now
	for len(t.Events) < steps {
		now += uint64(r.IntN(3))
		t.Events = append(t.Events, randomEvent(r, now))
	}
	return t, nil
}

func boundaryCases() []oracle.Event {
	var events []oracle.Event
	now := uint64(1)
	add := func(kind uint8, key oracle.Key, addr uint64, data []byte) {
		events = append(events, oracle.Event{Kind: kind, Now: now, Key: key, MAC: addr, Data: data})
	}
	rx := func(data []byte) { add(receive, host(1), mac(1), data) }
	find := func(key oracle.Key) { add(lookup, key, 0, nil) }
	find(host(2))
	add(request, host(1), mac(1), target(2))
	add(announce, host(1), mac(1), nil)
	rx(packet(1, 2, 1))
	find(host(2))
	find(scope(host(2), 1))
	find(scope(host(2), 2))
	rx(packet(2, 3, 1))
	find(host(3))
	// Gratuitous traffic can refresh a live binding but cannot create one.
	rx(packet(1, 2, 2))
	rx(packet(2, 3, 3))
	rx(packet(1, 4, 4))
	rx(packet(2, 4, 4))
	rx(packet(1, 7, 1)) // Unknown sender under strict policy.
	rx(packet(1, 3, 8)) // Unrelated target.
	otherTHA := packet(2, 2, 1)
	otherTHA[23] = 8
	rx(otherTHA) // The target IP determines locality independently of THA.
	conflict := packet(1, 2, 1)
	conflict[13] = 8
	rx(conflict)
	localConflict := packet(1, 1, 1)
	localConflict[13] = 8
	rx(localConflict)
	rx(packet(1, 1, 1))
	now = 2
	rx(packet(1, 3, 3))
	add(removeStatic, host(3), 0, nil)

	// Expiration immediately before and at the TTL boundary, then stale time.
	now = 7
	find(host(2))
	now = 8
	find(host(2))
	rx(packet(1, 2, 2)) // An expired binding cannot be refreshed by GARP.
	add(tick, oracle.Key{}, 0, nil)
	find(host(2))
	find(host(3))
	now = 7
	add(tick, oracle.Key{}, 0, nil)
	add(configureStatic, host(6), mac(6), nil)
	rx(packet(1, 2, 1))
	now = 9
	for id := uint8(2); id <= 6; id++ {
		add(configureStatic, host(id), mac(id), nil)
	}
	rx(packet(1, 2, 1))
	rx(conflict) // Static mismatch in permissive mode, untrusted MAC in strict mode.
	rx(packet(1, 6, 1))
	add(configureStatic, host(2), mac(8), nil)
	now = 17
	find(host(2))
	for id := uint8(2); id <= 6; id++ {
		add(removeStatic, host(id), 0, nil)
	}
	add(configureStatic, host(7), mac(7), nil)
	find(host(7))
	add(removeStatic, host(7), 0, nil)

	// The fifth learning attempt crosses capacity. Expired rows from a
	// different interface or VLAN cannot make room for the incoming key.
	for id := uint8(2); id <= 6; id++ {
		rx(packet(1, id, 1))
	}
	find(host(6))
	now = 24
	add(receive, scope(host(1), 1), mac(1), packet(1, 2, 1))
	add(receive, scope(host(1), 2), mac(1), packet(1, 2, 1))
	rx(packet(1, 6, 1)) // Same segment, so reclaim expired peers.
	find(host(6))
	now = 31
	add(tick, oracle.Key{}, 0, nil)
	for i := 0; i <= 4; i++ {
		add(receive, scope(host(1), i), mac(1), packet(1, 2, 1))
		find(scope(host(2), i))
	}
	now = 38
	// A static insertion can reclaim exactly one of the four segments.
	add(configureStatic, host(3), mac(3), nil)
	add(tick, oracle.Key{}, 0, nil)
	add(removeStatic, host(3), 0, nil)

	now = 39
	for _, off := range []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 14, 24} {
		b := packet(1, 2, 1)
		b[off] = 0xff
		rx(b)
	}
	for _, off := range []int{0, 2, 6} {
		b := packet(1, 2, 1)
		b[off], b[off+1] = b[off+1], b[off]
		rx(b)
	}
	for _, field := range [][2]int{{8, 14}, {14, 18}, {24, 28}} {
		b := packet(1, 2, 1)
		clear(b[field[0]:field[1]])
		rx(b)
	}
	multicast := packet(1, 2, 1)
	multicast[8] |= 1
	rx(multicast)
	rx(nil)
	rx(packet(1, 2, 1)[:27])
	rx(append(packet(1, 2, 1), 0))
	add(request, host(1), mac(1), []byte{1, 2, 3})
	add(request, host(1), mac(1), []byte{0, 0, 0, 0})
	add(request, host(1), mac(1), []byte{0xdf, 0xff, 0xff, 0xff})
	add(request, host(1), mac(1), []byte{0xe0, 0, 0, 1})
	add(announce, host(1), 0, nil)
	add(configureStatic, host(2), 1<<48, nil)
	bad := host(2)
	bad.VLAN = 4095
	find(bad)
	bad = host(2)
	bad.IP = 0xe0000000
	find(bad)
	bad = host(2)
	bad.Interface = 0
	find(bad)
	add(255, host(1), mac(1), nil)

	now = 40
	for _, i := range []int{0, 1} {
		local := scope(host(1), i)
		add(frameRequest, local, mac(1), target(2))
		add(frameAnnounce, local, mac(1), nil)
		add(frameReceive, local, mac(1), incomingFrame(1, 2, local.VLAN))
		find(scope(host(2), i))
	}
	return events
}

func randomEvent(r *rand.Rand, now uint64) oracle.Event {
	id := uint8(2 + r.IntN(7))
	e := oracle.Event{Kind: uint8(r.IntN(16)), Now: now, Key: host(id)}
	switch e.Kind {
	case tick:
		e.Key = oracle.Key{}
	case lookup, removeStatic:
	case configureStatic:
		e.MAC = mac(id)
	case request, frameRequest:
		e.Key, e.MAC, e.Data = host(1), mac(1), target(id)
	case announce, frameAnnounce:
		e.Key, e.MAC = host(1), mac(1)
	case frameReceive:
		e.Key, e.MAC = scope(host(1), r.IntN(5)), mac(1)
		e.Data = incomingFrame(uint8(1+r.IntN(2)), id, e.Key.VLAN)
		if r.IntN(3) == 0 {
			e.Data[r.IntN(len(e.Data))] ^= 1 << r.IntN(8)
		}
	default:
		e.Kind, e.Key, e.MAC = receive, host(1), mac(1)
		op := uint8(1 + r.IntN(2))
		e.Data = packet(op, id, 1)
		switch r.IntN(10) {
		case 0:
			e.Data = packet(op, id, id)
		case 1:
			e.Data = make([]byte, r.IntN(65))
			for i := range e.Data {
				e.Data[i] = uint8(r.Uint32())
			}
		case 2:
			e.Data[r.IntN(28)] ^= 1 << r.IntN(8)
		case 3:
			e.Data[13] ^= 1
		}
	}
	if r.IntN(4) == 0 {
		e.Key = scope(e.Key, 1+r.IntN(4))
	}
	switch r.IntN(40) {
	case 0:
		e.Now = 0
	case 1:
		e.Key.IP = 0
	case 2:
		e.MAC = 1 << 40
	case 3:
		e.Key.VLAN = 4095
	}
	return e
}
