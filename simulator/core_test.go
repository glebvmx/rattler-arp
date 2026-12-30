package simulator

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

func coreFixture() CoreTrace {
	return CoreTrace{
		Version: 1, TTL: 10, Capacity: 1,
		Ports: []oracle.CorePort{{Interface: 1, VLAN: 65535, Peers: []uint32{host(2).IP}}},
		Events: []oracle.CoreEvent{{
			Generation: 1, Revision: 1, Strict: true,
			Trusted: []oracle.CoreBinding{{IP: host(2).IP, MAC: mac(2)}},
			Event:   oracle.Event{Kind: oracle.CoreBind, Now: 1, Key: host(1), MAC: mac(1)},
		}},
	}
}

func TestCoreInputLimits(t *testing.T) {
	for name, change := range map[string]func(*CoreTrace){
		"version":  func(tr *CoreTrace) { tr.Version = 2 },
		"capacity": func(tr *CoreTrace) { tr.Capacity = 65 },
		"no-ports": func(tr *CoreTrace) { tr.Ports = nil },
		"port-limit": func(tr *CoreTrace) {
			for i := 1; i <= 32; i++ {
				p := tr.Ports[0]
				p.VRF = uint32(i)
				tr.Ports = append(tr.Ports, p)
			}
		},
		"port-index":     func(tr *CoreTrace) { tr.Events[0].Port = 1 },
		"duplicate-port": func(tr *CoreTrace) { tr.Ports = append(tr.Ports, tr.Ports[0]) },
		"interface":      func(tr *CoreTrace) { tr.Ports[0].Interface = 0 },
		"vid":            func(tr *CoreTrace) { tr.Ports[0].VLAN = 4095 },
		"no-peers":       func(tr *CoreTrace) { tr.Ports[0].Peers = nil },
		"peer-limit": func(tr *CoreTrace) {
			for id := uint8(3); id <= 18; id++ {
				tr.Ports[0].Peers = append(tr.Ports[0].Peers, host(id).IP)
			}
		},
		"duplicate-peer": func(tr *CoreTrace) { tr.Ports[0].Peers = []uint32{1, 1} },
		"peer-ip":        func(tr *CoreTrace) { tr.Ports[0].Peers[0] = 0xe0000000 },
		"no-events":      func(tr *CoreTrace) { tr.Events = nil },
		"event-limit":    func(tr *CoreTrace) { tr.Events = make([]oracle.CoreEvent, 4097) },
		"data":           func(tr *CoreTrace) { tr.Events[0].Event.Data = make([]byte, 2049) },
		"binding-limit": func(tr *CoreTrace) {
			for id := uint8(3); id <= 66; id++ {
				tr.Events[0].Trusted = append(tr.Events[0].Trusted, oracle.CoreBinding{IP: host(id).IP, MAC: mac(id)})
			}
		},
		"binding-ip":  func(tr *CoreTrace) { tr.Events[0].Trusted[0].IP = 0 },
		"binding-mac": func(tr *CoreTrace) { tr.Events[0].Trusted[0].MAC = 1 << 40 },
		"wide-mac":    func(tr *CoreTrace) { tr.Events[0].Trusted[0].MAC = 1 << 48 },
		"duplicate-binding": func(tr *CoreTrace) {
			tr.Events[0].Trusted = append(tr.Events[0].Trusted, oracle.CoreBinding{IP: host(2).IP, MAC: mac(3)})
		},
		"unexpected-strict": func(tr *CoreTrace) {
			tr.Events[0].Event.Kind = frameReceive
			tr.Events[0].Trusted = nil
		},
		"unexpected-table": func(tr *CoreTrace) {
			tr.Events[0].Event.Kind = oracle.CoreFence
			tr.Events[0].Strict = false
		},
	} {
		t.Run(name, func(t *testing.T) {
			tr := coreFixture()
			change(&tr)
			if tr.Validate() == nil {
				t.Fatal("accepted invalid input")
			}
		})
	}
}

// An independent transcription of a bind and a request/reply exchange.
// A valid first record must never escape if a later record is corrupt.
func TestCoreTranscript(t *testing.T) {
	tr := coreFixture()
	tr.Events = append(tr.Events, oracle.CoreEvent{
		Generation: 1, Revision: 1,
		Event: oracle.Event{Kind: frameReceive, Now: 2, Key: host(1), MAC: mac(1), Data: frameBytes(t, fromPeer+untagged+peerRequest)},
	})
	reply := frameBytes(t, toPeer+untagged+localReply)
	var out bytes.Buffer
	for i := range tr.Events {
		fields := []any{
			uint16(0), uint32(0), uint64(1), uint64(1), true, host(1), mac(1), true,
			uint8(1), host(2), mac(2), uint64(0), uint8(1),
			uint8(1), oracle.Slot{Key: host(2)}, uint64(0),
			uint64(0), uint64(0), uint64(i + 1),
		}
		if i == 0 {
			fields = append(fields, uint8(0), uint64(0), uint32(0), uint32(0))
		} else {
			fields = append(fields, uint8(6), uint64(0), uint32(60), reply, uint32(1), host(2), mac(2), uint64(2), false)
		}
		for _, field := range fields {
			if err := binary.Write(&out, binary.LittleEndian, field); err != nil {
				t.Fatal(err)
			}
		}
	}
	check := func(b []byte) error {
		got, err := compareCore(bytes.NewReader(b), tr)
		if err != nil && got != nil {
			t.Fatal("returned partial output")
		}
		if err == nil && (len(got) != 2 || len(got[0].Trusted) != 1 ||
			got[0].Trusted[0] != (CoreRow{Key: host(2), MAC: mac(2), Static: true}) ||
			!bytes.Equal(got[1].Result.Action.Data, reply) ||
			len(got[1].Cache) != 1 || got[1].Cache[0] != (CoreRow{Key: host(2), MAC: mac(2), At: 2})) {
			t.Fatal("lost the verified reply or learned binding")
		}
		return err
	}
	b := out.Bytes()
	if err := check(b); err != nil {
		t.Fatal(err)
	}
	for i := range b {
		if check(b[:i]) == nil {
			t.Fatalf("accepted truncation at %d", i)
		}
		b[i] ^= 0xff
		if check(b) == nil {
			t.Fatalf("accepted corruption at %d", i)
		}
		b[i] ^= 0xff
	}
	if check(append(b, 0)) == nil {
		t.Fatal("accepted trailing data")
	}
}

func TestCoreBoundaries(t *testing.T) {
	worker := workerPath(t)
	const end = ^uint64(0)
	tr := coreFixture()
	tr.Capacity = 64
	for id := uint8(3); id <= 65; id++ {
		if id <= 17 {
			tr.Ports[0].Peers = append(tr.Ports[0].Peers, host(id).IP)
		}
		tr.Events[0].Trusted = append(tr.Events[0].Trusted, oracle.CoreBinding{IP: host(id).IP, MAC: mac(id)})
	}
	for n := 1; n < 32; n++ {
		p := tr.Ports[0]
		p.VRF = uint32(n)
		tr.Ports = append(tr.Ports, p)
	}
	first := &tr.Events[0]
	first.Port, first.VRF, first.Generation, first.Revision = 31, 31, end, end
	add := func(e oracle.Event) {
		tr.Events = append(tr.Events, oracle.CoreEvent{Port: 31, VRF: 31, Generation: end, Revision: end, Event: e})
	}
	for id := uint8(2); id <= 17; id++ {
		add(resolveEvent(host(id), 2, end-uint64(id)))
	}
	for id := uint8(2); id <= 65; id++ {
		add(oracle.Event{Kind: configureStatic, Key: host(id), MAC: mac(id), Now: 3})
	}
	add(oracle.Event{Kind: frameReceive, Key: host(1), MAC: mac(1), Now: end, Data: make([]byte, 2048)})
	add(oracle.Event{Kind: oracle.CoreFence, Key: host(1), Now: 0})
	add(oracle.Event{Kind: oracle.CoreBind, Key: host(1), MAC: mac(1), Now: end})
	got, err := RunCore(t.Context(), worker, tr)
	if err != nil {
		t.Fatal(err)
	}
	full, fenced, stale := got[len(got)-3], got[len(got)-2], got[len(got)-1]
	if len(full.Cache) != 64 || len(full.Trusted) != 64 || full.Result.Action.Kind != 3 || full.Now != end {
		t.Fatal("lost a full table on a malformed frame")
	}
	if fenced.Core.Active || fenced.Now != end || len(fenced.Cache)+len(fenced.Trusted) != 0 || stale.Result.Action.Kind != 3 {
		t.Fatal("fence or generation exhaustion failed")
	}
	for i, ticket := range fenced.Result.Cancelled {
		if ticket != end-uint64(i+2) || stale.Result.Cancelled[i] != 0 {
			t.Fatalf("incorrect ticket cancellation for slot %d", i)
		}
	}
}

// Two VRFs intentionally reuse every interface, VLAN and protocol address.
func coreProgram(program []byte, vlan uint16, now uint64, capacity uint32) CoreTrace {
	tr := CoreTrace{Version: 1, TTL: 10, Capacity: capacity}
	local := host(1)
	local.VLAN = vlan
	var gen, rev [2]uint64
	for i := range gen {
		tr.Ports = append(tr.Ports, oracle.CorePort{VRF: uint32(i), Interface: 1, VLAN: vlan, Peers: []uint32{host(2).IP, host(3).IP}})
	}
	for i := 0; i+1 < len(program); i += 2 {
		op, sel := program[i], program[i+1]
		p := sel & 1
		id := 2 + ((sel >> 1) & 1)
		peer := host(id)
		peer.VLAN = vlan
		now += [...]uint64{0, 1, 9, 10, 11, 999, 1000, 1001}[op>>5]
		x := oracle.CoreEvent{Port: uint16(p), VRF: uint32(p), Generation: gen[p], Revision: rev[p]}
		e := oracle.Event{Now: now, Key: local, MAC: mac(1)}
		switch op & 31 {
		case 0, 1, 2, 3, 4, 5:
			if op&31 < 4 {
				e.Kind = oracle.CoreBind
				gen[p]++
				rev[p] = 1
			} else {
				e.Kind = oracle.CoreUpdate
				rev[p]++
			}
			x.Generation, x.Revision, x.Strict = gen[p], rev[p], sel&4 != 0
			x.Trusted = []oracle.CoreBinding{{IP: peer.IP, MAC: mac(id)}}
			if sel&24 == 24 {
				e.MAC = 0
			}
		case 6, 7:
			e.Kind = oracle.CoreFence
			if op&31 == 7 {
				x.Revision--
			}
		case 8, 9, 10, 11:
			e.Kind, e.Key, e.MAC = op&3, peer, mac(id)
		case 12, 13, 14, 15, 16, 17, 18, 19, 20:
			e = resolveEvent(peer, now, uint64(i+1))
			switch op & 31 {
			case 14, 15:
				e = resolveEvent(peer, now, 0)
			case 16:
				e.Data[0] ^= 1
			case 17:
				e.Key.IP += 2
			case 18:
				e.Data = e.Data[:11]
			case 19:
				e.MAC++
			case 20:
				e = resolveEvent(peer, now, 1)
			}
		default:
			e.Kind, e.Data = frameReceive, incomingFrame(1+((sel>>2)&1), id, vlan)
			switch op & 31 {
			case 21:
				x.VRF ^= 1
			case 22:
				x.Generation--
			case 23:
				x.Revision++
			case 24:
				e.Key.Interface++
			case 25:
				e.Key.VLAN ^= 1
			case 26:
				e.Now = 0
			case 27:
				e.Data = program[i:min(i+60, len(program))]
			case 28:
				e.Kind = frameRequest
			}
		}
		x.Event = e
		tr.Events = append(tr.Events, x)
	}
	return tr
}

func TestCoreDifferential(t *testing.T) {
	worker := workerPath(t)
	for _, vlan := range []uint16{65535, 0, 100, 4094, 1} {
		t.Run(fmt.Sprintf("vlan=%d", vlan), func(t *testing.T) {
			r := rand.New(rand.NewPCG(826, uint64(vlan)))
			program := make([]byte, 2*4096)
			for i := range program {
				program[i] = byte(r.Uint32())
			}
			copy(program, []byte{0, 0, 0, 5, 12, 0, 13, 1, 30, 0, 14, 0, 4, 1, 6, 0})
			tr := coreProgram(program, vlan, 0, 2)
			if _, err := RunCore(t.Context(), worker, tr); err != nil {
				t.Fatal(err)
			}
			t.Logf("checked %d events", len(tr.Events))
		})
	}
}

func FuzzCoreWorker(f *testing.F) {
	worker := workerPath(f)
	f.Add([]byte{12, 0, 12, 2, 4, 0, 7, 0, 6, 0}, uint64(0), uint8(1))
	f.Add([]byte{29, 1, 9, 1, 5, 1, 12, 1, 14, 1}, ^uint64(0)-1, uint8(0))
	f.Fuzz(func(t *testing.T, program []byte, now uint64, mode uint8) {
		input := append([]byte{0, 0, 0, 5}, program[:min(len(program), 256)]...)
		tr := coreProgram(input, scope(host(1), int(mode%5)).VLAN, now, uint32(mode%5))
		if _, err := RunCore(t.Context(), worker, tr); err != nil {
			t.Fatal(err)
		}
	})
}
