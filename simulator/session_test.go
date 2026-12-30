package simulator

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

func TestSessionInputLimits(t *testing.T) {
	if _, err := sessionWire(1, 1, nil); err == nil {
		t.Fatal("accepted an empty batch")
	}
	if _, err := sessionWire(1, maxEntries+1, []SessionEvent{{}}); err == nil {
		t.Fatal("accepted excess capacity")
	}
	if _, err := sessionWire(1, 1, make([]SessionEvent, MaxSteps+1)); err == nil {
		t.Fatal("accepted excess step count")
	}
	b := make([]byte, maxPayload+1)
	if _, err := sessionWire(1, 1, []SessionEvent{{Event: oracle.Event{Data: b}}}); err == nil {
		t.Fatal("accepted an oversized payload")
	}
	events := make([]SessionEvent, 256)
	for i := range events {
		events[i].Event.Data = b[:maxPayload]
	}
	if _, err := sessionWire(1, 1, events); err == nil {
		t.Fatal("failed to include event headers in the size limit")
	}
}

func TestSessionTranscript(t *testing.T) {
	q := oracle.Session{Generation: 1, Active: true, Local: host(1), MAC: mac(1)}
	events := []SessionEvent{
		{1, oracle.Event{Kind: oracle.SessionBind, Now: 1, Key: q.Local, MAC: q.MAC}},
		{1, oracle.Event{Kind: frameRequest, Now: 2, Key: q.Local, MAC: q.MAC, Data: target(2)}},
	}
	frame, err := oracle.EncodeFrame(arpPacket(1, 1, 2), q.Local.VLAN)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	for _, field := range []any{
		q, uint64(1), uint8(0), uint64(0), uint32(0), uint32(0),
		q, uint64(2), uint8(5), uint64(0), uint32(60), frame, uint32(0),
	} {
		if err := binary.Write(&out, binary.LittleEndian, field); err != nil {
			t.Fatal(err)
		}
	}
	check := func(b []byte) error {
		a, err := compareSession(bytes.NewReader(b), oracle.State{TTL: 10, Capacity: 1}, events)
		if err == nil && (a.Kind != 5 || !bytes.Equal(a.Data, frame)) {
			t.Fatal("lost the worker request")
		}
		if err != nil && (a.Kind != 0 || a.MAC != 0 || len(a.Data) != 0) {
			t.Fatal("returned an action after a transcript mismatch")
		}
		return err
	}
	b := out.Bytes()
	if err := check(b); err != nil {
		t.Fatal(err)
	}
	for i := range b {
		if check(b[:i]) == nil {
			t.Fatalf("accepted truncation at offset %d", i)
		}
		b[i] ^= 0xff
		if check(b) == nil {
			t.Fatalf("accepted corruption at offset %d", i)
		}
		b[i] ^= 0xff
	}
	if check(append(b, 0)) == nil {
		t.Fatal("accepted trailing data")
	}
}

func TestSessionBoundaries(t *testing.T) {
	worker := workerPath(t)
	const end = ^uint64(0)
	local, peer := host(1), host(2)
	rx := oracle.Event{Kind: frameReceive, Now: 2, Key: local, MAC: mac(1), Data: incomingFrame(1, 2, local.VLAN)}
	bind := oracle.Event{Kind: oracle.SessionBind, Now: 1, Key: local, MAC: mac(1)}
	fence := oracle.Event{Kind: oracle.SessionFence}
	query := oracle.Event{Kind: lookup, Key: peer, Now: 3}
	var history []SessionEvent
	step := func(g uint64, e oracle.Event, kind uint8) {
		t.Helper()
		history = append(history, SessionEvent{g, e})
		a, err := RunSession(t.Context(), worker, 10, 1, history)
		if err != nil {
			t.Fatal(err)
		}
		if a.Kind != kind || (kind == 1 && a.MAC != mac(2)) {
			t.Fatalf("event %d got %+v, want kind %d", len(history), a, kind)
		}
	}
	step(0, bind, 3)
	step(1, bind, 0)
	step(1, rx, 6)
	step(1, query, 1)
	step(2, fence, 3)
	step(1, query, 1)
	step(1, fence, 0) // A stale clock cannot defeat link deletion.
	step(1, query, 3)
	step(1, bind, 3)
	step(2, bind, 3) // Older clock consumes this generation.
	bind.Now = 3
	step(2, bind, 3)
	step(end, bind, 0)
	rx.Now = end
	step(1, rx, 3) // No clock advance from the old socket.
	step(end, query, 2)
	rx.Now = 3
	step(end, rx, 6)
	step(0, bind, 3)
	step(2, fence, 3)
	step(end, query, 1)
	query.Now = 13
	step(end, query, 2)
	step(end, fence, 0)
	step(end, bind, 3)
}

// A program mixes lifecycle, stale metadata, traffic and clock changes.
func sessionScript(local oracle.Key, now uint64, program []byte) []SessionEvent {
	peer := local
	peer.IP = host(2).IP
	frame := incomingFrame(1, 2, local.VLAN)
	var g uint64
	events := make([]SessionEvent, len(program))
	for i, op := range program {
		now += [...]uint64{0, 1, 2, 9, 10, 11, 100, 1000}[op>>5]
		captured := g
		e := oracle.Event{Kind: frameReceive, Now: now, Key: local, MAC: mac(1), Data: frame}
		switch op % 32 {
		case 0, 1, 2, 3, 4, 5:
			g++
			captured = g
			e.Kind, e.Data = oracle.SessionBind, nil
			if op%32 == 4 {
				e.MAC = 0
			}
			if op%32 == 5 {
				e.Data = []byte{1}
			}
		case 6:
			e = oracle.Event{Kind: oracle.SessionFence, Now: now}
		case 7:
			e = oracle.Event{Kind: oracle.SessionFence, Now: now}
			captured--
		case 8:
			e.Kind, e.Data = oracle.SessionBind, nil
		case 9, 10, 11:
			e = oracle.Event{Kind: lookup, Now: now, Key: peer}
		case 12:
			e.Key.Interface++
		case 13:
			e.Key.VLAN ^= 1
		case 14:
			e.Key.IP++
		case 15:
			e.MAC++
		case 16:
			captured--
		case 17:
			captured++
		case 18:
			e.Kind = configureStatic
		case 19:
			e.Kind = receive
			e.Data = packet(1, 2, 1)
		case 20:
			e.Data = frame[:59]
		case 21:
			e.Data = program[i:min(i+60, len(program))]
		case 22:
			e.Now = 0
		case 23:
			e.Data = incomingFrame(2, 2, local.VLAN)
		case 24:
			e.Data = incomingFrame(1, 3, local.VLAN)
		case 25, 26:
			e.Kind, e.Data = frameRequest, target(2)
		case 27:
			e.Kind = lookup
			e.Key = peer
			e.Key.Interface++
		}
		events[i] = SessionEvent{captured, e}
	}
	return events
}

func TestSessionDifferential(t *testing.T) {
	worker := workerPath(t)
	for _, vlan := range []uint16{65535, 0, 100, 4094} {
		t.Run(fmt.Sprintf("vlan=%d", vlan), func(t *testing.T) {
			local := host(1)
			local.VLAN = vlan
			r := rand.New(rand.NewPCG(826, uint64(vlan)))
			program := []byte{0, 28, 9, 6, 9, 0, 16, 9, 28, 9}
			for len(program) < 5000 {
				program = append(program, byte(r.Uint32()))
			}
			if _, err := RunSession(t.Context(), worker, 10, 1, sessionScript(local, 0, program)); err != nil {
				t.Fatal(err)
			}
			t.Logf("checked %d events", len(program))
		})
	}
}

func FuzzSessionWorker(f *testing.F) {
	worker := workerPath(f)
	f.Add([]byte{9, 6, 0, 16, 9, 28}, uint64(0), uint8(1))
	f.Add([]byte{7, 25, 21, 8, 0, 28}, ^uint64(0)-1, uint8(0))
	f.Fuzz(func(t *testing.T, program []byte, now uint64, mode uint8) {
		script := append([]byte{0, 28}, program[:min(128, len(program))]...)
		events := sessionScript(scope(host(1), int(mode%5)), now, script)
		if _, err := RunSession(t.Context(), worker, 10, uint32(mode%4), events); err != nil {
			t.Fatal(err)
		}
	})
}
