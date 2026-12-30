package simulator

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/glebvmx/rattler-arp/oracle"
)

// SessionEvent binds a packet or control event to its capture generation.
type SessionEvent struct {
	Generation uint64
	Event      oracle.Event
}

func sessionWire(ttl uint64, capacity uint32, events []SessionEvent) ([]byte, error) {
	if capacity > maxEntries || len(events) < 1 || len(events) > MaxSteps {
		return nil, fmt.Errorf("invalid session capacity %d or event count %d", capacity, len(events))
	}
	le := binary.LittleEndian
	b := (Trace{TTL: ttl, Capacity: capacity}).wire()
	for i, v := range events {
		e := v.Event
		// Bound the entire request including each generation and event header.
		if len(e.Data) > maxPayload || len(b)+39+len(e.Data) > maxTraceBytes {
			return nil, fmt.Errorf("session input too large at event %d", i+1)
		}
		b = le.AppendUint64(b, v.Generation)
		b = append(b, e.Kind)
		b = le.AppendUint64(b, e.Now)
		b = appendKey(b, e.Key)
		b = le.AppendUint64(b, e.MAC)
		b = le.AppendUint32(b, uint32(len(e.Data)))
		b = append(b, e.Data...)
	}
	return b, nil
}

// RunSession replays a bounded history from an empty session. It checks every
// transition and returns only the last worker action, so replaying a prefix
// never asks the caller to send its earlier frames again.
func RunSession(ctx context.Context, worker string, ttl uint64, capacity uint32, events []SessionEvent) (oracle.Action, error) {
	input, err := sessionWire(ttl, capacity, events)
	if err != nil {
		return oracle.Action{}, err
	}
	var last oracle.Action
	err = runWorker(ctx, worker, []string{"--linux"}, input, func(out io.Reader) error {
		var err error
		last, err = compareSession(out, oracle.State{TTL: ttl, Capacity: capacity}, events)
		return err
	})
	if err != nil {
		return oracle.Action{}, err
	}
	return last, nil
}

func compareSession(out io.Reader, s oracle.State, events []SessionEvent) (oracle.Action, error) {
	if len(events) == 0 {
		return oracle.Action{}, fmt.Errorf("empty session")
	}
	var q oracle.Session
	var final bytes.Buffer
	r := bufio.NewReader(out)
	seen := make(map[oracle.Key]bool)
	le := binary.LittleEndian
	for i, v := range events {
		var a oracle.Action
		s, q, a = oracle.SessionStep(s, q, v.Generation, v.Event)
		// Compare bytes so that a noncanonical boolean cannot pass as true.
		var got, want [27]byte
		if _, err := binary.Encode(want[:], le, q); err != nil {
			return oracle.Action{}, err
		}
		if _, err := io.ReadFull(r, got[:]); err != nil {
			return oracle.Action{}, fmt.Errorf("event %d session: %w", i+1, err)
		}
		if got != want {
			return oracle.Action{}, fmt.Errorf("event %d session %x, want %+v", i+1, got, q)
		}
		var report io.Reader = r
		if i == len(events)-1 {
			report = io.TeeReader(r, &final)
		}
		if err := compareStep(report, s, a, seen); err != nil {
			return oracle.Action{}, fmt.Errorf("event %d generation=%d kind=%d: %w", i+1, v.Generation, v.Event.Kind, err)
		}
	}
	if _, err := r.ReadByte(); err != io.EOF {
		return oracle.Action{}, fmt.Errorf("expected session EOF, got %v", err)
	}
	// compareStep checked the full header, payload and cache before use.
	h := final.Next(21)
	a := oracle.Action{Kind: h[8], MAC: le.Uint64(h[9:])}
	if n := le.Uint32(h[17:]); n != 0 {
		a.Data = bytes.Clone(final.Next(int(n)))
	}
	return a, nil
}
