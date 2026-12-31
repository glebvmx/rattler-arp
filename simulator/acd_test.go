package simulator

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

const (
	acdBegin = 11
	acdPoll  = 12
	acdReset = 14
)

func acdNode(id uint8, vlan uint16) oracle.ACD {
	key := host(1)
	key.VLAN = vlan
	return oracle.ACD{Key: key, MAC: mac(id)}
}

func acdTimer(q oracle.ACD, kind uint8, now uint64, jitter uint16) oracle.Event {
	return oracle.Event{Kind: kind, Now: now, Key: q.Key, MAC: q.MAC, Data: binary.BigEndian.AppendUint16(nil, jitter)}
}

func acdFrame(q oracle.ACD, now uint64, data []byte) oracle.Event {
	return oracle.Event{Kind: frameReceive, Now: now, Key: q.Key, MAC: q.MAC, Data: data}
}

func acdLinkReset(q oracle.ACD, now uint64) oracle.Event {
	return oracle.Event{Kind: acdReset, Now: now, Key: q.Key, MAC: q.MAC}
}

type acdSnapshot struct {
	Now    uint64
	ACD    oracle.ACD
	Action oracle.Action
	Cache  []resolverRow
}

func readACD(r io.Reader, state oracle.State, q oracle.ACD, action oracle.Action, keep bool) (acdSnapshot, error) {
	var got acdSnapshot
	var prefix [47]byte
	le := binary.LittleEndian
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return got, fmt.Errorf("ACD prefix: %w", err)
	}
	if _, err := binary.Decode(prefix[:], le, &got.ACD); err != nil {
		return got, err
	}
	// binary.Decode maps every nonzero byte to true. The wire only allows 1.
	if prefix[38] > 1 || got.ACD != q {
		return got, fmt.Errorf("ACD %+v (defended byte=%d), want %+v", got.ACD, prefix[38], q)
	}
	var report bytes.Buffer
	if keep {
		r = io.TeeReader(r, &report)
	}
	if err := compareStep(r, state, action, make(map[oracle.Key]bool)); err != nil || !keep {
		return got, err
	}
	// Retain actual worker bytes only after all sizes and fields were checked.
	header := report.Next(21)
	got.Now, got.Action.Kind, got.Action.MAC = le.Uint64(header), header[8], le.Uint64(header[9:])
	if size := le.Uint32(header[17:]); size != 0 {
		got.Action.Data = bytes.Clone(report.Next(int(size)))
	}
	got.Cache = make([]resolverRow, le.Uint32(report.Next(4)))
	return got, binary.Read(&report, le, got.Cache)
}

func replayACD(t *testing.T, worker, name string, initial oracle.ACD, tr Trace, kinds ...uint8) []acdSnapshot {
	t.Helper()
	return replayDetector(t, worker, name, initial, tr, false, kinds...)
}

func replayDetector(t *testing.T, worker, name string, initial oracle.ACD, tr Trace, endpoint bool, kinds ...uint8) []acdSnapshot {
	keep := name != "" || len(kinds) > 0
	mode, transition, label := "--acd", oracle.ACDStep, "acd"
	if endpoint {
		mode, transition, label = "--endpoint", oracle.EndpointStep, "endpoint"
	}
	t.Helper()
	if err := tr.validate(); err != nil {
		t.Fatal(err)
	}
	wire := tr.wire()
	offset := 17 + 18*len(tr.Trusted)
	input := appendKey(wire[:offset:offset], initial.Key)
	input = binary.LittleEndian.AppendUint64(input, initial.MAC)
	input = append(input, wire[offset:]...)
	q := initial
	state := oracle.State{TTL: tr.TTL, Capacity: tr.Capacity, Strict: tr.Strict, Trusted: make(map[oracle.Key]uint64)}
	for _, b := range tr.Trusted {
		state.Trusted[b.Key] = b.MAC
	}
	var actual []acdSnapshot
	err := runWorker(t.Context(), worker, []string{mode}, input, func(out io.Reader) error {
		r := bufio.NewReader(out)
		for i, e := range tr.Events {
			var action oracle.Action
			state, q, action = transition(state, q, e)
			got, err := readACD(r, state, q, action, keep)
			if err != nil {
				return fmt.Errorf("event %d (kind=%d now=%d key=%+v length=%d): %w", i+1, e.Kind, e.Now, e.Key, len(e.Data), err)
			}
			if keep {
				actual = append(actual, got)
			}
		}
		if _, err := r.ReadByte(); err == nil {
			return fmt.Errorf("trailing ACD output")
		} else if err != io.EOF {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if !keep {
		return nil
	}
	if len(kinds) != len(actual) {
		t.Fatalf("%s: expected %d actions, got %d", name, len(kinds), len(actual))
	}
	for i, kind := range kinds {
		if actual[i].Action.Kind != kind {
			t.Fatalf("%s event %d: got action %d, want %d", name, i+1, actual[i].Action.Kind, kind)
		}
	}
	if name == "" {
		return actual
	}
	record, err := json.Marshal(struct {
		Case    string
		Initial oracle.ACD
		Trace   Trace
		Actual  []acdSnapshot
	}{name, initial, tr, actual})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s-evidence %s", label, record)
	return actual
}

func acdTraffic(t testing.TB, q oracle.ACD) (probe, claim []byte) {
	t.Helper()
	p := oracle.Packet{Op: 1, SHA: mac(2), TPA: q.Key.IP}
	probe, err := oracle.EncodeFrame(p, q.Key.VLAN)
	if err != nil {
		t.Fatal(err)
	}
	p.SPA = q.Key.IP
	claim, err = oracle.EncodeFrame(p, q.Key.VLAN)
	if err != nil {
		t.Fatal(err)
	}
	return probe, claim
}

func TestACDDifferential(t *testing.T) {
	worker := workerPath(t)
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict=%t", strict), func(t *testing.T) {
			r := rand.New(rand.NewPCG(0x617270, 11))
			q := acdNode(1, 65535)
			if strict {
				q.Key.VLAN = 100
			}
			peer := host(2)
			peer.VLAN = q.Key.VLAN
			tr := Trace{TTL: 5000, Capacity: 4, Strict: strict, Trusted: []Binding{{peer, mac(2)}}}
			probe, claim := acdTraffic(t, q)
			// Ten tentative losses make the next Begin subject to the rate limit.
			for i := range uint64(10) {
				tr.Events = append(tr.Events, acdTimer(q, acdBegin, 2*i, 0), acdFrame(q, 2*i+1, claim))
			}
			tr.Events = append(tr.Events, acdTimer(q, acdBegin, 60018, 0), acdTimer(q, acdBegin, 60019, 0))
			now := uint64(60019)
			deltas := [...]uint64{0, 1, 999, 1000, 1001, 1999, 2000, 2001, 9999, 10000, 59999, 60000}
			for len(tr.Events) < 5995 {
				now += deltas[r.IntN(len(deltas))]
				j := uint16(r.IntN(1001))
				e := acdTimer(q, acdPoll, now, j)
				switch r.IntN(36) {
				case 0, 1, 2, 3, 4, 5:
					e.Kind = acdBegin
				case 6:
					e = acdLinkReset(q, now)
				case 7:
					e.Kind = acdReset // Invalid nonempty reset.
				case 8:
					e.Key.Interface++
				case 9:
					e.MAC = mac(3)
				case 10:
					e.Data = []byte{0xff, 0xff}
				case 11:
					e.Data = make([]byte, []int{0, 1, 3}[r.IntN(3)])
				case 12:
					e.Now = 0
				case 13:
					e.Kind = uint8(r.Uint32())
				case 14:
					e = acdFrame(q, now, probe)
				case 15:
					e = acdFrame(q, now, claim)
				case 16, 17, 18:
					e = acdFrame(q, now, incomingFrame(uint8(1+r.IntN(2)), uint8(2+r.IntN(2)), q.Key.VLAN))
				case 19:
					e = acdFrame(q, now, bytes.Clone(probe))
					e.Data[r.IntN(len(e.Data))] ^= 1 << r.IntN(8)
				case 20:
					e = acdFrame(q, now, claim[:r.IntN(60)])
				case 21:
					e.Key.IP = 0
				}
				tr.Events = append(tr.Events, e)
			}
			const end = ^uint64(0)
			tr.Events = append(tr.Events, acdLinkReset(q, end-501), acdTimer(q, acdBegin, end-500, 501),
				acdTimer(q, acdPoll, end-1, 0), acdTimer(q, acdPoll, end, 0), acdTimer(q, acdPoll, 0, 0))
			replayACD(t, worker, "", q, tr)
			t.Logf("checked %d events", len(tr.Events))
		})
	}
}

func FuzzACDWorker(f *testing.F) {
	worker := workerPath(f)
	f.Add([]byte{0, 1, 2, 2, 3, 4, 3, 4, 5}, uint64(0), uint16(0), false)
	f.Add([]byte{0, 4, 0, 5, 0, 7}, ^uint64(0)-1000, uint16(1000), true)
	f.Add([]byte{0, 1, 6, 7}, uint64(1), uint16(1001), true)
	f.Fuzz(func(t *testing.T, script []byte, now uint64, jitter uint16, strict bool) {
		q := acdNode(1, 0)
		if strict {
			q.Key.VLAN = 4094
		}
		probe, claim := acdTraffic(t, q)
		tr := Trace{TTL: 4000, Capacity: 2, Strict: strict}
		for i, op := range script[:min(len(script), 128)] {
			now += [...]uint64{0, 0, 1000, 2000, 1, 9999, 10000, 60000}[op%8]
			e := acdTimer(q, acdPoll, now, jitter)
			switch op % 8 {
			case 0:
				e.Kind = acdBegin
			case 4:
				e = acdFrame(q, now, probe)
			case 5:
				e = acdFrame(q, now, claim)
			case 6:
				e = acdFrame(q, now, script[i:min(len(script), i+128)])
			case 7:
				e = acdLinkReset(q, now)
			}
			tr.Events = append(tr.Events, e)
		}
		tr.Events = append(tr.Events, acdTimer(q, acdPoll, ^uint64(0), 0))
		replayACD(t, worker, "", q, tr)
	})
}
