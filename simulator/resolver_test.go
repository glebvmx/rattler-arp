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

const resolve = 10

func resolveEvent(remote oracle.Key, now, ticket uint64) oracle.Event {
	data := binary.BigEndian.AppendUint64(target(1), ticket)
	return oracle.Event{Kind: resolve, Now: now, Key: remote, MAC: mac(1), Data: data}
}

type resolverRow struct {
	Key oracle.Key
	oracle.Entry
}

type resolverSnapshot struct {
	Now uint64
	oracle.Resolution
	Cache []resolverRow
}

// Read the resolver prefix, then let the ordinary replay comparator validate
// the complete action and cache before extracting any frames for the peers.
func readResolution(r io.Reader, state oracle.State, want oracle.Resolution, keep bool) (resolverSnapshot, error) {
	var raw struct {
		Key                     oracle.Key
		High                    uint64
		Pending, Attempts, Sent uint8
		At, Replaced, Completed uint64
	}
	var got resolverSnapshot
	le := binary.LittleEndian
	if err := binary.Read(r, le, &raw); err != nil {
		return got, fmt.Errorf("slot: %w", err)
	}
	got.Slot = oracle.Slot{Key: raw.Key, High: raw.High, Pending: raw.Pending == 1, Attempts: raw.Attempts, Sent: raw.Sent == 1, At: raw.At}
	got.Replaced, got.Completed = raw.Replaced, raw.Completed
	if raw.Pending > 1 || raw.Sent > 1 || got.Slot != want.Slot || got.Replaced != want.Replaced || got.Completed != want.Completed {
		return got, fmt.Errorf("got prefix %+v, want slot=%+v replaced=%d completed=%d", raw, want.Slot, want.Replaced, want.Completed)
	}
	var report bytes.Buffer
	if keep {
		r = io.TeeReader(r, &report)
	}
	if err := compareStep(r, state, want.Action, make(map[oracle.Key]bool)); err != nil || !keep {
		return got, err
	}
	header := report.Next(21)
	got.Now, got.Action.Kind, got.Action.MAC = le.Uint64(header), header[8], le.Uint64(header[9:])
	if size := le.Uint32(header[17:]); size != 0 {
		got.Action.Data = bytes.Clone(report.Next(int(size)))
	}
	got.Cache = make([]resolverRow, le.Uint32(report.Next(4)))
	return got, binary.Read(&report, le, got.Cache)
}

func replayResolver(t *testing.T, worker, name string, remote oracle.Key, tr Trace, kinds ...uint8) []resolverSnapshot {
	t.Helper()
	if err := tr.validate(); err != nil {
		t.Fatal(err)
	}
	keep := name != "" || len(kinds) > 0
	wire := tr.wire()
	offset := 17 + 18*len(tr.Trusted)
	input := appendKey(wire[:offset:offset], remote)
	input = append(input, wire[offset:]...)
	slot := oracle.Slot{Key: remote}
	state := oracle.State{TTL: tr.TTL, Capacity: tr.Capacity, Strict: tr.Strict, Trusted: make(map[oracle.Key]uint64)}
	for _, b := range tr.Trusted {
		state.Trusted[b.Key] = b.MAC
	}
	var actual []resolverSnapshot
	err := runWorker(t.Context(), worker, []string{"--resolve"}, input, func(out io.Reader) error {
		r := bufio.NewReader(out)
		for i, e := range tr.Events {
			want := oracle.Resolution{Slot: slot}
			if e.Kind == resolve {
				state, want = oracle.Resolve(state, slot, e)
			} else {
				state, want.Action = oracle.Step(state, e)
			}
			if want.Slot.Key != remote {
				return fmt.Errorf("event %d changed the slot key", i+1)
			}
			result, err := readResolution(r, state, want, keep)
			if err != nil {
				return fmt.Errorf("event %d %+v: %w", i+1, e, err)
			}
			slot = want.Slot
			if keep {
				actual = append(actual, result)
			}
		}
		if _, err := r.ReadByte(); err != io.EOF {
			return fmt.Errorf("expected resolver EOF, got %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if keep {
		if len(kinds) != len(actual) {
			t.Fatalf("%s: missing action expectations", name)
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
			Case   string
			Remote oracle.Key
			Trace  Trace
			Actual []resolverSnapshot
		}{name, remote, tr, actual})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("resolver-evidence %s", record)
	}
	return actual
}

func TestResolverDifferential(t *testing.T) {
	worker := workerPath(t)
	for _, key := range []oracle.Key{
		{VLAN: 100, IP: host(2).IP},
		{Interface: 1, VLAN: 4095, IP: host(2).IP},
		{Interface: 1, VLAN: 100, IP: 0xe0000000},
	} {
		tr := Trace{TTL: 1000, Capacity: 1, Events: []oracle.Event{resolveEvent(key, 0, 1)}}
		replayResolver(t, worker, "", key, tr)
	}
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict=%t", strict), func(t *testing.T) {
			r := rand.New(rand.NewPCG(0x617270, 10))
			local, remote := host(1), host(2)
			if strict {
				local.VLAN, remote.VLAN = 100, 100
			}
			tr := Trace{TTL: 1700, Capacity: 4, Strict: strict, Trusted: []Binding{{remote, mac(2)}}}
			// Replacing a ticket exactly when the exhausted cycle times out.
			tr.Events = []oracle.Event{
				resolveEvent(remote, 0, 1), resolveEvent(remote, 1000, 0), resolveEvent(remote, 2000, 0),
				resolveEvent(remote, 3000, 2), resolveEvent(remote, 3000, 2), resolveEvent(remote, 3001, 1),
			}
			now, ticket := uint64(3001), uint64(2)
			for len(tr.Events) < 4995 {
				now += []uint64{0, 1, 50, 999, 1000, 1001, 5000}[r.IntN(7)]
				e := resolveEvent(remote, now, 0)
				switch r.IntN(22) {
				case 0, 1, 2, 3:
					ticket++
					e = resolveEvent(remote, now, ticket)
				case 4:
					e = resolveEvent(remote, now, ticket)
				case 5:
					e.Key.Interface = 0
				case 6:
					e.Key.IP = host(3).IP
				case 7:
					e.Key.VLAN = 4095
				case 8:
					e.MAC = []uint64{0, 1 << 40, 1 << 48}[r.IntN(3)]
				case 9:
					e.Data = make([]byte, []int{0, 4, 11, 13}[r.IntN(4)])
				case 10:
					binary.BigEndian.PutUint32(e.Data, []uint32{0, remote.IP, 0xe0000000}[r.IntN(3)])
				case 11:
					e.Now = 0
				case 12:
					e = oracle.Event{Kind: tick, Now: now}
				case 13, 14:
					data := incomingFrame(2, uint8(2+r.IntN(2)), remote.VLAN)
					e = oracle.Event{Kind: frameReceive, Now: now, Key: local, MAC: mac(1), Data: data}
				case 15:
					e = oracle.Event{Kind: configureStatic, Now: now, Key: remote, MAC: mac(2)}
				case 16:
					e = oracle.Event{Kind: removeStatic, Now: now, Key: remote}
				}
				tr.Events = append(tr.Events, e)
			}
			const end = ^uint64(0)
			tr.Events = append(tr.Events,
				oracle.Event{Kind: removeStatic, Now: end - 501, Key: remote},
				resolveEvent(remote, end-500, end), resolveEvent(remote, end-1, 0),
				resolveEvent(remote, end, 0), resolveEvent(remote, 0, 1))
			replayResolver(t, worker, "", remote, tr)
			t.Logf("checked %d events", len(tr.Events))
		})
	}
}

func FuzzResolverWorker(f *testing.F) {
	worker := workerPath(f)
	f.Add([]byte{0, 1, 2, 3, 4, 7, 7}, uint64(100), true)
	f.Add([]byte{0, 0, 5, 3, 3, 3, 6}, ^uint64(0)-3000, false)
	f.Fuzz(func(t *testing.T, script []byte, now uint64, strict bool) {
		a, b := host(1), host(2)
		tr := Trace{TTL: 1000, Capacity: 2, Strict: strict, Trusted: []Binding{{b, mac(2)}}}
		var id uint64
		for i, op := range script[:min(len(script), 128)] {
			now += [...]uint64{0, 999, 1, 1000, 10, 0, 1, 1001}[op%8]
			e := resolveEvent(b, now, 0)
			switch op % 8 {
			case 0:
				id++
				e = resolveEvent(b, now, id)
			case 4:
				e = resolverReceive(a, mac(1), now, incomingFrame(2, 2+op/128, b.VLAN))
			case 5:
				e.Data = bytes.Clone(script[i:min(len(script), i+int(op/8))])
			case 6:
				e.Key.VLAN ^= 1
			}
			tr.Events = append(tr.Events, e)
		}
		tr.Events = append(tr.Events, resolveEvent(b, ^uint64(0), 0))
		replayResolver(t, worker, "", b, tr)
	})
}
