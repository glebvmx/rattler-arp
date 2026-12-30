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

const inspectionPublish = 15

type inspectionEvent struct {
	Event   oracle.Event
	Version uint64
	Rows    []oracle.Lease
}

type inspectionPort struct {
	Local   oracle.Key
	MAC     uint64
	Trusted bool
	Limit   uint16
}

type inspectionSnapshot struct {
	Window  uint64
	Used    uint16
	Version uint64
	Leases  []oracle.Lease
	Now     uint64
	Action  oracle.Action
	Cache   []resolverRow
}

// Only the privileged publication record can carry a binding table.
func inspectionWire(tr Trace, port inspectionPort, events []inspectionEvent) ([]byte, error) {
	le := binary.LittleEndian
	wire := tr.wire()
	offset := 17 + 18*len(tr.Trusted)
	input, err := binary.Append(wire[:offset:offset], le, port)
	if err != nil {
		return nil, err
	}
	for i, v := range events {
		end := offset + 31 + len(v.Event.Data)
		input = append(input, wire[offset:end]...)
		offset = end
		if v.Event.Kind == inspectionPublish {
			// Include one over-limit snapshot for negative testing.
			if len(v.Rows) > 257 || v.Event.Key != (oracle.Key{}) || v.Event.MAC != 0 || len(v.Event.Data) != 0 {
				return nil, fmt.Errorf("event %d has invalid publication metadata", i+1)
			}
			input = le.AppendUint64(input, v.Version)
			input = le.AppendUint16(input, uint16(len(v.Rows)))
			input, err = binary.Append(input, le, v.Rows)
			if err != nil {
				return nil, err
			}
		} else if v.Version != 0 || len(v.Rows) != 0 {
			return nil, fmt.Errorf("event %d carries unexpected bindings", i+1)
		}
		if len(input) > maxTraceBytes {
			return nil, fmt.Errorf("inspection input too large at event %d", i+1)
		}
	}
	return input, nil
}

func readInspection(r io.Reader, q oracle.Inspector, got *inspectionSnapshot) error {
	var h struct {
		Window  uint64
		Used    uint16
		Version uint64
		Count   uint16
	}
	if err := binary.Read(r, binary.LittleEndian, &h); err != nil {
		return err
	}
	if h.Window != q.Window || h.Used != q.Used || h.Version != q.Version || int(h.Count) != len(q.Leases) {
		return fmt.Errorf("got %+v, want window=%d used=%d version=%d leases=%d", h, q.Window, q.Used, q.Version, len(q.Leases))
	}
	got.Window, got.Used, got.Version = h.Window, h.Used, h.Version
	got.Leases = make([]oracle.Lease, len(q.Leases))
	if err := binary.Read(r, binary.LittleEndian, got.Leases); err != nil {
		return err
	}
	var previous uint32
	for i, row := range got.Leases {
		if want, ok := q.Leases[row.Key]; !ok || row != want || row.Key.IP <= previous {
			return fmt.Errorf("lease %d out of order or inconsistent: %+v, want %+v", i+1, row, want)
		}
		previous = row.Key.IP
	}
	return nil
}

func replayInspectionClient(t *testing.T, worker string, tr Trace, kinds ...uint8) []oracle.Action {
	t.Helper()
	events := make([]inspectionEvent, len(tr.Events))
	for i, e := range tr.Events {
		events[i].Event = e
	}
	return runInspection(t, worker, tr, nil, events, kinds)
}

func replayInspection(t *testing.T, worker string, tr Trace, q oracle.Inspector, events []inspectionEvent, kinds ...uint8) []oracle.Action {
	t.Helper()
	if q.Window != 0 || q.Used != 0 || q.Version != 0 || len(q.Leases) != 0 {
		t.Fatal("inspector must start empty")
	}
	tr.Events = make([]oracle.Event, len(events))
	for i, v := range events {
		tr.Events[i] = v.Event
	}
	return runInspection(t, worker, tr, &q, events, kinds)
}

// A nil inspector selects the ordinary Ethernet peer. Both peers return the
// actual worker actions only after checking the full transcript against Go.
func runInspection(t *testing.T, worker string, tr Trace, inspector *oracle.Inspector, events []inspectionEvent, kinds []uint8) []oracle.Action {
	t.Helper()
	if err := tr.validate(); err != nil {
		t.Fatal(err)
	}
	if kinds != nil && len(kinds) != len(events) {
		t.Fatal("expected one action per event")
	}
	var input []byte
	var args []string
	var q oracle.Inspector
	var port *inspectionPort
	if inspector == nil {
		input = tr.wire()
	} else {
		q = *inspector
		port = &inspectionPort{q.Local, q.MAC, q.Trusted, q.Limit}
		args = []string{"--inspect"}
		var err error
		input, err = inspectionWire(tr, *port, events)
		if err != nil {
			t.Fatal(err)
		}
	}
	state := oracle.State{TTL: tr.TTL, Capacity: tr.Capacity, Strict: tr.Strict, Trusted: make(map[oracle.Key]uint64)}
	for _, b := range tr.Trusted {
		state.Trusted[b.Key] = b.MAC
	}
	var snapshots []inspectionSnapshot
	actions := make([]oracle.Action, len(events))
	err := runWorker(t.Context(), worker, args, input, func(out io.Reader) error {
		r := bufio.NewReader(out)
		seen := make(map[oracle.Key]bool)
		le := binary.LittleEndian
		for i, v := range events {
			var want oracle.Action
			var got inspectionSnapshot
			if inspector == nil {
				state, want = oracle.Step(state, v.Event)
			} else {
				if v.Event.Kind == inspectionPublish {
					state, q, want = oracle.Publish(state, q, v.Event.Now, v.Version, v.Rows)
				} else {
					state, q, want = oracle.Inspect(state, q, v.Event)
				}
				if err := readInspection(r, q, &got); err != nil {
					return fmt.Errorf("event %d inspector: %w", i+1, err)
				}
			}
			var report bytes.Buffer
			if err := compareStep(io.TeeReader(r, &report), state, want, seen); err != nil {
				return fmt.Errorf("event %d kind=%d now=%d: %w", i+1, v.Event.Kind, v.Event.Now, err)
			}
			// All lengths and bytes have already passed compareStep.
			h := report.Next(21)
			got.Now = le.Uint64(h)
			got.Action = oracle.Action{Kind: h[8], MAC: le.Uint64(h[9:])}
			if n := le.Uint32(h[17:]); n != 0 {
				got.Action.Data = bytes.Clone(report.Next(int(n)))
			}
			actions[i] = got.Action
			if kinds != nil {
				if got.Action.Kind != kinds[i] {
					return fmt.Errorf("event %d got action %d, want %d", i+1, got.Action.Kind, kinds[i])
				}
				got.Cache = make([]resolverRow, le.Uint32(report.Next(4)))
				if err := binary.Read(&report, le, got.Cache); err != nil {
					return err
				}
				snapshots = append(snapshots, got)
			}
		}
		if _, err := r.ReadByte(); err != io.EOF {
			return fmt.Errorf("expected inspection EOF, got %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if kinds != nil {
		tr.Events = nil // Each event, including its publication data, is in Events.
		record, err := json.Marshal(struct {
			Case   string
			Config Trace
			Port   *inspectionPort
			Events []inspectionEvent
			Actual []inspectionSnapshot
		}{t.Name(), tr, port, events, snapshots})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("inspection-evidence %s", record)
	}
	return actions
}

// Each byte selects a time increment and an operation. The same program can
// run under either ingress trust setting and either static allowlist policy.
func inspectionScript(q oracle.Inspector, now uint64, program []byte) []inspectionEvent {
	peer, other := host(2), host(3)
	peer.VLAN, other.VLAN = q.Local.VLAN, q.Local.VLAN
	request := incomingFrame(1, 2, peer.VLAN)
	events := make([]inspectionEvent, len(program))
	for i, op := range program {
		now += [...]uint64{0, 1, 2, 7, 999, 1000, 1001, 5000}[op>>5]
		e := oracle.Event{Kind: frameReceive, Key: q.Local, MAC: q.MAC, Now: now, Data: request}
		mode := op % 32
		switch mode {
		case 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11:
			v := uint64(i + 1)
			a := oracle.Lease{Key: peer, MAC: mac(2), Until: now + 1000}
			b := oracle.Lease{Key: other, MAC: mac(3), Until: now + 2000}
			rows := []oracle.Lease{a, b}
			switch mode {
			case 1:
				v = 1 // Stale or repeated.
			case 2:
				rows = nil
			case 3:
				rows[1] = a
			case 4:
				rows[0], rows[1] = b, a
			case 5:
				rows[1].Until = now
			case 6:
				rows[0].Key.Interface++
			case 7:
				rows[0].Key.VLAN ^= 1
			case 8:
				rows[0].MAC = mac(4)
			case 9:
				rows[0].MAC = q.MAC
			case 10:
				rows[0].Key = q.Local
			case 11:
				rows[1].MAC = 1 << 40
			}
			events[i] = inspectionEvent{Event: oracle.Event{Kind: inspectionPublish, Now: now}, Version: v, Rows: rows}
			continue
		case 12, 13:
			e = oracle.Event{Kind: lookup, Now: now, Key: peer}
		case 14:
			e = oracle.Event{Kind: configureStatic, Now: now, Key: peer, MAC: mac(2 + (op >> 7))}
		case 15:
			e = oracle.Event{Kind: removeStatic, Now: now, Key: peer}
		case 16:
			e.Data = incomingFrame(2, 2, peer.VLAN)
		case 17:
			e.Data = incomingFrame(1, 3, peer.VLAN)
		case 18:
			e.Key.Interface++
		case 19:
			e.Key.VLAN ^= 1
		case 20:
			e.MAC = mac(4)
		case 21:
			e.Now = 0
		case 22:
			e.Data = request[:59]
		case 23:
			e.Data = program[i:min(i+60, len(program))]
		case 24:
			e.Data = bytes.Clone(request)
			e.Data[11] ^= 1
		case 25:
			e.Data = incomingFrame(1, 1, peer.VLAN)
		case 26:
			e.Kind = receive
			e.Data = packet(1, 2, 1)
		case 27:
			e.Kind = frameRequest
			e.Data = target(2)
		}
		events[i].Event = e
	}
	return events
}

func TestInspectionDifferential(t *testing.T) {
	worker := workerPath(t)
	for _, strict := range []bool{false, true} {
		for _, trusted := range []bool{false, true} {
			t.Run(fmt.Sprintf("strict=%t/trusted=%t", strict, trusted), func(t *testing.T) {
				q := oracle.Inspector{Local: host(1), MAC: mac(1), Trusted: trusted, Limit: 3}
				if strict {
					q.Local.VLAN = 100
				}
				peer := host(2)
				peer.VLAN = q.Local.VLAN
				tr := Trace{TTL: 2000, Capacity: 2, Strict: strict, Trusted: []Binding{{peer, mac(2)}}}
				r := rand.New(rand.NewPCG(826, 2131))
				// Publish, learn, find, fail closed on duplicate, miss, recover.
				// Replacing the lease cannot refill an exhausted ingress budget.
				program := []byte{0, 28, 12, 3, 12, 0, 28, 22, 0, 28, 160, 28}
				for len(program) < 5000 {
					program = append(program, byte(r.Uint32()))
				}
				actions := replayInspection(t, worker, tr, q, inspectionScript(q, 0, program))
				for i, kind := range []uint8{0, 6, 1, 3, 2, 0, 6, 3, 0, 3, 0, 6} {
					if actions[i].Kind != kind {
						t.Fatalf("prefix event %d got action %d, want %d", i+1, actions[i].Kind, kind)
					}
				}
				t.Logf("checked %d events", len(actions))
			})
		}
	}
}

func TestInspectionBoundaries(t *testing.T) {
	worker := workerPath(t)
	const end = ^uint64(0)
	q := oracle.Inspector{Local: host(1), MAC: mac(1), Limit: 1}
	q.Local.VLAN = 4094
	rows := make([]oracle.Lease, 257)
	for i := range rows {
		key := q.Local
		key.IP += uint32(i + 1)
		rows[i] = oracle.Lease{Key: key, MAC: mac(2) + uint64(i), Until: end}
	}
	pub := func(version uint64, n int) inspectionEvent {
		return inspectionEvent{Event: oracle.Event{Kind: inspectionPublish, Now: end - 1}, Version: version, Rows: rows[:n]}
	}
	rx := inspectionEvent{Event: oracle.Event{Kind: frameReceive, Now: end - 1, Key: q.Local, MAC: q.MAC, Data: incomingFrame(1, 2, q.Local.VLAN)}}
	hit := inspectionEvent{Event: oracle.Event{Kind: lookup, Key: rows[0].Key, Now: end - 1}}
	miss := hit
	miss.Event.Now = end
	events := []inspectionEvent{pub(1, 256), pub(2, 257), pub(2, 1), pub(end, 1), pub(0, 0), rx, hit, miss}
	actions := replayInspection(t, worker, Trace{TTL: 100, Capacity: 1}, q, events)
	for i, kind := range []uint8{0, 3, 3, 0, 3, 6, 1, 2} {
		if actions[i].Kind != kind {
			t.Fatalf("boundary event %d got action %d, want %d", i+1, actions[i].Kind, kind)
		}
	}
}

func FuzzInspectionWorker(f *testing.F) {
	worker := workerPath(f)
	f.Add([]byte{0, 28, 12, 1, 28, 3, 12, 0, 28}, uint64(0), false, false, uint16(3))
	f.Add([]byte{14, 12, 17, 16, 0, 28, 15, 22}, ^uint64(0)-1001, true, true, uint16(1))
	f.Add([]byte{0, 28, 60, 14, 15, 25}, uint64(999), true, false, uint16(0))
	f.Fuzz(func(t *testing.T, program []byte, now uint64, strict, trusted bool, limit uint16) {
		q := oracle.Inspector{Local: scope(host(1), 3), MAC: mac(1), Trusted: trusted, Limit: limit}
		tr := Trace{TTL: 2000, Capacity: 2, Strict: strict, Trusted: []Binding{{scope(host(2), 3), mac(2)}}}
		script := append([]byte{0, 28}, program[:min(128, len(program))]...)
		replayInspection(t, worker, tr, q, inspectionScript(q, now, script))
	})
}
