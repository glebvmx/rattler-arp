package simulator

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"slices"

	"github.com/glebvmx/rattler-arp/oracle"
)

// CoreTrace is a bounded, serialized history of independent port lifetimes.
// Port indices select the owner of the state. Captured VRF and link metadata
// are checked by the transition even when they disagree with that owner.
type CoreTrace struct {
	Version  uint8
	TTL      uint64
	Capacity uint32
	Ports    []oracle.CorePort
	Events   []oracle.CoreEvent
}

type CoreRow struct {
	Key     oracle.Key
	MAC, At uint64
	Static  bool
}

// CoreSnapshot contains the worker's report for the addressed port.
// Cache rows retain worker order. Cancelled tickets follow the peer list.
type CoreSnapshot struct {
	Port    uint16
	Now     uint64
	Core    oracle.Core
	Strict  bool
	Trusted []CoreRow
	Cache   []CoreRow
	Result  oracle.CoreResult
}

// Validate bounds the host-controlled envelope before starting the worker.
// Malformed network data and stale identities remain valid test stimuli.
func (t CoreTrace) Validate() error {
	if t.Version != 1 || t.Capacity > 64 || len(t.Ports) < 1 || len(t.Ports) > 32 || len(t.Events) < 1 || len(t.Events) > 4096 {
		return fmt.Errorf("invalid core version %d, capacity %d, port count %d or event count %d",
			t.Version, t.Capacity, len(t.Ports), len(t.Events))
	}
	type link struct {
		vrf, iface uint32
		vlan       uint16
	}
	ports := make(map[link]bool)
	for i, p := range t.Ports {
		k := link{p.VRF, p.Interface, p.VLAN}
		if ports[k] || p.Interface == 0 || (p.VLAN > 4094 && p.VLAN != 65535) || len(p.Peers) < 1 || len(p.Peers) > 16 {
			return fmt.Errorf("invalid or duplicate port %d", i)
		}
		ports[k] = true
		for j, ip := range p.Peers {
			if ip == 0 || ip >= 0xe0000000 || slices.Contains(p.Peers[:j], ip) {
				return fmt.Errorf("invalid or duplicate peer %d on port %d", j, i)
			}
		}
	}
	for i, x := range t.Events {
		if int(x.Port) >= len(t.Ports) || len(x.Event.Data) > 2048 || len(x.Trusted) > 64 {
			return fmt.Errorf("invalid port or size at event %d", i+1)
		}
		if x.Event.Kind != oracle.CoreBind && x.Event.Kind != oracle.CoreUpdate && (x.Strict || len(x.Trusted) != 0) {
			return fmt.Errorf("unexpected policy at event %d", i+1)
		}
		seen := make(map[uint32]bool, len(x.Trusted))
		for j, b := range x.Trusted {
			if seen[b.IP] || b.IP == 0 || b.IP >= 0xe0000000 || b.MAC == 0 || b.MAC >= 1<<48 || b.MAC&(1<<40) != 0 {
				return fmt.Errorf("invalid or duplicate binding %d at event %d", j, i+1)
			}
			seen[b.IP] = true
		}
	}
	return nil
}

func (t CoreTrace) wire() []byte {
	le := binary.LittleEndian
	b := le.AppendUint64([]byte{t.Version}, t.TTL)
	b = le.AppendUint32(b, t.Capacity)
	b = le.AppendUint16(b, uint16(len(t.Ports)))
	for _, p := range t.Ports {
		b = le.AppendUint32(b, p.VRF)
		b = le.AppendUint32(b, p.Interface)
		b = le.AppendUint16(b, p.VLAN)
		b = append(b, byte(len(p.Peers)))
		for _, ip := range p.Peers {
			b = le.AppendUint32(b, ip)
		}
	}
	for _, x := range t.Events {
		b = le.AppendUint16(b, x.Port)
		b = le.AppendUint32(b, x.VRF)
		b = le.AppendUint64(b, x.Generation)
		b = le.AppendUint64(b, x.Revision)
		var strict byte
		if x.Strict {
			strict = 1
		}
		b = append(b, strict, byte(len(x.Trusted)))
		for _, v := range x.Trusted {
			b = le.AppendUint32(b, v.IP)
			b = le.AppendUint64(b, v.MAC)
		}
		e := x.Event
		b = append(b, e.Kind)
		b = le.AppendUint64(b, e.Now)
		b = appendKey(b, e.Key)
		b = le.AppendUint64(b, e.MAC)
		b = le.AppendUint32(b, uint32(len(e.Data)))
		b = append(b, e.Data...)
	}
	return b
}

// RunCore checks every transition against a separate Go state for each port.
// It releases no partial history on a mismatch, worker failure or extra bytes.
func RunCore(ctx context.Context, worker string, t CoreTrace) ([]CoreSnapshot, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	var snapshots []CoreSnapshot
	err := runWorker(ctx, worker, []string{"--core"}, t.wire(), func(out io.Reader) error {
		var err error
		snapshots, err = compareCore(out, t)
		return err
	})
	if err != nil {
		return nil, err
	}
	return snapshots, nil
}

func compareCore(out io.Reader, t CoreTrace) ([]CoreSnapshot, error) {
	type port struct {
		state   oracle.State
		core    oracle.Core
		trusted []oracle.CoreBinding
	}
	ports := make([]port, len(t.Ports))
	for i, p := range t.Ports {
		ports[i].state = oracle.State{TTL: t.TTL, Capacity: t.Capacity}
		ports[i].core = oracle.NewCore(p)
	}
	r := bufio.NewReader(out)
	snapshots := make([]CoreSnapshot, len(t.Events))
	for i, x := range t.Events {
		p := &ports[x.Port]
		var want oracle.CoreResult
		p.state, p.core, want = oracle.CoreStep(p.state, p.core, x)
		// Keep the publication order separately from the Go map.
		if !p.core.Active {
			p.trusted = nil
		} else if (x.Event.Kind == oracle.CoreBind || x.Event.Kind == oracle.CoreUpdate) && want.Action.Kind == 0 {
			p.trusted = x.Trusted
		}
		got := &snapshots[i]
		if err := got.read(r, x.Port, p.state, p.core, p.trusted, want); err != nil {
			return nil, fmt.Errorf("core event %d port=%d kind=%d: %w", i+1, x.Port, x.Event.Kind, err)
		}
	}
	if _, err := r.ReadByte(); err != io.EOF {
		return nil, fmt.Errorf("expected core EOF, got %v", err)
	}
	return snapshots, nil
}

func (got *CoreSnapshot) read(r io.Reader, port uint16, s oracle.State, q oracle.Core, trusted []oracle.CoreBinding, want oracle.CoreResult) error {
	le := binary.LittleEndian
	var h struct {
		Port                 uint16
		VRF                  uint32
		Generation, Revision uint64
		Active               uint8
		Local                oracle.Key
		MAC                  uint64
		Strict, Count        uint8
	}
	if err := binary.Read(r, le, &h); err != nil {
		return fmt.Errorf("core header: %w", err)
	}
	if h.Port != port || h.VRF != q.VRF || h.Generation != q.Generation || h.Revision != q.Revision ||
		h.Active > 1 || (h.Active == 1) != q.Active || h.Local != q.Local || h.MAC != q.MAC ||
		h.Strict > 1 || (h.Strict == 1) != s.Strict || int(h.Count) != len(s.Trusted) || len(trusted) != len(s.Trusted) {
		return fmt.Errorf("unexpected core header %+v", h)
	}
	got.Port, got.Strict = h.Port, h.Strict == 1
	got.Core = oracle.Core{VRF: h.VRF, Generation: h.Generation, Revision: h.Revision, Active: h.Active == 1, Local: h.Local, MAC: h.MAC}
	got.Trusted = make([]CoreRow, len(trusted))
	for i, b := range trusted {
		var raw struct {
			Key     oracle.Key
			MAC, At uint64
			Static  uint8
		}
		if err := binary.Read(r, le, &raw); err != nil {
			return fmt.Errorf("trusted row %d: %w", i, err)
		}
		wantKey := q.Local
		wantKey.IP = b.IP
		if raw.Key != wantKey || raw.MAC != b.MAC || s.Trusted[raw.Key] != b.MAC || raw.At != 0 || raw.Static != 1 {
			return fmt.Errorf("unexpected binding %d: %+v", i, raw)
		}
		got.Trusted[i] = CoreRow{Key: raw.Key, MAC: raw.MAC, At: raw.At, Static: true}
	}
	var count uint8
	if err := binary.Read(r, le, &count); err != nil {
		return fmt.Errorf("slot count: %w", err)
	}
	if int(count) != len(q.Slots) || len(want.Cancelled) != len(q.Slots) {
		return fmt.Errorf("unexpected slot count %d", count)
	}
	got.Core.Slots = make([]oracle.Slot, len(q.Slots))
	got.Result.Cancelled = make([]uint64, len(q.Slots))
	for i, slot := range q.Slots {
		var raw struct {
			Key                     oracle.Key
			High                    uint64
			Pending, Attempts, Sent uint8
			At, Cancelled           uint64
		}
		if err := binary.Read(r, le, &raw); err != nil {
			return fmt.Errorf("slot %d: %w", i, err)
		}
		got.Core.Slots[i] = oracle.Slot{Key: raw.Key, High: raw.High, Pending: raw.Pending == 1, Attempts: raw.Attempts, Sent: raw.Sent == 1, At: raw.At}
		got.Result.Cancelled[i] = raw.Cancelled
		if raw.Pending > 1 || raw.Sent > 1 || got.Core.Slots[i] != slot || raw.Cancelled != want.Cancelled[i] {
			return fmt.Errorf("unexpected slot %d: %+v", i, raw)
		}
	}
	var ids [2]uint64
	if err := binary.Read(r, le, &ids); err != nil {
		return fmt.Errorf("ticket retirements: %w", err)
	}
	got.Result.Replaced, got.Result.Completed = ids[0], ids[1]
	if ids[0] != want.Replaced || ids[1] != want.Completed {
		return fmt.Errorf("unexpected replaced and completed tickets %v", ids)
	}
	// compareStep checks every length, value and boolean before decoding.
	var report bytes.Buffer
	if err := compareStep(io.TeeReader(r, &report), s, want.Action, make(map[oracle.Key]bool)); err != nil {
		return err
	}
	header := report.Next(21)
	got.Now = le.Uint64(header)
	got.Result.Action = oracle.Action{Kind: header[8], MAC: le.Uint64(header[9:])}
	if n := le.Uint32(header[17:]); n != 0 {
		got.Result.Action.Data = bytes.Clone(report.Next(int(n)))
	}
	got.Cache = make([]CoreRow, le.Uint32(report.Next(4)))
	return binary.Read(&report, le, got.Cache)
}
