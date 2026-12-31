package host

import (
	"bytes"
	"encoding/binary"
	"errors"
	"maps"
	"slices"

	"github.com/glebvmx/rattler-arp/internal/corewire"
	"github.com/glebvmx/rattler-arp/oracle"
)

// The wire record types here contain only fixed-width fields. binary.Write
// omits Go padding, emits canonical booleans and cannot fail on bytes.Buffer.
func put(b *bytes.Buffer, fields ...any) {
	for _, field := range fields {
		if err := binary.Write(b, binary.LittleEndian, field); err != nil {
			panic(err)
		}
	}
}

func (c Config) header() []byte {
	var b bytes.Buffer
	put(&b, byte(1), c.VRF, c.Generation, c.key(c.Local), c.MAC, c.TTL, c.Capacity, c.InspectionLimit, byte(len(c.Peers)), c.Peers)
	return b.Bytes()
}

func request(c Config, e oracle.Event, rule oracle.ProxyRule, table Publish) []byte {
	var b bytes.Buffer
	put(&b, c.VRF, c.Generation, rule.Enabled)
	b.Write(corewire.AppendTransition(nil, e))
	if rule.Enabled {
		put(&b, rule)
	}
	if e.Kind == 15 {
		put(&b, table.Version, uint16(len(table.Leases)), table.Leases)
	}
	return b.Bytes()
}

// Check canonical bytes for every detector field, lease, slot and retired
// ticket before decoding the action and unordered cache against the model.
func (m *model) verify(data []byte, out *Result) error {
	var want bytes.Buffer
	q := m.inspector
	put(&want, m.client.detector, q.Window, q.Used, q.Version, uint16(len(q.Leases)))
	for _, k := range slices.SortedFunc(maps.Keys(q.Leases), func(a, b oracle.Key) int { return int(a.IP) - int(b.IP) }) {
		put(&want, q.Leases[k])
	}
	remaining := out.Cancelled
	for _, n := range m.neighbors {
		var id uint64
		if len(remaining) > 0 && remaining[0].IP == n.slot.Key.IP {
			id = remaining[0].ID
			remaining = remaining[1:]
		}
		put(&want, n.slot, id)
	}
	put(&want, out.Delivery.Replaced, out.Delivery.Completed)
	if len(remaining) != 0 || !bytes.HasPrefix(data, want.Bytes()) {
		return errors.New("host state mismatch")
	}
	body := bytes.NewReader(data[want.Len():])
	a, err := corewire.ReadStep(body, m.state, out.Action, make(map[oracle.Key]bool))
	if err != nil {
		return err
	}
	if body.Len() != 0 {
		return errors.New("trailing bytes in host reply")
	}
	out.Action = a
	if out.Delivery.Slot.Key.Interface != 0 {
		out.Delivery.Action = a
	}
	if out.Address.Action.Kind != 0 {
		out.Address.Action = a
	}
	return nil
}
