// Package simulator compares a binary ARP worker with the Go reference model.
package simulator

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"

	"github.com/glebvmx/rattler-arp/oracle"
)

const (
	MaxSteps      = 100_000
	maxEntries    = 4096
	maxPayload    = 65535
	maxTraceBytes = 16 << 20
)

type Binding struct {
	Key oracle.Key
	MAC uint64
}

type Trace struct {
	TTL      uint64
	Capacity uint32
	Strict   bool
	Trusted  []Binding
	Events   []oracle.Event
}

// ReadTrace bounds both the input size and the number of allocated objects.
func ReadTrace(r io.Reader) (Trace, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxTraceBytes+1))
	if err != nil {
		return Trace{}, err
	}
	if len(data) > maxTraceBytes {
		return Trace{}, fmt.Errorf("trace exceeds %d bytes", maxTraceBytes)
	}
	var raw struct {
		TTL      *uint64
		Capacity *uint32
		Strict   *bool
		Trusted  json.RawMessage
		Events   json.RawMessage
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&raw); err != nil {
		return Trace{}, err
	}
	if len(bytes.TrimSpace(data[d.InputOffset():])) > 0 {
		return Trace{}, fmt.Errorf("trailing input after JSON trace")
	}
	if raw.TTL == nil || raw.Capacity == nil || raw.Strict == nil || raw.Events == nil {
		return Trace{}, fmt.Errorf("ttl, capacity, strict and events are required")
	}
	t := Trace{TTL: *raw.TTL, Capacity: *raw.Capacity, Strict: *raw.Strict}
	if raw.Trusted != nil {
		t.Trusted, err = readList[Binding](raw.Trusted, maxEntries)
		if err != nil {
			return Trace{}, fmt.Errorf("trusted: %w", err)
		}
	}
	t.Events, err = readList[oracle.Event](raw.Events, MaxSteps)
	if err != nil {
		return Trace{}, fmt.Errorf("events: %w", err)
	}
	return t, t.validate()
}

func readList[T any](data []byte, limit int) ([]T, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if token, err := d.Token(); err != nil || token != json.Delim('[') {
		return nil, fmt.Errorf("expected array")
	}
	var result []T
	for d.More() {
		if len(result) >= limit {
			return nil, fmt.Errorf("more than %d items", limit)
		}
		var item *T
		if err := d.Decode(&item); err != nil {
			return nil, fmt.Errorf("item %d: %w", len(result)+1, err)
		}
		if item == nil {
			return nil, fmt.Errorf("null item %d", len(result)+1)
		}
		result = append(result, *item)
	}
	// The containing json.RawMessage has already been checked for valid syntax.
	return result, nil
}

func (t Trace) validate() error {
	if t.Capacity > maxEntries || len(t.Trusted) > maxEntries {
		return fmt.Errorf("capacity and trusted count must each be at most %d", maxEntries)
	}
	if len(t.Events) == 0 || len(t.Events) > MaxSteps {
		return fmt.Errorf("expected 1..%d events", MaxSteps)
	}
	seen := make(map[oracle.Key]bool, len(t.Trusted))
	for i, b := range t.Trusted {
		if seen[b.Key] {
			return fmt.Errorf("duplicate trusted key at item %d", i+1)
		}
		seen[b.Key] = true
		if b.Key.Interface == 0 || b.Key.IP == 0 || b.Key.IP > 0xdfffffff || (b.Key.VLAN > 4094 && b.Key.VLAN != 65535) ||
			b.MAC == 0 || b.MAC >= 1<<48 || b.MAC&(1<<40) != 0 {
			return fmt.Errorf("invalid trusted binding at item %d", i+1)
		}
	}
	total := 0
	for i, e := range t.Events {
		// Invalid ARP and invalid event fields are legitimate test stimuli.
		if len(e.Data) > maxPayload {
			return fmt.Errorf("event %d exceeds %d payload bytes", i+1, maxPayload)
		}
		total += len(e.Data)
		if total > maxTraceBytes {
			return fmt.Errorf("total payload exceeds %d bytes", maxTraceBytes)
		}
	}
	return nil
}

func appendKey(dst []byte, k oracle.Key) []byte {
	dst = binary.LittleEndian.AppendUint32(dst, k.Interface)
	dst = binary.LittleEndian.AppendUint16(dst, k.VLAN)
	return binary.LittleEndian.AppendUint32(dst, k.IP)
}

func (t Trace) wire() []byte {
	le := binary.LittleEndian
	b := make([]byte, 0, 17+18*len(t.Trusted)+31*len(t.Events))
	b = le.AppendUint64(b, t.TTL)
	b = le.AppendUint32(b, t.Capacity)
	b = append(b, 0)
	if t.Strict {
		b[12] = 1
	}
	b = le.AppendUint32(b, uint32(len(t.Trusted)))
	for _, p := range t.Trusted {
		b = appendKey(b, p.Key)
		b = le.AppendUint64(b, p.MAC)
	}
	for _, e := range t.Events {
		b = append(b, e.Kind)
		b = le.AppendUint64(b, e.Now)
		b = appendKey(b, e.Key)
		b = le.AppendUint64(b, e.MAC)
		b = le.AppendUint32(b, uint32(len(e.Data)))
		b = append(b, e.Data...)
	}
	return b
}
