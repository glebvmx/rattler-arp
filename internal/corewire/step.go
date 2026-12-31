package corewire

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/glebvmx/rattler-arp/oracle"
)

// ReadStep returns the exact worker action after validating its entire snapshot.
func ReadStep(r io.Reader, state oracle.State, want oracle.Action, seen map[oracle.Key]bool) (oracle.Action, error) {
	le := binary.LittleEndian
	var header struct {
		Now  uint64
		Kind uint8
		MAC  uint64
		Size uint32
	}
	if err := binary.Read(r, le, &header); err != nil {
		return oracle.Action{}, fmt.Errorf("action header: %w", err)
	}
	if header.Now != state.Now || header.Kind != want.Kind || header.MAC != want.MAC || header.Size != uint32(len(want.Data)) {
		return oracle.Action{}, fmt.Errorf("got now=%d kind=%d mac=%012x size=%d, want now=%d kind=%d mac=%012x size=%d",
			header.Now, header.Kind, header.MAC, header.Size, state.Now, want.Kind, want.MAC, len(want.Data))
	}
	// Never allocate from lengths or counts supplied by the worker.
	var data []byte
	if len(want.Data) > 0 {
		data = make([]byte, len(want.Data))
		if _, err := io.ReadFull(r, data); err != nil {
			return oracle.Action{}, fmt.Errorf("action payload: %w", err)
		}
		if !bytes.Equal(data, want.Data) {
			return oracle.Action{}, fmt.Errorf("action payload %x, want %x", data, want.Data)
		}
	}
	var count uint32
	if err := binary.Read(r, le, &count); err != nil {
		return oracle.Action{}, fmt.Errorf("cache count: %w", err)
	}
	if count != uint32(len(state.Cache)) {
		return oracle.Action{}, fmt.Errorf("cache count %d, want %d", count, len(state.Cache))
	}
	clear(seen)
	for i := range count {
		var row struct {
			Key    oracle.Key
			MAC    uint64
			At     uint64
			Static uint8
		}
		if err := binary.Read(r, le, &row); err != nil {
			return oracle.Action{}, fmt.Errorf("cache row %d: %w", i+1, err)
		}
		if seen[row.Key] {
			return oracle.Action{}, fmt.Errorf("duplicate cache key %+v", row.Key)
		}
		seen[row.Key] = true
		expected, ok := state.Cache[row.Key]
		if !ok {
			return oracle.Action{}, fmt.Errorf("unexpected cache key %+v", row.Key)
		}
		if row.MAC != expected.MAC || row.At != expected.At || row.Static > 1 || (row.Static == 1) != expected.Static {
			return oracle.Action{}, fmt.Errorf("cache %+v: got mac=%012x at=%d static=%d, want mac=%012x at=%d static=%t",
				row.Key, row.MAC, row.At, row.Static, expected.MAC, expected.At, expected.Static)
		}
	}
	return oracle.Action{Kind: header.Kind, MAC: header.MAC, Data: data}, nil
}
