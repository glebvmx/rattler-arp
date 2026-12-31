package simulator

import (
	"bufio"
	"context"
	"fmt"
	"io"

	"github.com/glebvmx/rattler-arp/internal/corewire"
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

type CoreRow = corewire.CoreRow
type CoreSnapshot = corewire.CoreSnapshot

func (t CoreTrace) config() corewire.Config {
	return corewire.Config{TTL: t.TTL, Capacity: t.Capacity, Ports: t.Ports}
}

// Validate bounds the trace before starting the worker.
func (t CoreTrace) Validate() error {
	if t.Version != 1 || len(t.Events) < 1 || len(t.Events) > 4096 {
		return fmt.Errorf("invalid core version %d or event count %d", t.Version, len(t.Events))
	}
	if err := t.config().Validate(); err != nil {
		return err
	}
	for i, x := range t.Events {
		if err := corewire.ValidateEvent(x, len(t.Ports)); err != nil {
			return fmt.Errorf("event %d: %w", i+1, err)
		}
	}
	return nil
}

func (t CoreTrace) wire() []byte {
	b := t.config().Header(t.Version)
	for _, x := range t.Events {
		b = corewire.AppendEvent(b, x)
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
	ports := t.config().NewStates()
	r := bufio.NewReader(out)
	snapshots := make([]CoreSnapshot, len(t.Events))
	for i, x := range t.Events {
		got, err := ports[x.Port].Read(r, x)
		if err != nil {
			return nil, fmt.Errorf("core event %d port=%d kind=%d: %w", i+1, x.Port, x.Event.Kind, err)
		}
		snapshots[i] = got
	}
	if _, err := r.ReadByte(); err != io.EOF {
		return nil, fmt.Errorf("expected core EOF, got %v", err)
	}
	return snapshots, nil
}
