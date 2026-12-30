package simulator

import (
	"bufio"
	"context"
	"fmt"
	"io"

	"github.com/glebvmx/rattler-arp/oracle"
)

// RunIPv4 checks every action, clock and cache snapshot in a worker replay.
// It returns the worker's own actions only after a clean EOF and process exit.
func RunIPv4(ctx context.Context, worker string, t Trace) ([]oracle.Action, error) {
	if err := t.validate(); err != nil {
		return nil, err
	}
	var actions []oracle.Action
	err := runWorker(ctx, worker, []string{"--ipv4"}, t.wire(), func(out io.Reader) error {
		var err error
		actions, err = compareIPv4(out, t)
		return err
	})
	if err != nil {
		return nil, err
	}
	return actions, nil
}

func compareIPv4(out io.Reader, t Trace) ([]oracle.Action, error) {
	s := oracle.State{TTL: t.TTL, Capacity: t.Capacity, Strict: t.Strict, Trusted: make(map[oracle.Key]uint64)}
	for _, b := range t.Trusted {
		s.Trusted[b.Key] = b.MAC
	}
	actions := make([]oracle.Action, len(t.Events))
	seen := make(map[oracle.Key]bool)
	r := bufio.NewReader(out)
	for i, e := range t.Events {
		var want oracle.Action
		s, want = oracle.IPv4Step(s, e)
		var err error
		actions[i], err = readStep(r, s, want, seen)
		if err != nil {
			return nil, fmt.Errorf("IPv4 event %d (kind=%d now=%d key=%+v mac=%012x data[%d]=%x): %w",
				i+1, e.Kind, e.Now, e.Key, e.MAC, len(e.Data), e.Data[:min(len(e.Data), 32)], err)
		}
	}
	if _, err := r.ReadByte(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("IPv4 worker EOF: %w", err)
		}
		return nil, fmt.Errorf("trailing IPv4 worker output after event %d", len(t.Events))
	}
	return actions, nil
}
