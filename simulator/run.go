package simulator

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"time"

	"github.com/glebvmx/rattler-arp/internal/corewire"
	"github.com/glebvmx/rattler-arp/oracle"
)

// Summary counts only actions whose complete post-event state matched.
type Summary struct {
	Actions [8]int
}

type diagnostic []byte

func (d *diagnostic) Write(p []byte) (int, error) {
	*d = append(*d, p[:min(len(p), 4096-len(*d))]...)
	return len(p), nil
}

// Run starts a fresh process for one trace. Input is prepared up front, while
// output is compared as it arrives so snapshots never accumulate in memory.
func Run(ctx context.Context, worker string, t Trace) (Summary, error) {
	if err := t.validate(); err != nil {
		return Summary{}, err
	}
	var summary Summary
	err := runWorker(ctx, worker, nil, t.wire(), func(out io.Reader) error {
		var err error
		summary, err = compare(out, t)
		return err
	})
	if err != nil {
		return Summary{}, err
	}
	return summary, nil
}

func runWorker(ctx context.Context, worker string, args []string, input []byte, check func(io.Reader) error) error {
	if worker == "" {
		return fmt.Errorf("missing worker path")
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, worker, args...)
	cmd.WaitDelay = time.Second
	cmd.Stdin = bytes.NewReader(input)
	var stderr diagnostic
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = out.Close() })
	defer stop()
	mismatch := check(out)
	if mismatch != nil {
		cancel()
	}
	exitErr := cmd.Wait()
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("worker timed out: %w", ctx.Err())
	}
	if mismatch != nil {
		return fmt.Errorf("%w (worker exit: %v, stderr: %q)", mismatch, exitErr, stderr)
	}
	if exitErr != nil {
		return fmt.Errorf("worker failed: %w (stderr: %q)", exitErr, stderr)
	}
	return nil
}

func compare(out io.Reader, t Trace) (Summary, error) {
	state := oracle.State{
		TTL: t.TTL, Capacity: t.Capacity, Strict: t.Strict,
		Cache: make(map[oracle.Key]oracle.Entry), Trusted: make(map[oracle.Key]uint64),
	}
	for _, b := range t.Trusted {
		state.Trusted[b.Key] = b.MAC
	}
	var result Summary
	r := bufio.NewReader(out)
	seen := make(map[oracle.Key]bool)
	for i, e := range t.Events {
		var action oracle.Action
		state, action = oracle.Step(state, e)
		if err := compareStep(r, state, action, seen); err != nil {
			return Summary{}, fmt.Errorf("event %d (kind=%d now=%d key=%+v mac=%012x payload[%d]=%x): %w",
				i+1, e.Kind, e.Now, e.Key, e.MAC, len(e.Data), e.Data[:min(len(e.Data), 32)], err)
		}
		result.Actions[action.Kind]++
	}
	if _, err := r.ReadByte(); err != io.EOF {
		if err != nil {
			return Summary{}, fmt.Errorf("reading worker EOF: %w", err)
		}
		return Summary{}, fmt.Errorf("trailing worker output after event %d", len(t.Events))
	}
	return result, nil
}

func compareStep(r io.Reader, state oracle.State, want oracle.Action, seen map[oracle.Key]bool) error {
	_, err := readStep(r, state, want, seen)
	return err
}

// readStep returns the exact worker action after validating its entire snapshot.
func readStep(r io.Reader, state oracle.State, want oracle.Action, seen map[oracle.Key]bool) (oracle.Action, error) {
	return corewire.ReadStep(r, state, want, seen)
}
