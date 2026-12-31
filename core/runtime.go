// Package core runs one local Rattler ARP worker per session. Actions are
// proposals only. The caller owns routing, timers, packet buffers and I/O.
package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/glebvmx/rattler-arp/internal/corewire"
	workerproc "github.com/glebvmx/rattler-arp/internal/worker"
	"github.com/glebvmx/rattler-arp/oracle"
)

// Config sets the TTL in milliseconds, per-port cache capacity and fixed
// resolver slots. Port order determines the Port field of each Input.
type Config struct {
	TTL      uint64
	Capacity uint32
	Ports    []Port
}

// Input carries the captured port lifetime, policy and event. Snapshot
// contains the resulting state and action of just the addressed port.
type (
	Port     = oracle.CorePort
	Input    = oracle.CoreEvent
	Binding  = oracle.CoreBinding
	Event    = oracle.Event
	Key      = oracle.Key
	Snapshot = corewire.CoreSnapshot
	Row      = corewire.CoreRow
	Result   = oracle.CoreResult
	Action   = oracle.Action
	Endpoint = oracle.Core
	Slot     = oracle.Slot
)

// Event kinds. Only a trusted control plane may configure a port.
const (
	Tick          uint8  = 0
	Lookup        uint8  = 1
	InstallStatic uint8  = 2
	RemoveStatic  uint8  = 3
	Receive       uint8  = 7
	Resolve       uint8  = 10
	Bind                 = oracle.CoreBind
	Update               = oracle.CoreUpdate
	Fence                = oracle.CoreFence
	Untagged      uint16 = 65535
)

// Action kinds returned by Step.
const (
	OK uint8 = iota
	Hit
	Miss
	Rejected
	Conflict
	SendRequest
	SendReply
)

// ResolveData encodes the local IPv4 address and a per-peer ticket.
// A zero ticket polls the existing slot.
func ResolveData(localIP uint32, ticket uint64) []byte {
	return binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint32(nil, localIP), ticket)
}

var (
	// ErrClosed means the session has ended and cannot be resumed.
	ErrClosed = workerproc.ErrClosed
	// ErrInput denotes a malformed host envelope rejected before dispatch.
	ErrInput = errors.New("invalid core input")
)

// WorkerSHA256 identifies the verified Linux x86-64 worker for this release.
const WorkerSHA256 = workerproc.WorkerSHA256

// Runtime serializes calls. Submit in causal order from one event loop.
// Copies of a handle share the same session and lifetime.
type Runtime struct{ s *session }

type session struct {
	gate    chan struct{}
	ports   []corewire.PortState
	process *workerproc.Process
}

// Open checks a trusted, immutable local executable and starts an inactive
// session. ctx bounds startup only. Always Close a successful Runtime.
func Open(ctx context.Context, worker string, cfg Config) (*Runtime, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := corewire.Config(cfg).Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInput, err)
	}
	c := corewire.Config(cfg)
	proc, err := workerproc.Open(ctx, worker, "--core-stream", c.Header(2))
	if err != nil {
		return nil, err
	}
	return newRuntime(proc, c), nil
}

func newRuntime(proc *workerproc.Process, cfg corewire.Config) *Runtime {
	return &Runtime{s: &session{gate: make(chan struct{}, 1), ports: cfg.NewStates(), process: proc}}
}

// Step validates one full reply against the Go model before returning it.
// A Rejected action is a normal outcome and may include state changes.
// ErrInput and cancellation while waiting leave the session intact. An
// interrupted exchange, corrupt reply or mismatch permanently closes it.
func (rt *Runtime) Step(ctx context.Context, x Input) (Snapshot, error) {
	s := rt.s
	if s == nil {
		return Snapshot{}, ErrClosed
	}
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	case <-ctx.Done():
		return Snapshot{}, ctx.Err()
	}
	if s.process.Closed() {
		return Snapshot{}, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if err := corewire.ValidateEvent(x, len(s.ports)); err != nil {
		return Snapshot{}, fmt.Errorf("%w: %v", ErrInput, err)
	}
	request := corewire.AppendEvent(nil, x)
	data, err := s.process.Exchange(ctx, request)
	if err != nil {
		return Snapshot{}, err
	}
	body := bytes.NewReader(data)
	got, err := s.ports[x.Port].Read(body, x)
	if err == nil && body.Len() == 0 {
		return got, nil
	}
	if err == nil {
		err = errors.New("trailing bytes in core reply")
	}
	return Snapshot{}, s.process.Fail(err)
}

// Close waits for any in-flight Step, then requires clean EOF and worker
// exit. It is idempotent. Fence active ports first to collect cancellations.
func (rt *Runtime) Close() error {
	s := rt.s
	if s == nil {
		return nil
	}
	s.gate <- struct{}{}
	defer func() { <-s.gate }()
	return s.process.Close()
}
