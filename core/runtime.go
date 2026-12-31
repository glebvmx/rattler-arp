// Package core runs one local Rattler ARP worker per session. Actions are
// proposals only. The caller owns routing, timers, packet buffers and I/O.
package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/glebvmx/rattler-arp/internal/corewire"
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
	ErrClosed = errors.New("core runtime closed")
	// ErrInput denotes a malformed host envelope rejected before dispatch.
	ErrInput = errors.New("invalid core input")
)

// WorkerSHA256 identifies the verified Linux x86-64 worker for this release.
const WorkerSHA256 = "7d103e30b92c55ba56492d5f034b457e2318355333ec2d86c7b826ab12dc6df6"

// Runtime serializes calls. Submit in causal order from one event loop.
// Copies of a handle share the same session and lifetime.
type Runtime struct{ s *session }

type session struct {
	gate     chan struct{}
	ports    []corewire.PortState
	cmd      *exec.Cmd
	in       io.WriteCloser
	out      io.ReadCloser
	sequence uint64
	closed   bool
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
	if !filepath.IsAbs(worker) {
		return nil, errors.New("expected absolute worker path")
	}
	info, err := os.Stat(worker)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected regular worker file")
	}
	f, err := os.Open(worker)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", hash.Sum(nil)) != WorkerSHA256 {
		return nil, errors.New("core worker digest mismatch")
	}
	// Run the descriptor we hashed even if the path is replaced at launch.
	cmd := exec.Command("/proc/self/fd/3", "--core-stream")
	cmd.ExtraFiles = []*os.File{f}
	cmd.Env = []string{}
	return start(ctx, cmd, corewire.Config(cfg))
}

func start(ctx context.Context, cmd *exec.Cmd, cfg corewire.Config) (*Runtime, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	s := &session{gate: make(chan struct{}, 1), ports: cfg.NewStates(), cmd: cmd, in: in, out: out}
	if _, err = s.exchange(ctx, cfg.Header(2)); err != nil {
		s.abort()
		return nil, fmt.Errorf("core handshake: %w", err)
	}
	return &Runtime{s: s}, nil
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
	if s.closed {
		return Snapshot{}, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if err := corewire.ValidateEvent(x, len(s.ports)); err != nil {
		return Snapshot{}, fmt.Errorf("%w: %v", ErrInput, err)
	}
	request := corewire.AppendEvent(nil, x)
	// Admit the exchange only after serialization. Once admitted, even
	// cancellation racing the first write must invalidate this session.
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if s.sequence == ^uint64(0) {
		s.abort()
		return Snapshot{}, ErrClosed
	}
	s.sequence++
	data, err := s.exchange(ctx, request)
	if err == nil {
		body := bytes.NewReader(data)
		var got Snapshot
		got, err = s.ports[x.Port].Read(body, x)
		if err == nil && body.Len() == 0 {
			return got, nil
		}
		if err == nil {
			err = errors.New("trailing bytes in core reply")
		}
	}
	s.abort()
	return Snapshot{}, fmt.Errorf("%w at event %d: %w", ErrClosed, s.sequence, err)
}

// Interrupt both pipe directions even if the child stops reading or writing.
// Wait for a racing cancellation handler before allowing another exchange.
func (s *session) interruptOn(ctx context.Context) func() bool {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		s.cmd.Process.Kill()
		s.in.Close()
		s.out.Close()
		close(done)
	})
	return func() bool {
		if stop() {
			return true
		}
		<-done
		return false
	}
}

func (s *session) exchange(ctx context.Context, b []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	stop := s.interruptOn(ctx)
	_, err := s.in.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(b))))
	if err == nil {
		_, err = s.in.Write(b)
	}
	var data []byte
	if err == nil {
		data, err = readReply(s.out, s.sequence)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	return data, err
}

func readReply(r io.Reader, seq uint64) ([]byte, error) {
	var h [12]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	size := binary.LittleEndian.Uint32(h[8:])
	if binary.LittleEndian.Uint64(h[:]) != seq || size > 8192 || (size == 0) != (seq == 0) {
		return nil, errors.New("invalid core reply sequence or length")
	}
	b := make([]byte, size)
	_, err := io.ReadFull(r, b)
	return b, err
}

func (s *session) abort() {
	s.closed = true
	s.cmd.Process.Kill()
	s.in.Close()
	s.out.Close()
	s.cmd.Wait()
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
	if s.closed {
		return nil
	}
	s.closed = true
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stop := s.interruptOn(ctx)
	_, err := s.in.Write([]byte{0, 0, 0, 0})
	s.in.Close()
	if err == nil {
		var extra [1]byte
		if n, e := s.out.Read(extra[:]); n != 0 || e != io.EOF {
			err = errors.New("expected clean core EOF")
		}
	}
	if err != nil {
		s.cmd.Process.Kill()
	}
	exit := s.cmd.Wait()
	if !stop() {
		return ctx.Err()
	}
	return errors.Join(err, exit)
}
