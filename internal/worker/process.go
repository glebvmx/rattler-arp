// Package worker implements the bounded pipe protocol shared by the SDK
// and host runtime. Callers serialize exchanges and verify reply bodies.
package worker

import (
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
)

var ErrClosed = errors.New("core runtime closed")

// WorkerSHA256 identifies the verified Linux x86-64 worker for this release.
const WorkerSHA256 = "38673b1a4f361a1d3965b87159b760a68eeb22ec5d02f74b4d754272ed2081bf"

type Process struct {
	cmd      *exec.Cmd
	in       io.WriteCloser
	out      io.ReadCloser
	sequence uint64
	closed   bool
}

func Open(ctx context.Context, worker, mode string, header []byte) (*Process, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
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
	cmd := exec.Command("/proc/self/fd/3", mode)
	cmd.ExtraFiles = []*os.File{f}
	cmd.Env = []string{}
	return Start(ctx, cmd, header)
}

func Start(ctx context.Context, cmd *exec.Cmd, header []byte) (*Process, error) {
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
	s := &Process{cmd: cmd, in: in, out: out}
	if _, err = s.exchange(ctx, header); err != nil {
		s.Abort()
		return nil, fmt.Errorf("core handshake: %w", err)
	}
	return s, nil
}

func (s *Process) Sequence() uint64 { return s.sequence }

func (s *Process) Closed() bool { return s.closed }

func (s *Process) Exchange(ctx context.Context, request []byte) ([]byte, error) {
	if s.closed {
		return nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.sequence == ^uint64(0) || len(request) == 0 || len(request) > 4096 {
		s.Abort()
		return nil, ErrClosed
	}
	s.sequence++
	data, err := s.exchange(ctx, request)
	if err != nil {
		return nil, s.Fail(err)
	}
	return data, nil
}

func (s *Process) Fail(err error) error {
	s.Abort()
	return fmt.Errorf("%w at event %d: %w", ErrClosed, s.sequence, err)
}

// Interrupt both pipe directions even if the child stops reading or writing.
// Wait for a racing cancellation handler before allowing another exchange.
func (s *Process) interruptOn(ctx context.Context) func() bool {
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

func (s *Process) exchange(ctx context.Context, b []byte) ([]byte, error) {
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

func (s *Process) Abort() {
	s.closed = true
	s.cmd.Process.Kill()
	s.in.Close()
	s.out.Close()
	s.cmd.Wait()
}

// Close requires clean EOF and exit. The owner serializes all calls.
func (s *Process) Close() error {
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
