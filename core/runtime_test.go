package core

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"reflect"
	"testing"
	"time"

	"github.com/glebvmx/rattler-arp/internal/corewire"
	"github.com/glebvmx/rattler-arp/internal/worker"
)

func TestStartup(t *testing.T) {
	ctx := t.Context()
	if _, err := Open(ctx, "", Config{}); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
	cfg := Config{Ports: []Port{{Interface: 1, Peers: []uint32{1}}}}
	if _, err := Open(ctx, "worker", cfg); err == nil {
		t.Fatal("relative path accepted")
	}
	if _, err := Open(ctx, os.Args[0], cfg); err == nil {
		t.Fatal("unverified worker accepted")
	}
}

// Run a misbehaving peer only in an explicitly spawned test process.
func TestPipePeer(t *testing.T) {
	mode := os.Getenv("ARP_TEST_PIPE_PEER")
	if mode == "" {
		return
	}
	read := func() {
		var n uint32
		if binary.Read(os.Stdin, binary.LittleEndian, &n) != nil {
			os.Exit(2)
		}
		if _, err := io.CopyN(io.Discard, os.Stdin, int64(n)); err != nil {
			os.Exit(2)
		}
	}
	read()
	if mode == "handshake" {
		os.Exit(1)
	}
	os.Stdout.Write(make([]byte, 12))
	read()
	var reply [12]byte
	reply[0] = 1
	reply[8] = 1
	switch mode {
	case "stall":
		time.Sleep(time.Minute)
	case "sequence":
		reply[0] = 2
	case "oversize":
		reply[10] = 1
	case "empty":
		reply[8] = 0
	case "short":
		os.Stdout.Write(reply[:])
		os.Exit(0)
	case "exit":
		os.Exit(7)
	case "extra":
		os.Stdout.Write([]byte{0})
		os.Exit(0)
	}
	os.Stdout.Write(reply[:])
	os.Stdout.Write([]byte{0})
	os.Exit(0)
}

func TestStreamFailures(t *testing.T) {
	for _, mode := range []string{"handshake", "sequence", "oversize", "empty", "short", "malformed", "stall", "exit", "extra"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestPipePeer$")
			cmd.Env = append(os.Environ(), "ARP_TEST_PIPE_PEER="+mode)
			cfg := corewire.Config{Ports: []Port{{Interface: 1, Peers: []uint32{1}}}}
			proc, err := worker.Start(t.Context(), cmd, cfg.Header(2))
			if mode == "handshake" {
				if err == nil || proc != nil || cmd.ProcessState == nil {
					t.Fatal("handshake failure not handled")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			rt := newRuntime(proc, cfg)
			defer rt.Close()
			if mode == "exit" || mode == "extra" {
				if rt.Close() == nil {
					t.Fatal("bad shutdown accepted")
				}
			} else {
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				got, err := rt.Step(ctx, Input{})
				if !errors.Is(err, ErrClosed) || !reflect.DeepEqual(got, Snapshot{}) {
					t.Fatalf("partial result %+v %v", got, err)
				}
				if mode == "stall" && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
			}
			if _, err := rt.Step(t.Context(), Input{}); !errors.Is(err, ErrClosed) {
				t.Fatal(err)
			}
			if cmd.ProcessState == nil || rt.Close() != nil {
				t.Fatal("worker not reaped")
			}
		})
	}
}

func TestQueuedCancellation(t *testing.T) {
	w := os.Getenv("ARP_WORKER")
	if w == "" {
		t.Skip("requires ARP_WORKER")
	}
	rt, err := Open(t.Context(), w, Config{Ports: []Port{{Interface: 1, Peers: []uint32{2}}}})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	// Hold the same gate as a blocked exchange without relying on scheduling.
	rt.s.gate <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	x := Input{Generation: 1, Revision: 1, Event: Event{Kind: Bind, Key: Key{Interface: 1, IP: 1}, MAC: 2}}
	_, err = rt.Step(ctx, x)
	<-rt.s.gate
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrClosed) || rt.s.process.Sequence() != 0 {
		t.Fatalf("queue cancellation: %v", err)
	}
	snap, err := rt.Step(t.Context(), x)
	if err != nil || !snap.Core.Active || rt.s.process.Sequence() != 1 {
		t.Fatalf("bind after cancellation: %+v %v", snap, err)
	}
}
