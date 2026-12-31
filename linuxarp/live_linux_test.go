//go:build arpe2e

package linuxarp

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"testing"

	"github.com/glebvmx/rattler-arp/simulator"
)

// A test-only copy source. Wait for one report before producing the next
// stimulus so a consumer which buffers until EOF cannot pass. No packet
// socket or network callback crosses the observation boundary.
type liveProbe struct {
	send    *json.Encoder
	read    *bufio.Reader
	input   *io.PipeWriter
	reports []simulator.LiveReport
	done    chan error
}

func newLiveProbe(ctx context.Context, t *testing.T) *liveProbe {
	in, send := io.Pipe()
	read, out := io.Pipe()
	p := &liveProbe{send: json.NewEncoder(send), read: bufio.NewReader(read), input: send, done: make(chan error, 1)}
	stop := context.AfterFunc(ctx, func() { send.CloseWithError(ctx.Err()); read.CloseWithError(ctx.Err()) })
	t.Cleanup(func() { stop(); send.Close(); read.Close() })
	go func() {
		_, err := simulator.CompareLive(ctx, os.Getenv("ARP_WORKER"), in, out)
		in.CloseWithError(err)
		out.CloseWithError(err)
		p.done <- err
	}()
	return p
}

func (p *liveProbe) push(t *testing.T, x any, status string) {
	t.Helper()
	if err := p.send.Encode(x); err != nil {
		t.Fatal(err)
	}
	if status == "complete" {
		p.input.Close()
	}
	var r simulator.LiveReport
	line, err := p.read.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(line, &r); err != nil {
		t.Fatal(err)
	}
	if !r.Shadow || r.Status != status || r.Differences != 0 {
		t.Fatalf("unexpected live report %+v", r)
	}
	p.reports = append(p.reports, r)
	if status == "complete" {
		if err := <-p.done; err != nil {
			t.Fatal(err)
		}
		if r.Compared != 7 || r.Discarded != 2 || r.Losses != 1 || r.Next != 7 || r.Epoch != 2 {
			t.Fatalf("bad recovery %+v", r)
		}
		b, err := json.Marshal(p.reports)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("live-linux-evidence %s", b)
	}
}
