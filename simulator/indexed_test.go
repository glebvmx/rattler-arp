package simulator

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os/exec"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

// Each worker is checked against the independent map model, including the
// entire cache after every event. The two workers must also preserve row order.
// Return the indexed worker's own bytes for peer exchanges.
func indexedReplay(t testing.TB, worker string, trace Trace) []byte {
	t.Helper()
	if err := trace.validate(); err != nil {
		t.Fatal(err)
	}
	input := trace.wire()
	run := func(args ...string) []byte {
		t.Helper()
		var transcript bytes.Buffer
		err := runWorker(t.Context(), worker, args, input, func(out io.Reader) error {
			_, err := compare(io.TeeReader(out, &transcript), trace)
			return err
		})
		if err != nil {
			t.Fatalf("worker %v: %v", args, err)
		}
		return transcript.Bytes()
	}
	indexed := run("--indexed")
	if !bytes.Equal(indexed, run()) {
		t.Fatal("indexed and vector workers returned different transcripts")
	}
	return indexed
}

// The low four selector bits choose a row. On the untagged port all
// sixteen IPs collide. VLAN 100 exercises a spread of low nibbles.
func indexedScript(program []byte, strict bool, capacity uint32, ttl uint64) Trace {
	trace := Trace{TTL: ttl, Capacity: capacity, Strict: strict}
	for i := uint8(0); i < 16; i++ {
		for link, id := range []uint8{2 + 16*i, 2 + i} {
			trace.Trusted = append(trace.Trusted, Binding{scope(host(id), link), mac(id)})
		}
	}
	for i := 0; i+1 < len(program); i += 2 {
		op, sel := program[i], program[i+1]
		link := int(sel>>4) % 5
		id := uint8(2 + 16*(sel&15))
		if link == 1 {
			id = 2 + (sel & 15)
		}
		local, peer := scope(host(1), link), scope(host(id), link)
		e := oracle.Event{Kind: lookup, Key: peer, Now: uint64(i/2 + 1)}
		switch op & 15 {
		case 0, 1:
			e.Kind, e.MAC = configureStatic, mac(id)
		case 2:
			e.Kind = removeStatic
		case 3, 4, 5:
			e.Kind, e.Key, e.MAC = frameReceive, local, mac(1)
			e.Data = incomingFrame(1+((op>>1)&1), id, local.VLAN)
			if op&15 == 4 {
				e.Data = e.Data[:int(sel)%60]
			}
		case 6, 7:
			e.Kind, e.Key, e.MAC, e.Data = receive, local, mac(1), packet(1, id, 1)
			if op&15 == 7 {
				e.Data[13] ^= 1 // MAC change under the same scoped IP.
			}
		case 8:
			e.Kind = tick
		case 9:
			e.Now = 0
		case 10:
			e.Key.VLAN = 4095
		}
		trace.Events = append(trace.Events, e)
	}
	return trace
}

func TestIndexedDifferential(t *testing.T) {
	worker := workerPath(t)
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict=%t", strict), func(t *testing.T) {
			trace, err := Generate(826, 2000, strict)
			if err != nil {
				t.Fatal(err)
			}
			indexedReplay(t, worker, trace)
			r := rand.New(rand.NewPCG(826, 8))
			program := make([]byte, 2*8000)
			for i := range program {
				program[i] = byte(r.Uint32())
			}
			mixed := indexedScript(program, strict, 32, 37)
			indexedReplay(t, worker, mixed)
			t.Logf("checked %d events", len(trace.Events)+len(mixed.Events))
		})
	}
}

func TestIndexedBoundaries(t *testing.T) {
	worker := workerPath(t)
	const end = ^uint64(0)
	a, b, c := host(2), host(18), host(34)
	trace := Trace{TTL: 4, Capacity: 2, Strict: true,
		Trusted: []Binding{{a, mac(2)}, {b, mac(18)}, {c, mac(34)}, {scope(c, 1), mac(34)}},
		Events: []oracle.Event{
			{Kind: lookup, Now: end - 4, Key: b},
			{Kind: configureStatic, Now: end - 4, Key: a, MAC: mac(2)},
			{Kind: receive, Now: end - 4, Key: host(1), MAC: mac(1), Data: packet(2, 18, 1)},
			{Kind: lookup, Now: end - 1, Key: b},
			{Kind: configureStatic, Now: end - 1, Key: c, MAC: mac(34)},
			{Kind: lookup, Now: end, Key: b},
			{Kind: lookup, Now: end - 1, Key: b},
			{Kind: configureStatic, Now: end, Key: scope(c, 1), MAC: mac(34)},
			{Kind: configureStatic, Now: end, Key: c, MAC: mac(34)},
			{Kind: lookup, Now: end, Key: c},
			{Kind: removeStatic, Now: end, Key: a},
			{Kind: lookup, Now: end, Key: a},
			{Kind: lookup, Now: end, Key: c},
		},
	}
	// The expired row cannot make room on another VLAN. It can be
	// reclaimed for the third colliding key on the original link.
	out := bytes.NewBuffer(indexedReplay(t, worker, trace))
	for i, want := range []byte{2, 0, 0, 1, 3, 2, 3, 3, 0, 1, 0, 2, 1} {
		h := out.Next(21)
		if h[8] != want {
			t.Fatalf("event %d got action %d, want %d", i+1, h[8], want)
		}
		out.Next(int(binary.LittleEndian.Uint32(h[17:])))
		out.Next(27 * int(binary.LittleEndian.Uint32(out.Next(4))))
	}
	if out.Len() != 0 {
		t.Fatal("unexamined boundary actions")
	}
}

func TestIndexedLimits(t *testing.T) {
	worker := workerPath(t)
	// Populate the trusted table to the limit. Sample both ends and the
	// middle without materializing 4,096 successively larger cache reports.
	trace := Trace{TTL: 0, Capacity: maxEntries, Strict: true}
	for i := range maxEntries {
		k := host(2)
		k.IP += uint32(i) * 16
		trace.Trusted = append(trace.Trusted, Binding{k, mac(2) + uint64(i)})
	}
	for _, i := range []int{0, maxEntries / 2, maxEntries - 1} {
		b := trace.Trusted[i]
		trace.Events = append(trace.Events,
			oracle.Event{Kind: configureStatic, Key: b.Key, MAC: b.MAC},
			oracle.Event{Kind: lookup, Key: b.Key},
			oracle.Event{Kind: configureStatic, Key: b.Key, MAC: b.MAC + 1},
			oracle.Event{Kind: lookup, Key: b.Key})
	}
	indexedReplay(t, worker, trace)
	trace.Capacity = 0
	indexedReplay(t, worker, trace)
	// Bypass the Go validator. Send all declared rows, so a short input
	// cannot masquerade as rejection of the count.
	tooLarge := trace
	tooLarge.Capacity = maxEntries + 1
	tooMany := trace
	tooMany.Trusted = append(tooMany.Trusted, Binding{host(3), mac(3)})
	for _, bad := range []Trace{tooLarge, tooMany} {
		err := runWorker(t.Context(), worker, []string{"--indexed"}, bad.wire(), func(out io.Reader) error {
			n, err := io.Copy(io.Discard, out)
			if n != 0 {
				t.Errorf("over-limit header produced %d bytes", n)
			}
			return err
		})
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 {
			t.Fatalf("capacity=%d trusted=%d: expected rejection, got %v", bad.Capacity, len(bad.Trusted), err)
		}
	}
}

func FuzzIndexedWorker(f *testing.F) {
	worker := workerPath(f)
	f.Add([]byte{0, 0, 0, 1, 11, 1, 2, 0, 11, 0}, true, uint8(2), uint64(1))
	f.Add([]byte{6, 0, 7, 0, 12, 0, 4, 0, 9, 0}, false, uint8(1), ^uint64(0))
	f.Fuzz(func(t *testing.T, input []byte, strict bool, capacity uint8, ttl uint64) {
		program := append([]byte{6, 0, 11, 0}, input[:min(len(input), 256)]...)
		indexedReplay(t, worker, indexedScript(program, strict, uint32(capacity%33), ttl))
	})
}
