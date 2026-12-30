package simulator

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

func TestSampleWire(t *testing.T) {
	f, err := os.Open("sample.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	trace, err := ReadTrace(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(trace.Events) != 5 || !bytes.Equal(trace.Events[1].Data, packet(2, 2, 1)) {
		t.Fatal("sample must contain a reply from host 2 to host 1")
	}
	trace.Events = trace.Events[:1]
	const header = "0700000000000000" + "04000000" + "01" + "01000000"
	const binding = "01000000ffff020200c0" + "0200000000020000"
	const event = "04" + "0100000000000000" + "01000000ffff010200c0" + "0100000000020000" + "04000000" + "c0000202"
	if got := hex.EncodeToString(trace.wire()); got != header+binding+event {
		t.Fatalf("unexpected input frame %s", got)
	}
}

func TestBadTrace(t *testing.T) {
	const prefix = `{"ttl":0,"capacity":1,"strict":true,"events":`
	for _, input := range []string{
		"{}", prefix + "[]}", prefix + "[null]}", prefix + `[{"kind":256}]}`,
		prefix + `[{"unknown":1}]}`, prefix + "[{}]} []", prefix + "[{}],\"trusted\":[{}]}",
	} {
		if _, err := ReadTrace(strings.NewReader(input)); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	binding := Binding{Key: host(2), MAC: mac(2)}
	trace := Trace{Trusted: []Binding{binding, binding}, Events: []oracle.Event{{}}}
	if trace.validate() == nil {
		t.Error("accepted duplicate trusted key")
	}
	trace.Trusted = nil
	trace.Events[0].Data = make([]byte, maxPayload+1)
	if trace.validate() == nil {
		t.Error("accepted oversized payload")
	}
}

func TestCompareSnapshot(t *testing.T) {
	state := oracle.State{Now: 10, Cache: map[oracle.Key]oracle.Entry{
		host(2): {MAC: mac(2), At: 6},
		host(3): {MAC: mac(3), At: 7, Static: true},
	}}
	want := oracle.Action{Kind: 6, Data: packet(2, 1, 2)}
	var b bytes.Buffer
	for _, v := range []any{
		state.Now, want.Kind, want.MAC, uint32(len(want.Data)), want.Data, uint32(2),
		host(3), mac(3), uint64(7), uint8(1),
		host(2), mac(2), uint64(6), uint8(0),
	} {
		if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	check := func(data []byte) error {
		return compareStep(bytes.NewReader(data), state, want, make(map[oracle.Key]bool))
	}
	frame := b.Bytes()
	if err := check(frame); err != nil {
		t.Fatal(err)
	}
	for i := range frame {
		if err := check(frame[:i]); err == nil {
			t.Fatalf("accepted truncation at offset %d", i)
		}
		corrupt := bytes.Clone(frame)
		corrupt[i] ^= 0xff
		if err := check(corrupt); err == nil {
			t.Fatalf("accepted corruption at offset %d", i)
		}
	}
	copy(frame[len(frame)-27:], frame[len(frame)-54:len(frame)-27])
	if err := check(frame); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate key error = %v", err)
	}
}

func TestTrailingOutput(t *testing.T) {
	trace := Trace{Events: []oracle.Event{{Kind: tick}}}
	if _, err := compare(bytes.NewReader(make([]byte, 26)), trace); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("trailing output error = %v", err)
	}
}

func TestGeneration(t *testing.T) {
	for _, strict := range []bool{false, true} {
		a, err := Generate(123, 512, strict)
		if err != nil {
			t.Fatal(err)
		}
		b, err := Generate(123, 512, strict)
		if err != nil || !reflect.DeepEqual(a, b) || len(a.Events) != 512 {
			t.Fatal("same seed must give identical traces of the requested length")
		}
		if err := a.validate(); err != nil {
			t.Fatal(err)
		}
	}
}

func workerPath(t testing.TB) string {
	t.Helper()
	worker, ok := os.LookupEnv("ARP_WORKER")
	if !ok {
		t.Skip("set ARP_WORKER to run against the Rattler executable")
	}
	if worker == "" {
		t.Fatal("ARP_WORKER is empty")
	}
	return worker
}

func TestWorkerBoundaries(t *testing.T) {
	worker := workerPath(t)
	for _, strict := range []bool{false, true} {
		trace, err := Generate(1, len(boundaryCases()), strict)
		if err != nil {
			t.Fatal(err)
		}
		summary, err := Run(t.Context(), worker, trace)
		if err != nil {
			t.Fatalf("strict=%t: %v", strict, err)
		}
		for kind, n := range summary.Actions {
			if n == 0 {
				t.Errorf("strict=%t: action kind %d was never exercised", strict, kind)
			}
		}
		t.Logf("strict=%t events=%d actions=%v", strict, len(trace.Events), summary.Actions)
	}
}

func FuzzWorker(f *testing.F) {
	worker := workerPath(f)
	f.Add(uint64(1), uint64(7), uint8(4), false, packet(1, 2, 1))
	f.Add(uint64(2), uint64(0), uint8(0), true, packet(2, 2, 1))
	f.Add(uint64(3), ^uint64(0), uint8(1), true, packet(1, 3, 3))
	f.Add(uint64(4), uint64(1), uint8(2), false, []byte{0, 1})
	f.Fuzz(func(t *testing.T, seed, ttl uint64, capacity uint8, strict bool, payload []byte) {
		payload = payload[:min(len(payload), maxPayload)]
		trace, err := Generate(seed, 192, strict)
		if err != nil {
			t.Fatal(err)
		}
		trace.TTL, trace.Capacity = ttl, uint32(capacity%33)
		trace.Events[0] = oracle.Event{Kind: receive, Key: host(1), MAC: mac(1), Data: payload}
		if _, err := Run(t.Context(), worker, trace); err != nil {
			t.Fatal(err)
		}
	})
}
