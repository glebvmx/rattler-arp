package simulator

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

// The stand retains the JSON records from verbose test output. Each endpoint
// in this fixture has one trusted peer and a cache capacity of one.
func logPeer(t *testing.T, trace Trace) {
	t.Helper()
	type row struct {
		Key oracle.Key
		oracle.Entry
	}
	type snapshot struct {
		Now    uint64
		Action oracle.Action
		Cache  []row
	}
	state := oracle.State{
		TTL: trace.TTL, Capacity: trace.Capacity, Strict: trace.Strict,
		Trusted: map[oracle.Key]uint64{trace.Trusted[0].Key: trace.Trusted[0].MAC},
	}
	expected := make([]snapshot, 0, len(trace.Events))
	for _, event := range trace.Events {
		next, action := oracle.Step(state, event)
		cache := make([]row, 0, len(next.Cache))
		for key, entry := range next.Cache {
			cache = append(cache, row{key, entry})
		}
		expected = append(expected, snapshot{next.Now, action, cache})
		state = next
	}
	record, err := json.Marshal(struct {
		Trace    Trace
		Expected []snapshot
	}{trace, expected})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("peer-evidence %s", record)
}

// replayPeer checks the entire worker transcript against Step before passing
// the worker's actual outgoing Ethernet bytes to the other endpoint.
func replayPeer(t *testing.T, worker string, trace Trace, kinds ...uint8) []byte {
	t.Helper()
	if err := trace.validate(); err != nil {
		t.Fatal(err)
	}
	if len(kinds) != len(trace.Events) {
		t.Fatal("one expected action required per peer event")
	}
	var transcript bytes.Buffer
	err := runWorker(t.Context(), worker, nil, trace.wire(), func(out io.Reader) error {
		_, err := compare(io.TeeReader(out, &transcript), trace)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var sent []byte
	for i, kind := range kinds {
		header := transcript.Next(21)
		if header[8] != kind {
			t.Fatalf("peer event %d got action %d, want %d", i+1, header[8], kind)
		}
		data := transcript.Next(int(binary.LittleEndian.Uint32(header[17:])))
		if kind == 5 || kind == 6 {
			if len(data) != 60 || sent != nil {
				t.Fatal("expected a single 60-byte outgoing Ethernet frame")
			}
			sent = bytes.Clone(data)
		}
		if kind == 1 && binary.LittleEndian.Uint64(header[9:17]) != trace.Trusted[0].MAC {
			t.Fatal("lookup returned a different peer MAC")
		}
		rows := binary.LittleEndian.Uint32(transcript.Next(4))
		if kind == 3 && rows != 0 {
			t.Fatal("peer learned a binding from a frame with a substituted VID")
		}
		transcript.Next(int(rows) * 27)
	}
	logPeer(t, trace)
	return sent
}

func TestEthernetPeers(t *testing.T) {
	worker := workerPath(t)
	for _, vlan := range []uint16{65535, 100} {
		t.Run(fmt.Sprintf("vlan=%d", vlan), func(t *testing.T) {
			a, b := host(1), host(2)
			a.VLAN, b.VLAN = vlan, vlan
			client := Trace{TTL: 7, Capacity: 1, Strict: true, Trusted: []Binding{{b, mac(2)}}}
			server := Trace{TTL: 7, Capacity: 1, Strict: true, Trusted: []Binding{{a, mac(1)}}}
			ask := oracle.Event{Kind: frameRequest, Now: 1, Key: a, MAC: mac(1), Data: target(2)}
			client.Events = []oracle.Event{ask}
			requestBytes := replayPeer(t, worker, client, 5)

			inbound := oracle.Event{Kind: frameReceive, Now: 2, Key: b, MAC: mac(2), Data: requestBytes}
			server.Events = []oracle.Event{inbound, {Kind: lookup, Now: 8, Key: a}, {Kind: lookup, Now: 9, Key: a}}
			replyBytes := replayPeer(t, worker, server, 6, 1, 2)

			// The batch worker reads to EOF. Reproduce A's original request
			// before delivering B's captured response in the same trace.
			response := oracle.Event{Kind: frameReceive, Now: 3, Key: a, MAC: mac(1), Data: replyBytes}
			client.Events = []oracle.Event{ask, response, {Kind: lookup, Now: 9, Key: b}, {Kind: lookup, Now: 10, Key: b}}
			if !bytes.Equal(replayPeer(t, worker, client, 5, 0, 1, 2), requestBytes) {
				t.Fatal("replayed client request differs from the one received by the server")
			}
			if vlan != 65535 {
				// Replay each direction from an empty cache with only the VID changed.
				badRequest := inbound
				badRequest.Data = bytes.Clone(requestBytes)
				badRequest.Data[15] ^= 1
				inbound.Now = 3
				server.Events = []oracle.Event{
					badRequest, {Kind: lookup, Now: 2, Key: a},
					inbound, {Kind: lookup, Now: 3, Key: a},
				}
				recovered := replayPeer(t, worker, server, 3, 2, 6, 1)
				if !bytes.Equal(recovered, replyBytes) {
					t.Fatal("reply changed after recovery from a mismatched VID")
				}
				badReply := response
				badReply.Now = 4
				badReply.Data = bytes.Clone(recovered)
				badReply.Data[15] ^= 1
				response.Now, response.Data = 5, recovered
				client.Events = []oracle.Event{
					ask, badReply, {Kind: lookup, Now: 4, Key: b},
					response, {Kind: lookup, Now: 5, Key: b}, {Kind: lookup, Now: 12, Key: b},
				}
				replayPeer(t, worker, client, 5, 3, 2, 0, 1, 2)
			}
		})
	}
}
