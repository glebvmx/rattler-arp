package simulator

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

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
				inbound.Data = bytes.Clone(requestBytes)
				inbound.Data[15] ^= 1
				server.Events = []oracle.Event{inbound, {Kind: lookup, Now: 2, Key: a}}
				replayPeer(t, worker, server, 3, 2)
				response.Data = bytes.Clone(replyBytes)
				response.Data[15] ^= 1
				client.Events = []oracle.Event{ask, response, {Kind: lookup, Now: 3, Key: b}}
				replayPeer(t, worker, client, 5, 3, 2)
			}
		})
	}
}
