package simulator

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

// Literal Ethernet and ARP vectors keep the expectations independent of both
// frame encoders. The local host is 192.0.2.1 and the peer is 192.0.2.2.
const (
	fromLocal = "ffffffffffff020000000001"
	fromPeer  = "ffffffffffff020000000002"
	toLocal   = "020000000001020000000002"
	toPeer    = "020000000002020000000001"
	untagged  = "0806"
	vlan100   = "810000640806"

	localRequest  = "0001080006040001020000000001c0000201000000000000c0000202"
	localAnnounce = "0001080006040001020000000001c0000201000000000000c0000201"
	localReply    = "0001080006040002020000000001c0000201020000000002c0000202"
	peerRequest   = "0001080006040001020000000002c0000202000000000000c0000201"
	peerReply     = "0001080006040002020000000002c0000202020000000001c0000201"
	peerGratReply = "0001080006040002020000000002c0000202000000000000c0000202"
)

func frameBytes(t testing.TB, wire string) []byte {
	t.Helper()
	b, err := hex.DecodeString(wire)
	if err != nil || (len(b) != 42 && len(b) != 46) {
		t.Fatalf("bad Ethernet fixture %q", wire)
	}
	return append(b, make([]byte, 60-len(b))...)
}

type frameResult struct {
	action oracle.Action
	cache  map[oracle.Key]oracle.Entry
}

func learned(key oracle.Key, at uint64) map[oracle.Key]oracle.Entry {
	return map[oracle.Key]oracle.Entry{key: {MAC: mac(2), At: at}}
}

func replayIfConfigured(t *testing.T, trace Trace) {
	t.Helper()
	if worker, ok := os.LookupEnv("ARP_WORKER"); ok {
		if _, err := Run(t.Context(), worker, trace); err != nil {
			t.Fatal(err)
		}
	}
}

func checkEthernet(t *testing.T, trace Trace, want []frameResult) {
	t.Helper()
	if len(trace.Events) != len(want) {
		t.Fatalf("got %d events, want %d", len(trace.Events), len(want))
	}
	state := oracle.State{TTL: trace.TTL, Capacity: trace.Capacity, Strict: trace.Strict, Trusted: make(map[oracle.Key]uint64)}
	for _, b := range trace.Trusted {
		state.Trusted[b.Key] = b.MAC
	}
	for i, event := range trace.Events {
		next, got := oracle.Step(state, event)
		w := want[i]
		if got.Kind != w.action.Kind || got.MAC != w.action.MAC || !bytes.Equal(got.Data, w.action.Data) {
			t.Fatalf("event %d got action %+v, want %+v", i+1, got, w.action)
		}
		if next.Now != max(state.Now, event.Now) || !maps.Equal(next.Cache, w.cache) {
			t.Fatalf("event %d got clock=%d cache=%v, want clock=%d cache=%v",
				i+1, next.Now, next.Cache, max(state.Now, event.Now), w.cache)
		}
		state = next
	}
	replayIfConfigured(t, trace)
}

func TestEthernetSample(t *testing.T) {
	f, err := os.Open("sample-ethernet.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	trace, err := ReadTrace(f)
	if err != nil {
		t.Fatal(err)
	}
	entry := learned(scope(host(2), 1), 2)
	checkEthernet(t, trace, []frameResult{
		{oracle.Action{Kind: 5, Data: frameBytes(t, fromLocal+vlan100+localRequest)}, nil},
		{oracle.Action{Kind: 6, Data: frameBytes(t, toPeer+vlan100+localReply)}, entry},
		{oracle.Action{Kind: 7, Data: frameBytes(t, fromLocal+vlan100+localAnnounce)}, entry},
		{oracle.Action{Kind: 1, MAC: mac(2)}, entry},
		{oracle.Action{}, nil},
		{oracle.Action{Kind: 2}, nil},
	})
}

func TestEthernetPolicy(t *testing.T) {
	rx := func(now uint64, data []byte) oracle.Event {
		return oracle.Event{Kind: frameReceive, Now: now, Key: host(1), MAC: mac(1), Data: data}
	}
	reply := frameBytes(t, toLocal+untagged+peerReply)
	gratuitous := frameBytes(t, fromPeer+untagged+peerGratReply)
	conflict := frameBytes(t, fromPeer+untagged+peerRequest)
	conflict[31] = 1 // The peer claims the local IPv4 address.
	changed := frameBytes(t, fromPeer+untagged+peerRequest)
	changed[11], changed[27] = 3, 3 // Matching Ethernet source and SHA, different binding.
	fixed := map[oracle.Key]oracle.Entry{host(2): {MAC: mac(2), At: 6, Static: true}}
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict=%t", strict), func(t *testing.T) {
			mismatch := uint8(4)
			if strict {
				mismatch = 3
			}
			trace := Trace{TTL: 3, Capacity: 1, Strict: strict, Trusted: []Binding{{host(2), mac(2)}}, Events: []oracle.Event{
				rx(1, gratuitous),
				rx(2, reply),
				rx(1, reply),
				rx(3, conflict),
				rx(4, gratuitous),
				{Kind: lookup, Now: 5, Key: host(2)},
				{Kind: configureStatic, Now: 6, Key: host(2), MAC: mac(2)},
				rx(7, changed),
				rx(12, frameBytes(t, fromPeer+untagged+peerRequest)),
			}}
			checkEthernet(t, trace, []frameResult{
				{oracle.Action{Kind: 3}, nil},
				{oracle.Action{}, learned(host(2), 2)},
				{oracle.Action{Kind: 3}, learned(host(2), 2)},
				{oracle.Action{Kind: 4}, learned(host(2), 2)},
				{oracle.Action{}, learned(host(2), 4)},
				{oracle.Action{Kind: 1, MAC: mac(2)}, learned(host(2), 4)},
				{oracle.Action{}, fixed},
				{oracle.Action{Kind: mismatch}, fixed},
				{oracle.Action{Kind: 6, Data: frameBytes(t, toPeer+untagged+localReply)}, fixed},
			})
		})
	}
}

func TestEthernetBounds(t *testing.T) {
	for _, tc := range []struct {
		vlan   uint16
		header string
		limit  int
	}{
		{65535, untagged, 1514},
		{0, "810000000806", 1518},
		{4094, "81000ffe0806", 1518},
	} {
		t.Run(fmt.Sprintf("vlan=%d", tc.vlan), func(t *testing.T) {
			local, peer := host(1), host(2)
			local.VLAN, peer.VLAN = tc.vlan, tc.vlan
			b := frameBytes(t, toLocal+tc.header+peerRequest)
			body := 14
			if tc.vlan != 65535 {
				b[14] |= 0xf0 // PCP and DEI do not affect the VID.
				body = 18
			}
			b[body+23] = 9 // THA is ignored for requests.
			b = append(b[:body+28], bytes.Repeat([]byte{0xa5}, tc.limit+1-body-28)...)
			trace := Trace{Capacity: 1, TTL: 10}
			for i, n := range []int{59, 60, tc.limit, tc.limit + 1} {
				trace.Events = append(trace.Events, oracle.Event{Kind: frameReceive, Now: uint64(i + 1), Key: local, MAC: mac(1), Data: b[:n]})
			}
			reply := oracle.Action{Kind: 6, Data: frameBytes(t, toPeer+tc.header+localReply)}
			checkEthernet(t, trace, []frameResult{
				{oracle.Action{Kind: 3}, nil},
				{reply, learned(peer, 2)},
				{reply, learned(peer, 3)},
				{oracle.Action{Kind: 3}, learned(peer, 3)},
			})
		})
	}
}

func TestEthernetRejected(t *testing.T) {
	local := host(1)
	tagged := scope(local, 1)
	reply := frameBytes(t, toLocal+untagged+peerReply)
	trace := Trace{Capacity: 4, TTL: 100, Events: []oracle.Event{
		{Kind: frameReceive, Now: 1, Key: local, MAC: mac(1), Data: reply},
	}}
	entry := learned(host(2), 1)
	want := []frameResult{{oracle.Action{}, entry}}
	reject := func(kind uint8, key oracle.Key, addr uint64, data []byte) {
		now := uint64(len(trace.Events) + 1)
		trace.Events = append(trace.Events, oracle.Event{Kind: kind, Now: now, Key: key, MAC: addr, Data: data})
		want = append(want, frameResult{oracle.Action{Kind: 3}, entry})
	}
	bad := func(key oracle.Key, b []byte) { reject(frameReceive, key, mac(1), b) }
	bad(local, nil)
	bad(local, reply[14:42])
	for _, off := range []int{5, 11, 12, 13, 20, 27, 37} {
		// Foreign destination, source/SHA disagreement, EtherType, opcode,
		// and wrong target hardware address on a unicast reply.
		b := bytes.Clone(reply)
		b[off] ^= 1
		bad(local, b)
	}
	for _, addr := range []byte{0, 1, 0xff} {
		b := bytes.Clone(reply)
		copy(b[6:12], bytes.Repeat([]byte{addr}, 6))
		copy(b[22:28], b[6:12])
		bad(local, b)
	}
	bad(local, frameBytes(t, fromPeer+untagged+peerReply)) // Broadcast non-gratuitous reply.
	bad(local, frameBytes(t, fromPeer+vlan100+peerRequest))
	bad(tagged, frameBytes(t, fromPeer+untagged+peerRequest))
	for _, header := range []string{"810000650806", "81000fff0806", "88a800640806", "810000648100", "810000640800"} {
		bad(tagged, frameBytes(t, fromPeer+header+peerRequest))
	}
	stacked := frameBytes(t, fromPeer+vlan100+peerRequest)
	stacked = append(stacked[:16:16], stacked[12:]...)
	bad(tagged, stacked)
	reserved := local
	reserved.VLAN = 4095
	bad(reserved, frameBytes(t, fromPeer+"81000fff0806"+peerRequest))
	reject(frameReceive, local, 0, reply)
	reject(frameRequest, local, mac(1), []byte{1, 2, 3})
	reject(frameRequest, local, mac(1), []byte{224, 0, 0, 1})
	reject(frameAnnounce, local, 1<<40, nil)
	checkEthernet(t, trace, want)

	// A trusted sender on a different VLAN must still fail strict admission.
	trace = Trace{TTL: 7, Capacity: 4, Strict: true, Trusted: []Binding{{scope(host(2), 1), mac(2)}},
		Events: []oracle.Event{{Kind: frameReceive, Now: 1, Key: local, MAC: mac(1), Data: reply}}}
	checkEthernet(t, trace, []frameResult{{oracle.Action{Kind: 3}, nil}})
}

func TestEthernetWorkerOutput(t *testing.T) {
	// Standalone replay record with a 60-byte action and empty cache.
	trace := Trace{Events: []oracle.Event{{Kind: frameRequest, Key: host(1), MAC: mac(1), Data: target(2)}}}
	wire := make([]byte, 21+60+4)
	wire[8], wire[17] = 5, 60
	copy(wire[21:], frameBytes(t, fromLocal+untagged+localRequest))
	if _, err := compare(bytes.NewReader(wire), trace); err != nil {
		t.Fatal(err)
	}
	wire[21+59] = 1
	if _, err := compare(bytes.NewReader(wire), trace); err == nil {
		t.Fatal("missed corruption in the final Ethernet padding byte")
	}
}

func FuzzEthernet(f *testing.F) {
	f.Add(uint16(65535), true, frameBytes(f, fromPeer+untagged+peerRequest))
	f.Add(uint16(65535), false, frameBytes(f, toLocal+untagged+peerReply))
	f.Add(uint16(100), true, frameBytes(f, fromPeer+"8100f0640806"+peerRequest))
	f.Add(uint16(0), false, frameBytes(f, fromPeer+"810000000806"+peerRequest))
	f.Add(uint16(4094), false, frameBytes(f, fromPeer+"81000ffe0806"+peerRequest)[:59])
	f.Add(uint16(4095), true, []byte{})
	f.Fuzz(func(t *testing.T, vlan uint16, strict bool, raw []byte) {
		raw = raw[:min(len(raw), maxPayload)]
		local, peer := host(1), host(2)
		local.VLAN, peer.VLAN = vlan, vlan
		event := oracle.Event{Kind: frameReceive, Now: 1, Key: local, MAC: mac(1), Data: raw}
		trace := Trace{TTL: 7, Capacity: 4, Strict: strict, Events: []oracle.Event{event}}
		state := oracle.State{TTL: trace.TTL, Capacity: trace.Capacity, Strict: strict}
		if vlan <= 4094 || vlan == 65535 {
			state.Trusted = map[oracle.Key]uint64{peer: mac(2)}
			trace.Trusted = []Binding{{peer, mac(2)}}
		}
		next, action := oracle.Step(state, event)
		body, header := 14, untagged
		if vlan != 65535 {
			body, header = 18, fmt.Sprintf("8100%04x0806", vlan)
		}
		if next.Now != 1 || action.MAC != 0 {
			t.Fatalf("unexpected clock %d or action MAC %x", next.Now, action.MAC)
		}
		switch action.Kind {
		case 3, 4:
			if len(next.Cache) != 0 || len(action.Data) != 0 {
				t.Fatal("rejection or conflict learned a binding or emitted data")
			}
		case 0, 6:
			if len(raw) < 60 || len(raw) > body+1500 || len(next.Cache) != 1 {
				t.Fatal("accepted an invalid frame length or learned an unexpected number of entries")
			}
			var want []byte
			if action.Kind == 6 {
				want = frameBytes(t, toPeer+header+localReply)
				copy(want[:6], raw[6:12])
				copy(want[body+18:body+24], raw[6:12])
				copy(want[body+24:body+28], raw[body+14:body+18])
			}
			if !bytes.Equal(action.Data, want) {
				t.Fatalf("outgoing frame %x, want %x", action.Data, want)
			}
		default:
			t.Fatalf("unexpected receive action %d", action.Kind)
		}
		if len(raw) >= 60 && len(raw) <= body+1500 {
			changed := event
			changed.Data = bytes.Clone(raw)
			for i := body + 28; i < len(raw); i++ {
				changed.Data[i] ^= 0xff
			}
			other, a := oracle.Step(state, changed)
			if !maps.Equal(other.Cache, next.Cache) || a.Kind != action.Kind || !bytes.Equal(a.Data, action.Data) {
				t.Fatal("changing only padding affected the receive result")
			}
			trace.Events = append(trace.Events, changed)
		}
		replayIfConfigured(t, trace)
	})
}
