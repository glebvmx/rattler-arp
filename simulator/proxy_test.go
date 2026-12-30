package simulator

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

// One explicit routing decision per event. There is no implicit default rule.
type proxyContext struct {
	VRF  uint32
	Rule oracle.ProxyRule
}

func proxyRoute(target oracle.Key) proxyContext {
	return proxyContext{VRF: 42, Rule: oracle.ProxyRule{
		Enabled: true, VRF: 42, Target: target, Egress: 2, Prefix: 24, Unicast: true,
	}}
}

type proxySnapshot struct {
	Now    uint64
	Action oracle.Action
	Cache  []resolverRow
}

// A nil routing sequence selects the ordinary requester's Ethernet worker.
// Retain checked output bytes for the two peers, stream the larger corpora.
func replayProxy(t *testing.T, worker string, tr Trace, routes []proxyContext, kinds ...uint8) []proxySnapshot {
	t.Helper()
	if err := tr.validate(); err != nil {
		t.Fatal(err)
	}
	if kinds != nil && len(kinds) != len(tr.Events) {
		t.Fatal("missing proxy action expectations")
	}
	le := binary.LittleEndian
	var args []string
	input := tr.wire()
	if routes != nil {
		if len(routes) != len(tr.Events) {
			t.Fatal("expected one routing decision per event")
		}
		args = []string{"--proxy"}
		offset := 17 + 18*len(tr.Trusted)
		wire := input
		input = wire[:offset:offset]
		for i, route := range routes {
			var err error
			input, err = binary.Append(input, le, route)
			if err != nil {
				t.Fatal(err)
			}
			end := offset + 31 + len(tr.Events[i].Data)
			input = append(input, wire[offset:end]...)
			offset = end
		}
	}
	state := oracle.State{TTL: tr.TTL, Capacity: tr.Capacity, Strict: tr.Strict, Trusted: make(map[oracle.Key]uint64)}
	for _, b := range tr.Trusted {
		state.Trusted[b.Key] = b.MAC
	}
	var actual []proxySnapshot
	err := runWorker(t.Context(), worker, args, input, func(out io.Reader) error {
		r := bufio.NewReader(out)
		seen := make(map[oracle.Key]bool)
		for i, e := range tr.Events {
			var want oracle.Action
			if routes == nil {
				state, want = oracle.Step(state, e)
			} else {
				state, want = oracle.ProxyStep(state, routes[i].VRF, routes[i].Rule, e)
			}
			var report bytes.Buffer
			var row io.Reader = r
			if kinds != nil {
				row = io.TeeReader(r, &report)
			}
			if err := compareStep(row, state, want, seen); err != nil {
				return fmt.Errorf("event %d (kind=%d now=%d key=%+v length=%d): %w", i+1, e.Kind, e.Now, e.Key, len(e.Data), err)
			}
			if kinds == nil {
				continue
			}
			// compareStep validated all fields including counts and lengths.
			header := report.Next(21)
			if header[8] != kinds[i] {
				return fmt.Errorf("event %d got action %d, want %d", i+1, header[8], kinds[i])
			}
			got := proxySnapshot{Now: le.Uint64(header)}
			got.Action = oracle.Action{Kind: header[8], MAC: le.Uint64(header[9:17])}
			if n := le.Uint32(header[17:]); n != 0 {
				got.Action.Data = bytes.Clone(report.Next(int(n)))
			}
			got.Cache = make([]resolverRow, le.Uint32(report.Next(4)))
			if err := binary.Read(&report, le, got.Cache); err != nil {
				return err
			}
			actual = append(actual, got)
		}
		if _, err := r.ReadByte(); err != io.EOF {
			return fmt.Errorf("expected proxy EOF, got %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if kinds != nil {
		record, err := json.Marshal(struct {
			Case   string
			Trace  Trace
			Routes []proxyContext
			Actual []proxySnapshot
		}{t.Name(), tr, routes, actual})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("proxy-evidence %s", record)
	}
	return actual
}

func TestProxyPeers(t *testing.T) {
	worker := workerPath(t)
	for _, vlan := range []uint16{65535, 100} {
		t.Run(fmt.Sprintf("vlan=%d", vlan), func(t *testing.T) {
			client, router := host(1), host(2)
			client.VLAN, router.VLAN = vlan, vlan
			remote := oracle.Key{Interface: client.Interface, VLAN: vlan, IP: 0xc633642a} // 198.51.100.42
			tr := Trace{TTL: 7, Capacity: 1, Strict: true, Trusted: []Binding{{remote, mac(2)}}}
			for _, now := range []uint64{1, 1001, 2001} {
				tr.Events = append(tr.Events,
					oracle.Event{Kind: frameRequest, Now: now, Key: client, MAC: mac(1), Data: binary.BigEndian.AppendUint32(nil, remote.IP)},
					oracle.Event{Kind: lookup, Now: now + 1, Key: remote})
			}
			requests := replayProxy(t, worker, tr, nil, 5, 2, 5, 2, 5, 2)

			server := Trace{TTL: 7, Capacity: 1, Strict: true, Trusted: []Binding{{client, mac(1)}}}
			good := proxyRoute(remote)
			routes := []proxyContext{good, good, good}
			routes[0].Rule.Enabled = false
			routes[1].Rule.VRF++
			for i := range routes {
				req := requests[2*i]
				server.Events = append(server.Events, oracle.Event{
					Kind: frameReceive, Now: req.Now + 1, Key: router, MAC: mac(2), Data: req.Action.Data,
				})
			}
			replies := replayProxy(t, worker, server, routes, 3, 3, 6)
			for i, reply := range replies {
				if len(reply.Cache) != 0 || (i < 2 && len(reply.Action.Data) != 0) {
					t.Fatalf("proxy learned a sender or transmitted without permission at event %d", i+1)
				}
			}
			header := untagged
			if vlan == 100 {
				header = vlan100
			}
			reply := replies[2].Action.Data
			if !bytes.Equal(reply, frameBytes(t, toLocal+header+"0001080006040002020000000002c633642a020000000001c0000201")) {
				t.Fatalf("unexpected proxy reply %x", reply)
			}
			tr.Events = append(tr.Events,
				oracle.Event{Kind: frameReceive, Now: 2003, Key: client, MAC: mac(1), Data: reply},
				oracle.Event{Kind: lookup, Now: 2009, Key: remote},
				oracle.Event{Kind: lookup, Now: 2010, Key: remote})
			done := replayProxy(t, worker, tr, nil, 5, 2, 5, 2, 5, 2, 0, 1, 2)
			for i := range routes {
				if !bytes.Equal(done[2*i].Action.Data, requests[2*i].Action.Data) {
					t.Fatalf("request %d changed on replay", i+1)
				}
			}
			if done[7].Action.MAC != mac(2) || len(done[7].Cache) != 1 || done[7].Cache[0].Key != remote {
				t.Fatal("requester did not resolve the remote IP to the router MAC")
			}
		})
	}
}

func TestProxyDifferential(t *testing.T) {
	worker := workerPath(t)
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict=%t", strict), func(t *testing.T) {
			r := rand.New(rand.NewPCG(826, 1027))
			tr := Trace{TTL: 7, Capacity: 1, Strict: strict}
			var routes []proxyContext
			for _, vlan := range []uint16{65535, 0, 100, 4094} {
				sender := host(2)
				sender.VLAN = vlan
				tr.Trusted = append(tr.Trusted, Binding{sender, mac(2)})
			}
			for i := range 5000 {
				sender := tr.Trusted[r.IntN(len(tr.Trusted))].Key
				router, remote := host(3), host(1)
				router.VLAN, remote.VLAN = sender.VLAN, sender.VLAN
				route := proxyRoute(remote)
				e := oracle.Event{Kind: frameReceive, Now: uint64(i + 1), Key: router, MAC: mac(3)}
				p := arpPacket(1, 2, 1)
				mode := r.IntN(40)
				if i < 40 {
					mode = i
				} else if i < 56 {
					mode, e.Kind = 40, uint8(i-40)
				}
				switch mode {
				case 0:
					route.Rule.Enabled = false
				case 1:
					route.Rule.VRF++
				case 2:
					route.Rule.Target.Interface++
				case 3:
					route.Rule.Target.VLAN ^= 1
				case 4:
					route.Rule.Target.IP++
				case 5:
					route.Rule.Egress = 0
				case 6:
					route.Rule.Egress = router.Interface
				case 7:
					route.Rule.Prefix = 0
				case 8:
					route.Rule.Prefix = 33
				case 9:
					route.Rule.Unicast = false
				case 10:
					e.Key.Interface, route.Rule.Target.Interface = 0, 0
				case 11:
					e.Key.VLAN = 4095
				case 12:
					e.Key.IP = p.TPA
				case 13:
					e.Key.IP = p.SPA
				case 14:
					e.Now = 0
				case 15:
					e.Kind = uint8(r.IntN(16))
				case 16:
					e.MAC = p.SHA
				case 17:
					e.MAC = 1 << 40
				case 18:
					p.SPA = 0
				case 19:
					p.SPA = p.TPA
				case 20:
					p.TPA, route.Rule.Target.IP = 0xe0000000, 0xe0000000
				case 21:
					p.SPA = host(4).IP // Unknown sender.
				case 22:
					p.SHA = mac(4) // Known IP, different MAC.
				case 23:
					p.Op, p.THA = 2, e.MAC
				case 24:
					p.THA = mac(4) // Request THA is opaque.
				case 25:
					route.VRF, route.Rule.VRF = 0, 0
				case 26:
					route.Rule.Prefix = 1
				case 27:
					route.Rule.Prefix = 32
				case 32:
					e.Key.VLAN, route.Rule.Target.VLAN = 101, 101 // Frame VID differs.
				case 33:
					e.Key.Interface, route.Rule.Target.Interface = 3, 3 // Trusted only on interface 1.
				case 34:
					p.SPA = 0xe0000000
				case 35:
					p.TPA, route.Rule.Target.IP = 0, 0
				}
				data, err := oracle.EncodeFrame(p, sender.VLAN)
				if err != nil {
					t.Fatal(err)
				}
				switch mode {
				case 28:
					data = data[:r.IntN(60)]
				case 29:
					data[r.IntN(len(data))] ^= 1 << r.IntN(8)
				case 30:
					data[11] ^= 1 // Source disagrees with SHA.
				case 31:
					data = append(data, make([]byte, 1519-len(data))...)
				}
				e.Data = data
				tr.Events = append(tr.Events, e)
				routes = append(routes, route)
			}
			replayProxy(t, worker, tr, routes)
			t.Logf("checked %d events", len(tr.Events))
		})
	}
}

func FuzzProxyWorker(f *testing.F) {
	worker := workerPath(f)
	f.Add(incomingFrame(1, 2, 65535), uint16(65535), true, uint32(42), uint32(2), uint8(32), true)
	f.Add(incomingFrame(1, 2, 100), uint16(100), false, uint32(42), uint32(2), uint8(1), true)
	f.Add(incomingFrame(1, 4, 0), uint16(0), true, uint32(42), uint32(2), uint8(24), true)
	f.Add([]byte{}, uint16(4095), false, uint32(0), uint32(1), uint8(0), false)
	f.Fuzz(func(t *testing.T, raw []byte, vlan uint16, strict bool, vrf, egress uint32, prefix uint8, unicast bool) {
		router, remote, sender := host(3), host(1), host(2)
		router.VLAN, remote.VLAN, sender.VLAN = vlan, vlan, vlan
		route := proxyRoute(remote)
		route.VRF, route.Rule.Egress, route.Rule.Prefix, route.Rule.Unicast = vrf, egress, prefix, unicast
		tr := Trace{TTL: 7, Capacity: 1, Strict: strict, Events: []oracle.Event{
			{Kind: frameReceive, Now: 1, Key: router, MAC: mac(3), Data: raw[:min(len(raw), maxPayload)]},
		}}
		if vlan < 4095 || vlan == 65535 {
			tr.Trusted = []Binding{{sender, mac(2)}}
		}
		replayProxy(t, worker, tr, []proxyContext{route})
	})
}
