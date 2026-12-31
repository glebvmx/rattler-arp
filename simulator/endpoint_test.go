package simulator

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

func TestEndpoint(t *testing.T) {
	w := workerPath(t)
	a, b := acdNode(1, 100), acdNode(2, 100)
	frame := func(p oracle.Packet) []byte {
		t.Helper()
		f, err := oracle.EncodeFrame(p, 100)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	run := func(name string, q oracle.ACD, tr Trace, requests [][]byte, kinds ...uint8) []acdSnapshot {
		t.Helper()
		tr.Events = acdStartup(q)[:5]
		for i, f := range requests {
			tr.Events = append(tr.Events, acdFrame(q, 4001+uint64(i), f))
		}
		return replayDetector(t, w, name, q, tr, true, append([]uint8{0, 5, 5, 5, 7}, kinds...)...)[5:]
	}
	probe := frame(oracle.Packet{Op: 1, SHA: b.MAC, TPA: a.Key.IP})
	req := incomingFrame(1, 2, 100)
	peer := host(2)
	peer.VLAN = 100
	strict := Trace{TTL: 100, Capacity: 1, Strict: true}
	got := run("strict", a, strict, [][]byte{probe, req}, 6, 3)
	if len(got[0].Cache) != 0 || len(got[1].Cache) != 0 || !bytes.Equal(got[0].Action.Data, frame(oracle.Packet{Op: 2, SHA: a.MAC, SPA: a.Key.IP, THA: b.MAC})) {
		t.Fatal("probe polluted strict state or reply")
	}
	strict.Trusted = []Binding{{Key: peer, MAC: b.MAC}}
	strict.TTL = 0
	got = run("ttl", a, strict, [][]byte{req, incomingFrame(1, 3, 100)}, 6, 3)
	if len(got[0].Cache) != 0 {
		t.Fatal("zero TTL learned")
	}
	got = run("zero-capacity", a, Trace{TTL: 100}, [][]byte{req}, 6)
	if len(got[0].Cache) != 0 {
		t.Fatal("zero capacity learned")
	}
	got = run("full", a, Trace{TTL: 100, Capacity: 1}, [][]byte{req, incomingFrame(1, 3, 100)}, 6, 6)
	if len(got[1].Cache) != 1 || got[1].Cache[0].Key != peer || got[1].Cache[0] != got[0].Cache[0] {
		t.Fatal("reply evicted live sender")
	}
	bad := bytes.Clone(req)
	bad[6] ^= 2
	wrong := bytes.Clone(req)
	wrong[15]++
	multicast := bytes.Clone(req)
	multicast[6] |= 1
	multicast[26] |= 1
	got = run("rejection", a, Trace{TTL: 100}, [][]byte{bad, wrong, multicast, probe[:59], req}, 3, 3, 3, 3, 6)
	if len(got[4].Cache) != 0 {
		t.Fatal("rejection changed table")
	}
	a.Key.IP, b.Key.IP = 0xa9fe0101, 0xa9fe0102
	query := frame(oracle.Packet{Op: 1, SHA: b.MAC, SPA: b.Key.IP, TPA: a.Key.IP})
	normal := Trace{TTL: 100, Capacity: 1}
	response := run("link-local-reply", a, normal, [][]byte{query}, 6)[0].Action.Data
	if !bytes.Equal(response[:6], bytes.Repeat([]byte{255}, 6)) || !bytes.Equal(response[36:42], query[6:12]) {
		t.Fatal("broadcast destination or THA")
	}
	other := bytes.Clone(response)
	other[41]++
	got = run("link-local-receive", b, normal, [][]byte{other, response}, 3, 0)
	if len(got[1].Cache) != 1 || got[1].Cache[0].Key.IP != a.Key.IP {
		t.Fatal("no learned peer")
	}
}

// Exercise the original detector entry point independently of --endpoint.
func TestDefaultEndpoint(t *testing.T) {
	q := acdNode(1, 100)
	ll := q
	ll.Key.IP = 0xa9fe0101
	request, err := oracle.EncodeFrame(oracle.Packet{Op: 1, SHA: mac(2), SPA: host(2).IP, TPA: ll.Key.IP}, 100)
	if err != nil {
		t.Fatal(err)
	}
	events := append(acdStartup(ll)[:5], acdFrame(ll, 4001, request))
	reply := replayACD(t, workerPath(t), "", ll, Trace{TTL: 1, Capacity: 1, Events: events}, 0, 5, 5, 5, 7, 6)[5].Action
	if !bytes.Equal(reply.Data[:6], bytes.Repeat([]byte{255}, 6)) || !bytes.Equal(reply.Data[36:42], request[6:12]) {
		t.Fatal(reply)
	}
	for _, tr := range []Trace{{TTL: 100}, {Capacity: 1}, {TTL: 100, Capacity: 1}} {
		tr.Events = append(acdStartup(q)[:5], acdFrame(q, 4001, incomingFrame(1, 2, 100)))
		kinds := []uint8{0, 5, 5, 5, 7}
		if tr.TTL > 0 && tr.Capacity > 0 {
			tr.Events = append(tr.Events, acdFrame(q, 4002, incomingFrame(1, 3, 100)))
			kinds = append(kinds, 6)
		}
		replayACD(t, workerPath(t), "", q, tr, append(kinds, 6)...)
	}
}

func TestProfileAdmission(t *testing.T) {
	var wire, want []byte
	for _, tc := range []struct {
		h, p  uint16
		valid bool
	}{{0, 2048, false}, {65535, 2048, false}, {1, 1535, false}, {1, 1536, true}, {1, 2048, true}, {36, 0x88b5, true}, {256, 0x88b6, true}} {
		profile := oracle.Profile{Hardware: tc.h, Protocol: tc.p, HLen: 6, PLen: 4}
		if profile.Admissible() != tc.valid {
			t.Fatal(tc)
		}
		input := profileRecord(profile, 1)
		wire = binary.LittleEndian.AppendUint16(wire, tc.h)
		wire = binary.LittleEndian.AppendUint16(wire, tc.p)
		wire = append(wire, 6, 4)
		wire = binary.LittleEndian.AppendUint32(wire, uint32(len(input.Payload)))
		wire = append(wire, input.Payload...)
		if !tc.valid {
			want = append(want, 0)
			continue
		}
		want = append(want, 1, 1)
		b := input.Payload[8:]
		for _, n := range []int{6, 4, 6, 4} {
			want = append(want, byte(n), 0)
			want = append(want, b[:n]...)
			b = b[n:]
		}
		want = append(want, input.Payload...)
	}
	err := runWorker(t.Context(), workerPath(t), []string{"--admissible"}, wire, func(r io.Reader) error {
		got, err := io.ReadAll(io.LimitReader(r, int64(len(want)+1)))
		if err != nil || !bytes.Equal(got, want) {
			return fmt.Errorf("profile admission mismatch: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Address selection is a host policy. The frame rule spans the entire /16.
func TestEndpointBoundaries(t *testing.T) {
	w := workerPath(t)
	for _, vid := range []uint16{65535, 0, 4094} {
		for _, ip := range []uint32{0xa9fdffff, 0xa9fe0000, 0xa9feffff, 0xa9ff0000} {
			q := acdNode(1, vid)
			q.Key.IP = ip
			query, err := oracle.EncodeFrame(oracle.Packet{Op: 1, SHA: mac(2), SPA: host(2).IP, TPA: ip}, vid)
			if err != nil {
				t.Fatal(err)
			}
			tr := Trace{TTL: 1, Capacity: 1, Events: append(acdStartup(q)[:5], acdFrame(q, 4001, query))}
			reply := replayDetector(t, w, "", q, tr, true, 0, 5, 5, 5, 7, 6)[5].Action
			if reply.Kind != 6 || bytes.Equal(reply.Data[:6], bytes.Repeat([]byte{255}, 6)) != (ip >= 0xa9fe0000 && ip <= 0xa9feffff) {
				t.Fatal(vid, ip, reply)
			}
		}
	}
}
