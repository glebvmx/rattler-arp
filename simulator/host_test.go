package simulator

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	adapter "github.com/glebvmx/rattler-arp/host"
	"github.com/glebvmx/rattler-arp/oracle"
)

// Independent bitwise reflected Ethernet CRC for a capture including FCS.
func withFCS(b []byte) []byte {
	crc := ^uint32(0)
	for _, v := range b {
		crc ^= uint32(v)
		for range 8 {
			bit := crc & 1
			crc >>= 1
			if bit != 0 {
				crc ^= 0xedb88320
			}
		}
	}
	return binary.LittleEndian.AppendUint32(bytes.Clone(b), ^crc)
}

func TestCapturedEthernet(t *testing.T) {
	for _, vid := range []uint16{65535, 0, 100, 4094} {
		limit := 1518
		if vid == 65535 {
			limit = 1514
		}
		local, peer := host(1), host(2)
		local.VLAN, peer.VLAN = vid, vid
		f := incomingFrame(1, 2, vid)
		if vid != 65535 {
			f[14] |= 0xf0
		}
		var trace Trace
		var want []frameResult
		trace.TTL, trace.Capacity = 10, 1
		for _, size := range []int{59, 60, limit, limit + 1} {
			raw := make([]byte, size)
			copy(raw, f)
			capture := withFCS(raw)
			stripped, err := adapter.StripFCS(capture)
			if size < 60 || size > 1518 {
				if err == nil {
					t.Fatal("bad capture size", size)
				}
				continue
			}
			if err != nil || !bytes.Equal(stripped, raw) {
				t.Fatal(vid, size, err)
			}
			trace.Events = append(trace.Events, oracle.Event{Key: local, MAC: mac(1), Kind: 7, Data: bytes.Clone(stripped)})
			action := oracle.Action{Kind: 3}
			if size <= limit {
				reply, err := oracle.EncodeFrame(oracle.Packet{Op: 2, SHA: mac(1), SPA: local.IP, THA: mac(2), TPA: peer.IP}, vid)
				if err != nil {
					t.Fatal(err)
				}
				action = oracle.Action{Kind: 6, Data: reply}
			}
			want = append(want, frameResult{action, learned(peer, 0)})
			for _, pos := range []int{0, 14, len(capture) - 1} {
				capture[pos] ^= 1
				if _, err := adapter.StripFCS(capture); err == nil {
					t.Fatal("accepted bad FCS", pos)
				}
				capture[pos] ^= 1
			}
		}
		checkEthernet(t, trace, want)
	}
}

func TestHostProxy(t *testing.T) {
	in := adapter.Link{VRF: 1, Interface: 1, Physical: 1, Subnet: netip.MustParsePrefix("10.0.0.0/24")}
	out := adapter.Link{VRF: 1, Interface: 2, Physical: 2, Subnet: netip.MustParsePrefix("10.0.1.0/24")}
	target := oracle.Key{Interface: 1, VLAN: 100, IP: 0x0a000102}
	local := target
	local.IP = 0x0a000001
	p := oracle.Packet{Op: 1, SHA: mac(2), SPA: 0x0a000002, TPA: target.IP}
	request, err := oracle.EncodeFrame(p, 100)
	if err != nil {
		t.Fatal(err)
	}
	event := oracle.Event{Kind: 7, Key: local, MAC: mac(1), Data: request}
	r, ok := adapter.ProxyRule(netip.MustParsePrefix("10.0.0.0/16"), in, target, event, []adapter.Route{{Link: out, Prefix: out.Subnet, Unicast: true}})
	if !ok {
		t.Fatal("valid route refused")
	}
	got := replayProxy(t, workerPath(t), Trace{Events: []oracle.Event{event, event}}, []proxyContext{{VRF: 1, Rule: r}, {VRF: 2, Rule: r}}, 6, 3)
	reply, err := oracle.DecodeFrame(got[0].Action.Data, p.SHA, 100)
	if err != nil || reply.SPA != target.IP || reply.TPA != p.SPA || reply.SHA != mac(1) {
		t.Fatal(reply, err)
	}
}

func TestHostDetector(t *testing.T) {
	q := acdNode(1, 100)
	q.Key.IP = 0x0a000002
	c, err := adapter.NewClient(q.Key.Interface, q.Key.VLAN, q.MAC)
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := c.Begin(oracle.State{}, 0, adapter.Lease{IP: q.Key.IP, Subnet: netip.MustParsePrefix("10.0.0.0/24"), Server: 0x0a000001, Expires: 30000})
	if err != nil {
		t.Fatal(err)
	}
	at, _ := c.Deadline()
	tr := Trace{Events: []oracle.Event{acdTimer(q, acdBegin, 0, uint16(at))}}
	var frames [][]byte
	for i := range 5 {
		var n adapter.Notice
		s, n, err = c.Step(s, at, nil)
		if err != nil {
			t.Fatal(err)
		}
		next, _ := c.Deadline()
		var j uint16
		if i < 2 {
			j = uint16(next - at - 1000)
		}
		tr.Events = append(tr.Events, acdTimer(q, acdPoll, at, j))
		frames = append(frames, n.Action.Data)
		at = next
	}
	got := replayACD(t, workerPath(t), "", q, tr, 0, 5, 5, 5, 7, 7)
	for i, b := range frames {
		if !bytes.Equal(got[i+1].Action.Data, b) {
			t.Fatal(i)
		}
	}
}

// Protocol families outside the Ethernet/IPv4 profile must not silently
// enter the ARP learner when their payload happens to look like a Request.
func TestProfileScope(t *testing.T) {
	tr := Trace{TTL: 20, Capacity: 1}
	var want []frameResult
	reject := func(b []byte) {
		tr.Events = append(tr.Events, oracle.Event{Key: host(1), MAC: mac(1), Kind: 7, Data: b})
		want = append(want, frameResult{oracle.Action{Kind: 3}, nil})
	}
	for _, typ := range []uint16{0x8035, 0x0800, 0x86dd, 0x88a8, 0x8847, 0x22f3, 46} {
		b := incomingFrame(1, 2, 65535)
		binary.BigEndian.PutUint16(b[12:], typ)
		reject(b)
	}
	for _, op := range []uint16{0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 65535} {
		b := incomingFrame(1, 2, 65535)
		binary.BigEndian.PutUint16(b[20:], op)
		reject(b)
	}
	for _, hw := range []uint16{0, 6, 7, 15, 16, 18, 19, 32, 65535} {
		b := incomingFrame(1, 2, 65535)
		binary.BigEndian.PutUint16(b[14:], hw)
		reject(b)
	}
	b := incomingFrame(2, 2, 65535)
	b[18] = 0 // UNARP hardware length
	reject(b)
	checkEthernet(t, tr, want)
}
