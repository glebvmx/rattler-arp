package host

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

const local = 0x0a000001
const remote = 0x0a000002
const mac = 0x020000000001

var peer = oracle.Key{Interface: 1, VLAN: 100, IP: remote}
var network = netip.MustParsePrefix("10.0.0.0/24")

func packet(src uint32, protocol, marker byte) Datagram {
	b := make([]byte, 28)
	copy(b, []byte{0x45, 0xb8, 0, 28, 0, 0, 0, 0, 64, protocol})
	binary.BigEndian.PutUint32(b[12:], src)
	binary.BigEndian.PutUint32(b[16:], remote)
	binary.BigEndian.PutUint16(b[10:], checksum(b[:20]))
	b[20] = marker
	return Datagram{IP: b}
}

func TestPacketQueue(t *testing.T) {
	q, err := NewNeighbor(peer, local, mac, network, netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	s := oracle.State{Capacity: 1, TTL: 40}
	s, r, err := q.Resolve(s, 0, 1, packet(local, 17, 1))
	if err != nil || r.Action.Kind != 5 || r.Completed != 0 || r.ICMP != nil {
		t.Fatal(r, err)
	}
	d := packet(local, 17, 2)
	s, r, err = q.Resolve(s, 5, 2, d)
	if err != nil || r.Replaced != 1 || r.Packet.IP != nil || r.Completed != 0 {
		t.Fatal(r, err)
	}
	d.IP[20] = 9
	if _, _, err = q.Resolve(s, 6, 2, d); err == nil {
		t.Fatal("duplicate ticket")
	}
	if _, _, err = q.Resolve(s, 4, 3, d); err == nil {
		t.Fatal("stale event")
	}
	frame, err := oracle.EncodeFrame(oracle.Packet{Op: 2, SHA: mac + 1, SPA: remote, THA: mac, TPA: local}, 100)
	if err != nil {
		t.Fatal(err)
	}
	s, _ = oracle.Step(s, oracle.Event{Kind: 7, Key: oracle.Key{Interface: 1, VLAN: 100, IP: local}, MAC: mac, Now: 6, Data: frame})
	s, r, err = q.Resolve(s, 6, 0, Datagram{})
	if err != nil || r.Completed != 2 || r.Action.MAC != mac+1 || !bytes.Equal(r.Packet.IP, packet(local, 17, 2).IP) {
		t.Fatal(r, err)
	}
	_, r, err = q.Resolve(s, 7, 0, Datagram{})
	if err != nil || r.Completed != 0 || r.Packet.IP != nil {
		t.Fatal(r, err)
	}
}

func TestLinkIndications(t *testing.T) {
	for _, vlan := range []uint16{65535, 0, 100, 4094} {
		f := make([]byte, 60)
		off := 14
		if vlan != 65535 {
			off = 18
			f[12] = 0x81
			binary.BigEndian.PutUint16(f[14:], vlan|0xf000)
		}
		f[off-2] = 8
		copy(f[off:], packet(local, 17, 2).IP)
		for _, bc := range []bool{false, true} {
			if bc {
				copy(f, bytes.Repeat([]byte{255}, 6))
			}
			got, err := ReceiveIPv4(f, vlan)
			if err != nil || got.Broadcast != bc || got.IP[1] != 0xb8 || len(got.IP) != 28 {
				t.Fatal(got, err)
			}
		}
		f[off+10] ^= 1
		if _, err := ReceiveIPv4(f, vlan); err == nil {
			t.Fatal("checksum")
		}
		if _, err := ReceiveIPv4(f[:59], vlan); err == nil {
			t.Fatal("short frame")
		}
	}
}

func TestRouterTimeout(t *testing.T) {
	for _, tc := range []struct {
		proto, typ     byte
		fragment, want bool
	}{{17, 0, false, true}, {1, 3, false, false}, {1, 8, false, true}, {17, 0, true, false}} {
		q, err := NewNeighbor(peer, local, mac, network, netip.MustParsePrefix("10.1.0.0/24"))
		if err != nil {
			t.Fatal(err)
		}
		d := packet(0x0a010002, tc.proto, tc.typ)
		if tc.fragment {
			d.IP[7] = 1
			d.IP[10], d.IP[11] = 0, 0
			binary.BigEndian.PutUint16(d.IP[10:], checksum(d.IP[:20]))
		}
		s := oracle.State{}
		if _, _, err := q.Resolve(s, 0, 1, Datagram{IP: d.IP, Broadcast: true}); err == nil {
			t.Fatal("broadcast forwarded")
		}
		for _, now := range []uint64{0, 999, 1000, 2000, 2999, 3000, 3001} {
			var r Delivery
			ticket := uint64(0)
			var send Datagram
			if now == 0 {
				ticket, send = 1, d
			}
			s, r, err = q.Resolve(s, now, ticket, send)
			if err != nil || (r.Completed == 1) != (now == 3000) || (r.ICMP != nil) != (tc.want && now == 3000) {
				t.Fatal(now, r, err)
			}
			if r.ICMP != nil && (r.ICMP[0] != 3 || r.ICMP[1] != 1 || checksum(r.ICMP) != 0 || !bytes.Equal(r.ICMP[8:], d.IP)) {
				t.Fatal("wrong ICMP quote")
			}
		}
	}
}

func TestMulticastIngress(t *testing.T) {
	q, err := NewNeighbor(peer, local, mac, network, netip.MustParsePrefix("10.1.0.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 60)
	copy(frame, []byte{1, 0, 94, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0})
	copy(frame[14:], packet(0x0a010002, 17, 0).IP)
	d, err := ReceiveIPv4(frame, 65535)
	if err != nil || d.Broadcast || !d.Multicast {
		t.Fatal("multicast indication", err)
	}
	s, _, err := q.Resolve(oracle.State{}, 0, 1, d)
	if err == nil || q.slot.Pending {
		t.Fatal("forwarding a multicast Ethernet frame")
	}
	_, out, err := q.Resolve(s, 3000, 0, Datagram{})
	if err != nil || out.ICMP != nil {
		t.Fatal("unexpected ICMP", out, err)
	}
}
