package host

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/netip"

	"github.com/glebvmx/rattler-arp/oracle"
)

var ErrInvalid = errors.New("host: invalid input or stale event")

// Datagram retains link provenance for ICMP suppression. TOS travels in
// the original IPv4 header, including its three precedence bits.
type Datagram struct {
	IP        []byte
	Broadcast bool
	Multicast bool
}

func checksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) > 0 {
		sum += uint32(b[0]) << 8
	}
	for sum > 65535 {
		sum = sum>>16 + sum&65535
	}
	return ^uint16(sum)
}

func validPacket(b []byte) bool {
	if len(b) < 20 || len(b) > 1500 || b[0]>>4 != 4 || int(binary.BigEndian.Uint16(b[2:])) != len(b) {
		return false
	}
	n := 4 * int(b[0]&15)
	return n >= 20 && n <= len(b) && checksum(b[:n]) == 0
}

// StripFCS is only for captures known to include the Ethernet CRC. The
// returned view aliases the caller's bytes. Other captures bypass this step.
func StripFCS(frame []byte) ([]byte, error) {
	if len(frame) < 64 || len(frame) > 1522 {
		return nil, ErrInvalid
	}
	n := len(frame) - 4
	if crc32.ChecksumIEEE(frame[:n]) != binary.LittleEndian.Uint32(frame[n:]) {
		return nil, ErrInvalid
	}
	return frame[:n], nil
}

// ReceiveIPv4 extracts a datagram at the FCS-stripped Ethernet boundary.
// The caller supplies frames selected by the local interface's receive filter.
func ReceiveIPv4(frame []byte, vlan uint16) (Datagram, error) {
	if len(frame) < 60 {
		return Datagram{}, ErrInvalid
	}
	off := 14
	if vlan != 65535 {
		if vlan > 4094 || binary.BigEndian.Uint16(frame[12:]) != 0x8100 || binary.BigEndian.Uint16(frame[14:])&4095 != vlan {
			return Datagram{}, ErrInvalid
		}
		off = 18
	}
	if len(frame) > off+1500 || binary.BigEndian.Uint16(frame[off-2:]) != 0x0800 {
		return Datagram{}, ErrInvalid
	}
	n := int(binary.BigEndian.Uint16(frame[off+2:]))
	if n > len(frame)-off || !validPacket(frame[off:off+n]) {
		return Datagram{}, ErrInvalid
	}
	bc := bytes.Equal(frame[:6], []byte{255, 255, 255, 255, 255, 255})
	return Datagram{IP: bytes.Clone(frame[off : off+n]), Broadcast: bc, Multicast: !bc && frame[0]&1 != 0}, nil
}

// Neighbor retains only the newest datagram for one directly connected
// destination. Keep the same object across polls, hits and idle periods.
type Neighbor struct {
	slot    oracle.Slot
	local   uint32
	mac     uint64
	pending Datagram
	ingress netip.Prefix
}

// NewNeighbor uses a zero ingress prefix for originated traffic. For a
// forwarding router supply the actual source link prefix for ICMP checks.
func NewNeighbor(peer oracle.Key, local uint32, mac uint64, subnet, ingress netip.Prefix) (*Neighbor, error) {
	if peer.Interface == 0 || (peer.VLAN > 4094 && peer.VLAN != 65535) || mac == 0 || mac >= 1<<48 || mac&(1<<40) != 0 ||
		local == peer.IP || !Permit(local, subnet, OnLink) || !Permit(peer.IP, subnet, OnLink) ||
		(ingress.IsValid() && (!ingress.Addr().Is4() || ingress.Bits() == 0 || !Permit(peer.IP, subnet, Internal))) {
		return nil, ErrInvalid
	}
	return &Neighbor{slot: oracle.Slot{Key: peer}, local: local, mac: mac, ingress: ingress}, nil
}

type Delivery struct {
	oracle.Resolution
	Packet Datagram // only on a hit
	ICMP   []byte   // host unreachable payload for the original source, if eligible
}

// Resolve submits a new positive ticket or polls with zero and no packet.
// Serialize with receives on the same state. Failure leaves the slot intact.
func (n *Neighbor) Resolve(s oracle.State, now, ticket uint64, d Datagram) (oracle.State, Delivery, error) {
	if now == ^uint64(0) || (ticket == 0 && (d.IP != nil || d.Broadcast || d.Multicast)) {
		return s, Delivery{}, ErrInvalid
	}
	if ticket != 0 {
		if !validPacket(d.IP) || binary.BigEndian.Uint32(d.IP[16:]) != n.slot.Key.IP {
			return s, Delivery{}, ErrInvalid
		}
		src := binary.BigEndian.Uint32(d.IP[12:])
		if n.ingress.IsValid() {
			if !Permit(src, n.ingress, Internal) || d.Broadcast || d.Multicast {
				return s, Delivery{}, ErrInvalid
			}
		} else if src != n.local {
			return s, Delivery{}, ErrInvalid
		}
	}
	next, r := oracle.Resolve(s, n.slot, n.event(now, ticket))
	if r.Action.Kind == 3 {
		return s, Delivery{}, ErrInvalid
	}
	if ticket != 0 {
		d.IP = bytes.Clone(d.IP)
		n.pending = d
	}
	n.slot = r.Slot
	out := Delivery{Resolution: r}
	if r.Completed != 0 {
		if r.Action.Kind == 1 {
			out.Packet = n.pending
		} else if n.ingress.IsValid() {
			out.ICMP = unreachable(n.pending.IP)
		}
		n.pending = Datagram{}
	}
	return next, out, nil
}

// Only report after resolution failed. Suppress noninitial fragments and
// ICMP errors. Quote the complete IP header plus up to eight payload bytes.
func unreachable(p []byte) []byte {
	if binary.BigEndian.Uint16(p[6:])&0x1fff != 0 {
		return nil
	}
	h := int(p[0]&15) * 4
	if p[9] == 1 {
		if len(p) <= h {
			return nil
		}
		switch p[h] {
		case 0, 8, 13, 14, 15, 16, 17, 18:
		default:
			return nil
		}
	}
	b := append([]byte{3, 1, 0, 0, 0, 0, 0, 0}, p[:min(len(p), h+8)]...)
	binary.BigEndian.PutUint16(b[2:], checksum(b))
	return b
}

func (n *Neighbor) event(now, ticket uint64) oracle.Event {
	data := binary.BigEndian.AppendUint32(nil, n.local)
	data = binary.BigEndian.AppendUint64(data, ticket)
	return oracle.Event{Kind: 10, Key: n.slot.Key, MAC: n.mac, Now: now, Data: data}
}
