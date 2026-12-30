// Package oracle is a reference model for Ethernet/IPv4 ARP payloads and cache events.
package oracle

import (
	"encoding/binary"
	"errors"
)

const (
	arpRequest = 1
	arpReply   = 2
)

var errPacket = errors.New("invalid Ethernet/IPv4 ARP payload")

// Packet stores addresses as numbers with the first octet in the most significant position.
type Packet struct {
	Op  uint8
	SHA uint64
	SPA uint32
	THA uint64
	TPA uint32
}

func putMAC(dst []byte, mac uint64) {
	binary.BigEndian.PutUint16(dst[:2], uint16(mac>>32))
	binary.BigEndian.PutUint32(dst[2:], uint32(mac))
}

func readMAC(src []byte) uint64 {
	return uint64(binary.BigEndian.Uint16(src[:2]))<<32 | uint64(binary.BigEndian.Uint32(src[2:]))
}

// Encode checks the wire representation. Address policy is applied by Step.
func Encode(p Packet) ([28]byte, error) {
	if (p.Op != arpRequest && p.Op != arpReply) || p.SHA >= 1<<48 || p.THA >= 1<<48 {
		return [28]byte{}, errPacket
	}
	b := [28]byte{0, 1, 8, 0, 6, 4, 0, p.Op}
	putMAC(b[8:14], p.SHA)
	binary.BigEndian.PutUint32(b[14:18], p.SPA)
	putMAC(b[18:24], p.THA)
	binary.BigEndian.PutUint32(b[24:28], p.TPA)
	return b, nil
}

// Decode accepts exactly one 28-byte payload without an Ethernet header or padding.
func Decode(b []byte) (Packet, error) {
	if len(b) != 28 || [7]byte(b) != [7]byte{0, 1, 8, 0, 6, 4, 0} || (b[7] != arpRequest && b[7] != arpReply) {
		return Packet{}, errPacket
	}
	return Packet{
		Op:  b[7],
		SHA: readMAC(b[8:14]),
		SPA: binary.BigEndian.Uint32(b[14:18]),
		THA: readMAC(b[18:24]),
		TPA: binary.BigEndian.Uint32(b[24:28]),
	}, nil
}
