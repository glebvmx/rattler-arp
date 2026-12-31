package oracle

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// Profile is selected by the caller, independently of the incoming bytes.
// Apart from the Ethernet and IPv4 widths, addresses are opaque to this codec.
type Profile struct {
	Hardware, Protocol uint16
	HLen, PLen         uint8
}

type Addresses struct {
	Op                 uint8
	SHA, SPA, THA, TPA []byte
}

var errProfile = errors.New("invalid ARP profile or payload")

func (p Profile) valid() bool {
	return p.Hardware != 0 && p.Protocol != 0 && p.HLen != 0 && p.PLen != 0 &&
		(p.Hardware != 1 || p.HLen == 6) && (p.Protocol != 0x0800 || p.PLen == 4)
}

// EncodeProfile accepts exactly two pairs of addresses of the configured widths.
func EncodeProfile(p Profile, a Addresses) ([]byte, error) {
	h, n := int(p.HLen), int(p.PLen)
	if !p.valid() || (a.Op != arpRequest && a.Op != arpReply) ||
		len(a.SHA) != h || len(a.SPA) != n || len(a.THA) != h || len(a.TPA) != n {
		return nil, errProfile
	}
	b := make([]byte, 0, 8+2*(h+n))
	b = binary.BigEndian.AppendUint16(b, p.Hardware)
	b = binary.BigEndian.AppendUint16(b, p.Protocol)
	b = append(b, p.HLen, p.PLen)
	b = binary.BigEndian.AppendUint16(b, uint16(a.Op))
	b = append(b, a.SHA...)
	b = append(b, a.SPA...)
	b = append(b, a.THA...)
	return append(b, a.TPA...), nil
}

// DecodeProfile requires a single unpadded payload matching the selected profile.
// Each returned address is independent of the input buffer.
func DecodeProfile(p Profile, b []byte) (Addresses, error) {
	h, n := int(p.HLen), int(p.PLen)
	if !p.valid() || len(b) != 8+2*(h+n) {
		return Addresses{}, errProfile
	}
	header := Profile{binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:]), b[4], b[5]}
	op := binary.BigEndian.Uint16(b[6:])
	if header != p || (op != arpRequest && op != arpReply) {
		return Addresses{}, errProfile
	}
	sender, target := b[8:8+h+n], b[8+h+n:]
	return Addresses{
		Op:  uint8(op),
		SHA: bytes.Clone(sender[:h]),
		SPA: bytes.Clone(sender[h:]),
		THA: bytes.Clone(target[:h]),
		TPA: bytes.Clone(target[h:]),
	}, nil
}

// Admissible checks the hardware reservations and EtherType range.
// A true result does not establish an assignment or permission to send.
func (p Profile) Admissible() bool {
	return p.valid() && p.Hardware != 0xffff && p.Protocol >= 0x0600
}
