package oracle

import (
	"encoding/binary"
	"errors"
)

const (
	untagged     = 65535
	broadcastMAC = 0xffffffffffff
	arpType      = 0x0806
	vlanType     = 0x8100
)

var errFrame = errors.New("invalid Ethernet II ARP frame")

func validVLAN(vlan uint16) bool { return vlan < 4095 || vlan == untagged }

// EncodeFrame broadcasts requests and Link-Local replies. The result is
// 60 bytes with zero padding, no FCS and, for a single tag, zero PCP and DEI.
func EncodeFrame(p Packet, vlan uint16) ([]byte, error) {
	if !validVLAN(vlan) || !validMAC(p.SHA) {
		return nil, errFrame
	}
	dst := uint64(broadcastMAC)
	if p.Op == arpReply {
		if !validMAC(p.THA) {
			return nil, errFrame
		}
		if p.SPA>>16 != 0xa9fe {
			dst = p.THA
		}
	}
	payload, err := Encode(p)
	if err != nil {
		return nil, err
	}
	frame := make([]byte, 60)
	putMAC(frame[:6], dst)
	putMAC(frame[6:12], p.SHA)
	offset := 14
	if vlan != untagged {
		binary.BigEndian.PutUint16(frame[12:14], vlanType)
		binary.BigEndian.PutUint16(frame[14:16], vlan)
		offset = 18
	}
	binary.BigEndian.PutUint16(frame[offset-2:offset], arpType)
	copy(frame[offset:], payload[:])
	return frame, nil
}

// decodeEnvelope returns the ARP payload and whether the destination was
// broadcast. ACD must observe claims before applying reply-specific policy.
func decodeEnvelope(data []byte, localMAC uint64, vlan uint16) (Packet, bool, error) {
	if len(data) < 60 || !validMAC(localMAC) || !validVLAN(vlan) {
		return Packet{}, false, errFrame
	}
	offset := 14
	if vlan != untagged {
		if binary.BigEndian.Uint16(data[12:14]) != vlanType || binary.BigEndian.Uint16(data[14:16])&0xfff != vlan {
			return Packet{}, false, errFrame
		}
		offset = 18
	}
	if len(data) > offset+1500 || binary.BigEndian.Uint16(data[offset-2:offset]) != arpType {
		return Packet{}, false, errFrame
	}
	dst := readMAC(data[:6])
	if dst != localMAC && dst != broadcastMAC {
		return Packet{}, false, errFrame
	}
	p, err := Decode(data[offset : offset+28])
	if err != nil || !validMAC(p.SHA) || readMAC(data[6:12]) != p.SHA {
		return Packet{}, false, errFrame
	}
	return p, dst == broadcastMAC, nil
}

// DecodeFrame expects a frame with the FCS already removed. Only the first
// 28 payload bytes belong to ARP. The remaining padding is opaque.
func DecodeFrame(data []byte, localMAC uint64, vlan uint16) (Packet, error) {
	p, broadcast, err := decodeEnvelope(data, localMAC, vlan)
	if err != nil {
		return Packet{}, err
	}
	if p.Op == arpReply {
		if (!broadcast && p.THA != localMAC) || (broadcast && p.SPA != p.TPA && !(p.SPA>>16 == 0xa9fe && p.THA == localMAC)) {
			return Packet{}, errFrame
		}
	}
	return p, nil
}
