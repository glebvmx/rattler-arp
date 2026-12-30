package linuxarp

import (
	"encoding/binary"
	"errors"
	"io"
	"syscall"
)

const (
	packetAuxdata = 8 // PACKET_AUXDATA in linux/if_packet.h
	arpEtherType  = 0x0806
	dot1q         = 0x8100
	maxFrameSize  = 1518 // one VLAN, no FCS
	auxSize       = 20   // linux/if_packet.h, struct tpacket_auxdata
	vlanValid     = 1 << 4
	vlanTPIDValid = 1 << 6
)

var (
	errFrame = errors.New("invalid Ethernet ARP envelope")
	errAux   = errors.New("missing or inconsistent packet metadata")
)

func openPacket(index int) (int, error) {
	if index <= 0 || index > 0x7fffffff {
		return -1, syscall.EINVAL
	}
	// Protocol zero leaves reception disabled until bind selects this device.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err = syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetAuxdata, 1); err == nil {
		all := binary.NativeEndian.Uint16([]byte{0, syscall.ETH_P_ALL})
		err = syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: all, Ifindex: index})
	}
	if err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

// The kernel reports a stripped VLAN in host byte order. A zero TCI can
// still mean a present priority tag. Require explicit TPID provenance.
func strippedTag(control []byte, size int) (uint16, bool, error) {
	if len(control) != syscall.CmsgSpace(auxSize) {
		return 0, false, errAux
	}
	msg, err := syscall.ParseSocketControlMessage(control)
	if err != nil || len(msg) != 1 || msg[0].Header.Level != syscall.SOL_PACKET ||
		msg[0].Header.Type != packetAuxdata || len(msg[0].Data) != auxSize {
		return 0, false, errAux
	}
	b := msg[0].Data
	order := binary.NativeEndian
	if int(order.Uint32(b[4:])) != size || int(order.Uint32(b[8:])) != size || order.Uint16(b[12:]) != 0 {
		return 0, false, errAux
	}
	tci, tpid := order.Uint16(b[16:]), order.Uint16(b[18:])
	switch order.Uint32(b) & (vlanValid | vlanTPIDValid) {
	case 0:
		if tci != 0 || tpid != 0 {
			return 0, false, errAux
		}
		return 0, false, nil
	case vlanValid | vlanTPIDValid:
		if tpid != dot1q {
			return 0, false, errFrame
		}
		return tci, true, nil
	default:
		return 0, false, errAux
	}
}

// The veth path can omit Ethernet padding. Only synthesize it after a
// complete 28-byte ARP payload has actually arrived on a complete capture.
// ARP semantics and expected VID are checked by the worker.
func normalizeFrame(raw []byte, tci uint16, stripped bool) ([]byte, error) {
	if len(raw) < 14 || len(raw) > maxFrameSize {
		return nil, errFrame
	}
	offset := 14
	switch binary.BigEndian.Uint16(raw[12:]) {
	case dot1q:
		if stripped || len(raw) < 18 {
			return nil, errFrame
		}
		offset = 18
		tci = binary.BigEndian.Uint16(raw[14:])
	case 0x88a8:
		return nil, errFrame
	}
	typ := binary.BigEndian.Uint16(raw[offset-2:])
	if typ == dot1q || typ == 0x88a8 || tci&0xfff == 4095 {
		return nil, errFrame
	}
	if typ != arpEtherType {
		return nil, nil
	}
	if len(raw) < offset+28 || len(raw) > offset+1500 {
		return nil, errFrame
	}
	size := len(raw)
	if stripped {
		size += 4
	}
	out := make([]byte, max(size, 60))
	if stripped {
		copy(out, raw[:12])
		binary.BigEndian.PutUint16(out[12:], dot1q)
		binary.BigEndian.PutUint16(out[14:], tci)
		copy(out[16:], raw[12:])
	} else {
		copy(out, raw)
	}
	return out, nil
}

func receiveFrame(fd, index int) ([]byte, error) {
	var raw [maxFrameSize]byte
	control := make([]byte, syscall.CmsgSpace(auxSize))
	n, oob, flags, from, err := syscall.Recvmsg(fd, raw[:], control, 0)
	if err == syscall.EAGAIN {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if n > len(raw) || oob > len(control) {
		return nil, errAux
	}
	return parseFrame(raw[:n], control[:oob], flags, from, index)
}

func parseFrame(raw, control []byte, flags int, from syscall.Sockaddr, index int) ([]byte, error) {
	peer, ok := from.(*syscall.SockaddrLinklayer)
	if !ok || peer.Ifindex != index || peer.Hatype != 1 || peer.Halen != 6 || flags&syscall.MSG_CTRUNC != 0 {
		return nil, errAux
	}
	if peer.Pkttype != syscall.PACKET_HOST && peer.Pkttype != syscall.PACKET_BROADCAST {
		return nil, nil
	}
	if flags&syscall.MSG_TRUNC != 0 {
		return nil, errFrame
	}
	tci, present, err := strippedTag(control, len(raw))
	if err != nil {
		return nil, err
	}
	return normalizeFrame(raw, tci, present)
}

func sendFrame(fd, index int, data []byte) error {
	if len(data) != 60 {
		return errFrame
	}
	if arp, err := normalizeFrame(data, 0, false); err != nil || arp == nil {
		return errFrame
	}
	addr, err := syscall.Getsockname(fd)
	if err != nil {
		return err
	}
	if local, ok := addr.(*syscall.SockaddrLinklayer); !ok || index <= 0 || local.Ifindex != index {
		return syscall.ENODEV
	}
	// Use the bound device. Supplying a fresh sockaddr could resolve the
	// index to a replacement interface after the original was deleted.
	n, err := syscall.SendmsgN(fd, data, nil, nil, 0)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}
