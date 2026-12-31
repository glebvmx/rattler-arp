//go:build arpe2e

package linuxarp

import (
	"bytes"
	"encoding/binary"
	"net"
	"syscall"
	"testing"
	"time"
)

// Run only inside TestLinuxCore's isolated veth namespace. A fixed
// Ethernet destination models early delivery before client configuration.
// Exercise a DHCPOFFER with the broadcast flag clear, then set.
func earlyDelivery(t *testing.T, fd int) {
	t.Helper()
	lan, err := net.InterfaceByName("lan")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := openPacket(lan.Index)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(raw)
	// Send directly to chaddr before the client can answer ARP.
	payload := dhcpReply('e')
	frame := make([]byte, 42+len(payload))
	copy(frame, []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0})
	ip := frame[14:]
	copy(ip, []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2})
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum > 65535 {
		sum = sum>>16 + sum&65535
	}
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
	copy(ip[20:], []byte{0, 67, 0, 68})
	binary.BigEndian.PutUint16(ip[24:], uint16(8+len(payload)))
	copy(ip[28:], payload)
	if n, err := syscall.Write(raw, frame); err != nil || n != len(frame) {
		t.Fatal(n, err)
	}
	expectDelivery(t, fd, 'e', nil)
	sendDHCP(t, 'b')
	expectDelivery(t, fd, 'b', nil)
}

// Fixed BOOTREPLY packets in a network namespace. No server or lease state.
func dhcpReply(scenario byte) []byte {
	b := make([]byte, 300)
	copy(b, []byte{2, 1, 6, 0, 0x12, 0x34, 0x56, scenario})
	if scenario == 'b' {
		b[10] = 0x80
	}
	kind := byte(2)
	if scenario == 'x' || scenario == 'w' {
		kind = 5
		copy(b[12:], []byte{192, 0, 2, 2})
	}
	copy(b[16:], []byte{192, 0, 2, 2})
	copy(b[28:], []byte{2, 0, 0, 0, 0, 2})
	copy(b[236:], []byte{99, 130, 83, 99, 53, 1, kind, 54, 4, 192, 0, 2, 1, 51, 4, 0, 0, 14, 16, 1, 4, 255, 255, 255, 0, 255})
	return b
}

func sendDHCP(t *testing.T, scenario byte) {
	t.Helper()
	b := dhcpReply(scenario)
	dst := net.IP(b[12:16])
	if dst.IsUnspecified() {
		if b[10]&0x80 == 0 {
			t.Fatal("early delivery requires chaddr")
		}
		dst = net.IPv4bcast
	}
	c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 67}, &net.UDPAddr{IP: dst, Port: 68})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(b); err != nil {
		t.Fatal(err)
	}
}

// Observe the DHCP reply at the client in wire order. Only the cold
// path may contain an exact retransmission before the first delivery.
func expectDelivery(t *testing.T, fd int, marker byte, retry []byte) {
	t.Helper()
	var buf [maxFrameSize]byte
	var control [128]byte
	for until := time.Now().Add(time.Second); time.Now().Before(until); {
		n, oob, flags, _, err := syscall.Recvmsg(fd, buf[:], control[:], 0)
		if err == syscall.EAGAIN {
			time.Sleep(time.Millisecond)
			continue
		}
		if err != nil || flags&(syscall.MSG_CTRUNC|syscall.MSG_TRUNC) != 0 || n < 14 {
			t.Fatal("invalid delivery", n, err)
		}
		tag, stripped, err := strippedTag(control[:oob], n)
		if err != nil {
			t.Fatal(err)
		}
		frame := buf[:n]
		off := 14
		if !stripped && n >= 18 && binary.BigEndian.Uint16(frame[12:]) == dot1q {
			tag = binary.BigEndian.Uint16(frame[14:])
			off = 18
		}
		proto := binary.BigEndian.Uint16(frame[off-2:])
		if proto == arpEtherType {
			if marker == 'x' && retry != nil {
				normalized, err := normalizeFrame(frame, tag, stripped)
				if err == nil && bytes.Equal(normalized, retry) {
					t.Log("duplicate Linux request before cold delivery")
					continue
				}
			}
			t.Fatal("unexpected ARP before delivery", marker)
		}
		if proto != 0x0800 {
			continue
		}
		dst := []byte{2, 0, 0, 0, 0, 2}
		ip := []byte{192, 0, 2, 2}
		if marker == 'b' {
			dst = bytes.Repeat([]byte{255}, 6)
			ip = []byte{255, 255, 255, 255}
		}
		p := frame[off:]
		if tag != 100 || !bytes.Equal(frame[:6], dst) || !bytes.Equal(frame[6:12], []byte{2, 0, 0, 0, 0, 1}) ||
			len(p) != 328 || p[0] != 0x45 || p[9] != 17 || binary.BigEndian.Uint16(p[2:]) != 328 ||
			!bytes.Equal(p[12:16], []byte{192, 0, 2, 1}) || !bytes.Equal(p[16:20], ip) ||
			!bytes.Equal(p[20:26], []byte{0, 67, 0, 68, 1, 52}) || !expectedDHCP(p[28:], marker) {
			t.Fatalf("wrong VLAN or UDP delivery for %q", marker)
		}
		return
	}
	t.Fatalf("no UDP delivery for %q", marker)
}

// Decode the captured fields independently of the sender's byte offsets.
func expectedDHCP(b []byte, scenario byte) bool {
	if len(b) != 300 {
		return false
	}
	client := net.IPv4(192, 0, 2, 2)
	kind, flags, ciaddr := byte(2), uint16(0), net.IPv4zero
	switch scenario {
	case 'e':
	case 'b':
		flags = 0x8000
	case 'x', 'w':
		kind, ciaddr = 5, client
	default:
		return false
	}
	return bytes.Equal(b[:4], []byte{2, 1, 6, 0}) &&
		binary.BigEndian.Uint32(b[4:]) == 0x12345600+uint32(scenario) &&
		binary.BigEndian.Uint16(b[10:]) == flags &&
		net.IP(b[12:16]).Equal(ciaddr) && net.IP(b[16:20]).Equal(client) &&
		bytes.Equal(b[20:28], make([]byte, 8)) && bytes.Equal(b[28:34], []byte{2, 0, 0, 0, 0, 2}) &&
		binary.BigEndian.Uint32(b[236:]) == 0x63825363 &&
		bytes.Equal(b[240:262], []byte{53, 1, kind, 54, 4, 192, 0, 2, 1, 51, 4, 0, 0, 14, 16, 1, 4, 255, 255, 255, 0, 255}) &&
		bytes.Equal(b, dhcpReply(scenario))
}
