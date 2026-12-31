//go:build arpe2e

package linuxarp

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"syscall"
	"testing"
	"time"
)

// Run only inside TestLinuxCore's isolated veth namespace. A fixed
// Ethernet destination models early delivery before client configuration.
// The payload is a marker, not a DHCP message.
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
	// IPv4 UDP 192.0.2.1:67 -> 192.0.2.2:68, payload 'e'.
	frame, err := hex.DecodeString("02000000000202000000000108004500001d000000004011f6ccc0000201c0000202004300440009000065")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := syscall.Write(raw, frame); err != nil || n != len(frame) {
		t.Fatal(n, err)
	}
	expectDelivery(t, fd, 'e', nil)
	// Use the kernel broadcast path, with no ARP target.
	c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 67}, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 255), Port: 68})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte{'b'}); err != nil {
		t.Fatal(err)
	}
	expectDelivery(t, fd, 'b', nil)
}

// Observe the marker at the client in wire order. Only the cold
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
		ip := byte(2)
		port := uint16(68)
		if marker == 'b' {
			dst = bytes.Repeat([]byte{255}, 6)
			ip = 255
		}
		if marker == 'x' || marker == 'w' {
			port = 9
		}
		p := frame[off:]
		if tag != 100 || !bytes.Equal(frame[:6], dst) || !bytes.Equal(frame[6:12], []byte{2, 0, 0, 0, 0, 1}) ||
			len(p) < 29 || p[0] != 0x45 || p[9] != 17 || !bytes.Equal(p[12:20], []byte{192, 0, 2, 1, 192, 0, 2, ip}) ||
			binary.BigEndian.Uint16(p[22:]) != port || binary.BigEndian.Uint16(p[24:]) != 9 || p[28] != marker {
			t.Fatalf("wrong VLAN or UDP delivery for %q", marker)
		}
		return
	}
	t.Fatalf("no UDP delivery for %q", marker)
}
