package linuxarp

import (
	"bytes"
	"encoding/binary"
	"syscall"
	"testing"
)

func auxControl(status uint32, tci, tpid uint16) []byte {
	// Use the platform's cmsghdr length and alignment, then set level/type.
	b := syscall.UnixRights(0, 0, 0, 0, 0)
	start := syscall.CmsgLen(0)
	order := binary.NativeEndian
	order.PutUint32(b[start-8:], syscall.SOL_PACKET)
	order.PutUint32(b[start-4:], packetAuxdata)
	order.PutUint32(b[start:], status)
	order.PutUint32(b[start+4:], 42)
	order.PutUint32(b[start+8:], 42)
	order.PutUint16(b[start+14:], 14)
	order.PutUint16(b[start+16:], tci)
	order.PutUint16(b[start+18:], tpid)
	return b
}

func TestAuxData(t *testing.T) {
	const tagged = vlanValid | vlanTPIDValid
	if _, present, err := strippedTag(auxControl(1, 0, 0), 42); err != nil || present {
		t.Fatal("unexpected tag on plain frame")
	}
	for _, tci := range []uint16{0, 100, 0xf001} {
		got, present, err := strippedTag(auxControl(1|tagged, tci, dot1q), 42)
		if err != nil || !present || got != tci {
			t.Fatalf("tag %#x became %#x present=%t err=%v", tci, got, present, err)
		}
	}
	good := auxControl(tagged, 100, dot1q)
	for _, b := range [][]byte{
		nil, good[:len(good)-1], append(bytes.Clone(good), good...),
		syscall.UnixRights(0, 0, 0, 0, 0),
		auxControl(vlanValid, 100, 0),
		auxControl(vlanTPIDValid, 0, dot1q),
		auxControl(0, 100, 0),
		auxControl(tagged, 100, 0x88a8),
	} {
		if _, _, err := strippedTag(b, 42); err == nil {
			t.Errorf("accepted inconsistent control %x", b)
		}
	}
	for _, field := range []int{4, 8, 12} {
		b := bytes.Clone(good)
		b[syscall.CmsgLen(0)+field]++
		if _, _, err := strippedTag(b, 42); err == nil {
			t.Errorf("accepted inconsistent offset %d", field)
		}
	}
}

func capture(size int, typ uint16) []byte {
	raw := make([]byte, size)
	binary.BigEndian.PutUint16(raw[12:], typ)
	return raw
}

func TestCaptureBoundary(t *testing.T) {
	raw, control := capture(42, arpEtherType), auxControl(0, 0, 0)
	peer := &syscall.SockaddrLinklayer{Ifindex: 42, Hatype: 1, Halen: 6}
	if data, err := parseFrame(raw, control, 0, peer, 42); err != nil || len(data) != 60 {
		t.Fatalf("host frame missing: %x %v", data, err)
	}
	for _, flags := range []int{syscall.MSG_TRUNC, syscall.MSG_CTRUNC} {
		if data, err := parseFrame(raw, control, flags, peer, 42); err == nil || data != nil {
			t.Errorf("accepted truncated capture %#x", flags)
		}
	}
	if _, err := parseFrame(raw, control, 0, peer, 43); err == nil {
		t.Error("accepted wrong interface")
	}
	peer.Pkttype = syscall.PACKET_OUTGOING
	if data, err := parseFrame(raw, control, 0, peer, 42); data != nil || err != nil {
		t.Error("local transmission not ignored")
	}
}

func TestVethNormalization(t *testing.T) {
	raw := capture(42, arpEtherType)
	raw[0], raw[41] = 2, 99
	plain, err := normalizeFrame(raw, 0, false)
	if err != nil || !bytes.Equal(plain, append(bytes.Clone(raw), make([]byte, 18)...)) {
		t.Fatalf("plain frame %x, %v", plain, err)
	}
	for _, tci := range []uint16{0, 100, 0xb001} {
		tagged := capture(46, dot1q)
		copy(tagged, raw[:12])
		binary.BigEndian.PutUint16(tagged[14:], tci)
		copy(tagged[16:], raw[12:])
		want := append(bytes.Clone(tagged), make([]byte, 14)...)
		fromAux, err := normalizeFrame(raw, tci, true)
		if err != nil || !bytes.Equal(fromAux, want) {
			t.Fatalf("restored tag %#x got %x, %v", tci, fromAux, err)
		}
		inline, err := normalizeFrame(tagged, 0, false)
		if err != nil || !bytes.Equal(inline, want) {
			t.Fatalf("inline tag %#x got %x, %v", tci, inline, err)
		}
		for _, b := range [][]byte{tagged[:17], tagged[:45]} {
			if _, err := normalizeFrame(b, 0, false); err != errFrame {
				t.Errorf("accepted partial tag or payload %x", b)
			}
		}
		if _, err := normalizeFrame(tagged, tci, true); err != errFrame {
			t.Error("accepted stripped plus inline VLAN")
		}
	}
	for _, typ := range []uint16{dot1q, 0x88a8} {
		stacked := capture(60, dot1q)
		binary.BigEndian.PutUint16(stacked[16:], typ)
		if _, err := normalizeFrame(stacked, 0, false); err != errFrame {
			t.Errorf("accepted inner tag %#x", typ)
		}
	}
	for _, n := range []int{14, 41, 1515, 1519} {
		if _, err := normalizeFrame(capture(n, arpEtherType), 0, false); err != errFrame {
			t.Errorf("accepted plain size %d", n)
		}
	}
	if _, err := normalizeFrame(raw, 4095, true); err != errFrame {
		t.Error("accepted reserved VID")
	}
	if out, err := normalizeFrame(capture(60, 0x0800), 0, false); err != nil || out != nil {
		t.Error("non-ARP packet was not ignored")
	}
	if out, err := normalizeFrame(capture(1514, arpEtherType), 1, true); err != nil || len(out) != 1518 {
		t.Error("maximum frame lost")
	}
}

func FuzzCapture(f *testing.F) {
	f.Add(capture(42, arpEtherType), auxControl(vlanValid|vlanTPIDValid, 100, dot1q))
	f.Add(capture(42, arpEtherType), auxControl(0, 0, 0))
	f.Fuzz(func(t *testing.T, data, control []byte) {
		tag, present, err := strippedTag(control, len(data))
		if err != nil {
			tag, present = 0, false
		}
		frame, err := normalizeFrame(data, tag, present)
		if frame == nil {
			return
		}
		if err != nil || len(frame) < 60 || len(frame) > 1518 {
			t.Fatalf("size=%d err=%v", len(frame), err)
		}
		if present && (binary.BigEndian.Uint16(frame[12:]) != dot1q || binary.BigEndian.Uint16(frame[14:]) != tag) {
			t.Fatal("stripped tag was not preserved")
		}
		again, err := normalizeFrame(frame, 0, false)
		if err != nil || !bytes.Equal(again, frame) {
			t.Fatalf("non-idempotent normalization %x", frame)
		}
	})
}
