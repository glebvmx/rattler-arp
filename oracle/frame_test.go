package oracle

import (
	"bytes"
	"testing"
	"testing/quick"
)

const (
	pad14            = "00000000000000" + "00000000000000"
	pad18            = pad14 + "00000000"
	taggedRequestHex = "ffffffffffff0211223344558100000a0806" + receiveHex + pad14
	taggedReplyHex   = "0211223344550200000000018100000a0806" + replyHex + pad14
	incomingReplyHex = "0200000000010211223344558100000a0806" +
		"0001080006040002021122334455c0000002020000000001c0000001" + pad14
)

func TestFrameVectors(t *testing.T) {
	for _, tc := range []struct {
		vlan     uint16
		tag, pad string
	}{
		{65535, "", pad18},
		{0, "81000000", pad14},
		{10, "8100000a", pad14},
		{4094, "81000ffe", pad14},
	} {
		key, sender := local, peer
		key.VLAN, sender.VLAN = tc.vlan, tc.vlan
		s := State{TTL: 5, Capacity: 1}
		request := "ffffffffffff020000000001" + tc.tag + "0806"
		checkStep(t, s, Event{8, 1, key, localMAC, wire(t, "c0000002")},
			Action{Kind: 5, Data: wire(t, request+requestHex+tc.pad)}, nil)
		checkStep(t, s, Event{9, 1, key, localMAC, []byte{0xff}},
			Action{Kind: 7, Data: wire(t, request+announceHex+tc.pad)}, nil)
		in := wire(t, "ffffffffffff021122334455"+tc.tag+"0806"+receiveHex+tc.pad)
		out := wire(t, "021122334455020000000001"+tc.tag+"0806"+replyHex+tc.pad)
		if tc.vlan != 65535 {
			in[14] |= 0xf0 // PCP and DEI must not propagate into the reply.
		}
		in[59] = 0xaa
		checkStep(t, s, Event{7, 2, key, localMAC, in}, Action{Kind: 6, Data: out},
			map[Key]Entry{sender: {peerMAC, 2, false}})
	}
}

func TestFrameLengthAndTag(t *testing.T) {
	for _, tc := range []struct {
		vlan uint16
		max  int
		hex  string
	}{
		{65535, 1514, "ffffffffffff0211223344550806" + receiveHex + pad18},
		{0, 1518, "ffffffffffff021122334455810000000806" + receiveHex + pad14},
	} {
		data := bytes.Repeat([]byte{0xff}, tc.max+1)
		copy(data, wire(t, tc.hex))
		for n := 0; n <= len(data); n++ {
			p, err := DecodeFrame(data[:n], localMAC, tc.vlan)
			valid := n >= 60 && n <= tc.max
			if (err == nil) != valid || (valid && p != (Packet{1, peerMAC, peer.IP, 0, local.IP})) {
				t.Fatalf("VLAN %d length %d gave %+v, %v", tc.vlan, n, p, err)
			}
		}
		for _, vlan := range []uint16{^tc.vlan, 1, 4095, 65534} {
			if _, err := DecodeFrame(data[:60], localMAC, vlan); err == nil {
				t.Fatalf("accepted VLAN %d as %d", tc.vlan, vlan)
			}
		}
	}
}

func TestFrameRejectionIsAtomic(t *testing.T) {
	s := State{Now: 2, TTL: 1, Capacity: 1, Cache: map[Key]Entry{other: {otherMAC, 1, false}}}
	reject := func(data []byte) {
		t.Helper()
		if _, err := DecodeFrame(data, localMAC, 10); err == nil {
			t.Fatalf("accepted malformed frame %x", data)
		}
		checkStep(t, s, Event{7, 3, local, localMAC, data}, Action{Kind: 3}, s.Cache)
	}
	for _, tc := range []struct {
		offset int
		hex    string
	}{
		{0, "040102030405"}, // foreign destination
		{0, "01005e000001"}, // multicast destination
		{6, "040102030405"}, // source differs from SHA
		{12, "88a8"},        // unsupported outer tag
		{14, "0fff"},        // reserved VID
		{14, "000b"},        // wrong VID
		{16, "8100"},        // nested tag
		{16, "0800"},        // wrong EtherType
		{18, "0002"},        // malformed ARP header
		{24, "0003"},        // unsupported operation
	} {
		b := wire(t, taggedRequestHex)
		copy(b[tc.offset:], wire(t, tc.hex))
		reject(b)
	}
	for _, mac := range []string{"000000000000", "010000000000", "ffffffffffff"} {
		b := wire(t, taggedRequestHex)
		copy(b[6:12], wire(t, mac))
		copy(b[26:32], wire(t, mac))
		reject(b)
	}
	for _, mac := range []uint64{0, 0x010000000000, 0xffffffffffff, 1 << 48} {
		if _, err := DecodeFrame(wire(t, taggedRequestHex), mac, 10); err == nil {
			t.Fatalf("accepted invalid local MAC %x", mac)
		}
	}
	reject(wire(t, taggedRequestHex)[:59])
	reject(append(wire(t, taggedRequestHex), make([]byte, 1459)...))
	for _, data := range []string{"", "000000", "00000000", "e0000000", "0000000001"} {
		checkStep(t, s, Event{8, 3, local, localMAC, wire(t, data)}, Action{Kind: 3}, s.Cache)
	}
	for _, kind := range []uint8{7, 8, 9} {
		checkStep(t, s, Event{kind, 3, Key{1, 4095, local.IP}, localMAC, nil}, Action{Kind: 3}, s.Cache)
	}
}

func TestFrameDestinationsAndPolicy(t *testing.T) {
	s := State{TTL: 5, Capacity: 1}
	req := wire(t, taggedRequestHex)
	copy(req[:6], wire(t, "020000000001"))
	copy(req[36:42], wire(t, "ffffffffffff")) // request THA is ignored
	want := map[Key]Entry{peer: {peerMAC, 3, false}}
	checkStep(t, s, Event{7, 3, local, localMAC, req}, Action{Kind: 6, Data: wire(t, taggedReplyHex)}, want)

	reply := wire(t, incomingReplyHex)
	checkStep(t, s, Event{7, 3, local, localMAC, reply}, Action{}, want)
	copy(reply[36:42], wire(t, "040102030405"))
	checkStep(t, s, Event{7, 3, local, localMAC, reply}, Action{Kind: 3}, nil)
	copy(reply[:6], wire(t, "ffffffffffff"))
	checkStep(t, s, Event{7, 3, local, localMAC, reply}, Action{Kind: 3}, nil)

	// A broadcast reply with SPA == TPA can refresh an existing binding.
	copy(reply[42:46], reply[32:36])
	s.Cache = map[Key]Entry{peer: {otherMAC, 1, false}}
	checkStep(t, s, Event{7, 3, local, localMAC, reply}, Action{}, want)
	s.Strict = true
	checkStep(t, s, Event{7, 3, local, localMAC, req}, Action{Kind: 3}, s.Cache)
	s.Trusted = map[Key]uint64{peer: peerMAC}
	s.Cache[peer] = Entry{otherMAC, 1, true}
	checkStep(t, s, Event{7, 3, local, localMAC, req}, Action{Kind: 4}, s.Cache)
}

func TestEncodeFrameInvalid(t *testing.T) {
	for _, p := range []Packet{
		{3, peerMAC, peer.IP, 0, local.IP},
		{1, 0, peer.IP, 0, local.IP},
		{1, 0x010000000000, peer.IP, 0, local.IP},
		{1, 1 << 48, peer.IP, 0, local.IP},
		{1, peerMAC, peer.IP, 1 << 48, local.IP},
		{2, peerMAC, peer.IP, 0, local.IP},
		{2, peerMAC, peer.IP, 0xffffffffffff, local.IP},
	} {
		if _, err := EncodeFrame(p, 10); err == nil {
			t.Fatalf("encoded invalid packet %+v", p)
		}
	}
	for _, vlan := range []uint16{4095, 4096, 65534} {
		if _, err := EncodeFrame(Packet{1, peerMAC, peer.IP, 0, local.IP}, vlan); err == nil {
			t.Fatalf("encoded invalid VLAN %d", vlan)
		}
	}
}

func TestFrameRoundTripProperty(t *testing.T) {
	property := func(mac uint64, rawVLAN, size uint16, noise byte, tagged, reply bool) bool {
		vlan, offset := uint16(65535), 14
		if tagged {
			vlan, offset = rawVLAN%4095, 18
		}
		p := Packet{1, mac&0xfeffffffffff | 0x020000000000, peer.IP, mac & 0xffffffffffff, local.IP}
		if reply {
			p.Op, p.THA = 2, localMAC
		}
		frame, err := EncodeFrame(p, vlan)
		if err != nil || len(frame) != 60 || (tagged && frame[14]&0xf0 != 0) {
			return false
		}
		for _, v := range frame[offset+28:] {
			if v != 0 {
				return false
			}
		}
		raw := bytes.Repeat([]byte{noise}, 60+int(size)%(offset+1500-59))
		copy(raw, frame[:offset+28])
		if tagged {
			raw[14] |= noise & 0xf0
		}
		got, err := DecodeFrame(raw, localMAC, vlan)
		return err == nil && got == p
	}
	if err := quick.Check(property, &quick.Config{MaxCount: 1000}); err != nil {
		t.Fatal(err)
	}
}

func FuzzFrame(f *testing.F) {
	f.Add(wire(f, taggedRequestHex), uint16(10))
	f.Add(wire(f, incomingReplyHex), uint16(10))
	f.Add(wire(f, "ffffffffffff0211223344550806"+receiveHex+pad18), uint16(65535))
	f.Add([]byte{}, uint16(0))
	f.Fuzz(func(t *testing.T, data []byte, vlan uint16) {
		k := local
		k.VLAN = vlan
		s := State{TTL: 10, Capacity: 1}
		e := Event{7, 1, k, localMAC, data}
		p, err := DecodeFrame(data, localMAC, vlan)
		if err != nil {
			checkStep(t, s, e, Action{Kind: 3}, nil)
			return
		}
		// The framed path must preserve all payload-level cache and policy effects.
		payload := incoming(t, 1, p)
		payload.Key = k
		wantState, want := Step(s, payload)
		if want.Kind == 6 {
			reply, err := Decode(want.Data)
			if err != nil {
				t.Fatal(err)
			}
			want.Data, err = EncodeFrame(reply, vlan)
			if err != nil {
				t.Fatal(err)
			}
		}
		checkStep(t, s, e, want, wantState.Cache)
	})
}
