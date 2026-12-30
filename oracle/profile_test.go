package oracle

import (
	"bytes"
	"reflect"
	"testing"
)

func TestProfileVector(t *testing.T) {
	p := Profile{0x1234, 0x88b5, 2, 3}
	want := Addresses{2, []byte{0x10, 0x20}, []byte{1, 2, 3}, []byte{0x30, 0x40}, []byte{4, 5, 6}}
	raw := wire(t, "123488b50203000210200102033040040506")
	b, err := EncodeProfile(p, want)
	if err != nil || !bytes.Equal(b, raw) {
		t.Fatalf("encode got %x, %v", b, err)
	}
	got, err := DecodeProfile(p, raw)
	clear(raw)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("decode got %+v, %v", got, err)
	}
}

func TestProfileIPv4(t *testing.T) {
	p := Profile{1, 0x0800, 6, 4}
	for _, vector := range []string{requestHex, receiveHex, replyHex, announceHex} {
		raw := wire(t, vector)
		fixed, err := Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		fields, err := DecodeProfile(p, raw)
		if err != nil {
			t.Fatal(err)
		}
		b, err := EncodeProfile(p, fields)
		if err != nil || !bytes.Equal(b, raw) {
			t.Fatalf("profile encoded %x as %x, %v", raw, b, err)
		}
		f, err := Encode(fixed)
		if err != nil || !bytes.Equal(f[:], b) {
			t.Fatalf("fixed codec returned %x, %v", f, err)
		}
	}
}

func TestProfileRejected(t *testing.T) {
	p := Profile{0x1234, 0x88b5, 2, 3}
	raw := wire(t, "123488b50203000110200102030000040506")
	for i := range 8 {
		b := bytes.Clone(raw)
		b[i] ^= 1
		if _, err := DecodeProfile(p, b); err == nil {
			t.Errorf("accepted changed header byte %d", i)
		}
	}
	for _, bad := range [][]byte{nil, raw[:7], raw[:len(raw)-1], append(bytes.Clone(raw), 0)} {
		if _, err := DecodeProfile(p, bad); err == nil {
			t.Errorf("accepted length %d", len(bad))
		}
	}
	for _, wrong := range []Profile{{0, 2, 2, 3}, {2, 0, 2, 3}, {2, 3, 0, 3}, {2, 3, 2, 0},
		{1, 2, 2, 3}, {2, 0x0800, 2, 3}} {
		h, n := make([]byte, wrong.HLen), make([]byte, wrong.PLen)
		if _, err := EncodeProfile(wrong, Addresses{1, h, n, h, n}); err == nil {
			t.Errorf("accepted invalid profile %+v", wrong)
		}
	}
	for i := range 6 {
		a, err := DecodeProfile(p, raw)
		if err != nil {
			t.Fatal(err)
		}
		switch i {
		case 0:
			a.SHA = nil
		case 1:
			a.SPA = a.SPA[:2]
		case 2:
			a.THA = append(a.THA, 0)
		case 3:
			a.TPA = a.TPA[:1]
		case 4:
			a.Op = 0
		case 5:
			a.Op = 3
		}
		if _, err := EncodeProfile(p, a); err == nil {
			t.Errorf("accepted invalid fields %+v", a)
		}
	}
}

func FuzzProfile(f *testing.F) {
	f.Add(uint16(1), uint16(0x0800), uint8(6), uint8(4), wire(f, requestHex))
	f.Add(uint16(0x1234), uint16(0x88b5), uint8(2), uint8(3), wire(f, "123488b50203000210200102033040040506"))
	f.Fuzz(func(t *testing.T, hardware, protocol uint16, h, n uint8, raw []byte) {
		p := Profile{hardware, protocol, h, n}
		if a, err := DecodeProfile(p, raw); err == nil {
			b, err := EncodeProfile(p, a)
			if err != nil || !bytes.Equal(raw, b) {
				t.Fatalf("failed to round-trip profile %+v, %v", p, err)
			}
		}
		// Exercise both valid and mismatched address widths even for arbitrary bytes.
		p = Profile{0x1234, 0x88b5, max(h, 1), max(n, 1)}
		body := make([]byte, 2*(int(p.HLen)+int(p.PLen)))
		copy(body, raw)
		i, j := int(p.HLen), len(body)/2
		a := Addresses{1, body[:i], body[i:j], body[j : j+i], body[j+i:]}
		b, err := EncodeProfile(p, a)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeProfile(p, b)
		if err != nil || !reflect.DeepEqual(got, a) {
			t.Fatalf("failed field round-trip for %+v, %v", p, err)
		}
		p.HLen--
		if _, err := EncodeProfile(p, a); err == nil {
			t.Fatalf("accepted mismatched hardware width %d", p.HLen)
		}
	})
}
