package oracle

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Fixed wire vectors keep the encoder and decoder from masking each other's errors.
const (
	requestHex  = "0001080006040001" + "020000000001" + "c0000001" + "000000000000" + "c0000002"
	announceHex = "0001080006040001" + "020000000001" + "c0000001" + "000000000000" + "c0000001"
	receiveHex  = "0001080006040001" + "021122334455" + "c0000002" + "000000000000" + "c0000001"
	replyHex    = "0001080006040002" + "020000000001" + "c0000001" + "021122334455" + "c0000002"
)

func wire(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPacketVectors(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    Packet
		hex  string
	}{
		{"request", Packet{1, 0x020000000001, 0xc0000001, 0, 0xc0000002}, requestHex},
		{"reply", Packet{2, 0x020000000001, 0xc0000001, 0x021122334455, 0xc0000002}, replyHex},
		{"zero fields", Packet{Op: 1}, "0001080006040001" + "0000000000000000000000000000000000000000"},
		{"max fields", Packet{2, 0xffffffffffff, 0xffffffff, 0xffffffffffff, 0xffffffff},
			"0001080006040002" + "ffffffffffffffffffffffffffffffffffffffff"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := wire(t, tc.hex)
			encoded, err := Encode(tc.p)
			if err != nil || !bytes.Equal(encoded[:], want) {
				t.Fatalf("Encode = %x, %v; want %x", encoded, err, want)
			}
			decoded, err := Decode(want)
			if err != nil || decoded != tc.p {
				t.Fatalf("Decode = %+v, %v; want %+v", decoded, err, tc.p)
			}
		})
	}
}

func TestMalformedPacket(t *testing.T) {
	for _, p := range []Packet{{Op: 0}, {Op: 3}, {Op: 1, SHA: 1 << 48}, {Op: 2, THA: 1 << 48}} {
		if _, err := Encode(p); err == nil {
			t.Errorf("accepted %+v", p)
		}
	}
	data := wire(t, requestHex)
	for i := range 8 {
		bad := bytes.Clone(data)
		bad[i] ^= 0x80
		if _, err := Decode(bad); err == nil {
			t.Errorf("accepted malformed header octet %d", i)
		}
	}
	for _, bad := range [][]byte{nil, data[:27], append(data, 0)} {
		if _, err := Decode(bad); err == nil {
			t.Errorf("accepted length %d", len(bad))
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(wire(f, requestHex))
	f.Add(wire(f, replyHex))
	f.Add(wire(f, announceHex))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		valid := len(data) == 28 && (string(data[:8]) == "\x00\x01\x08\x00\x06\x04\x00\x01" ||
			string(data[:8]) == "\x00\x01\x08\x00\x06\x04\x00\x02")
		p, err := Decode(data)
		if (err == nil) != valid {
			t.Fatalf("length %d, expected valid=%v, got %v", len(data), valid, err)
		}
		if valid {
			b, err := Encode(p)
			if err != nil || !bytes.Equal(data, b[:]) {
				t.Fatalf("%x round-tripped to %x, %v", data, b, err)
			}
		}
	})
}

func FuzzEncode(f *testing.F) {
	f.Add(uint8(1), uint64(0x020000000001), uint32(0xc0000001), uint64(0), uint32(0xc0000002))
	f.Add(uint8(2), uint64(0xffffffffffff), ^uint32(0), uint64(1<<48), uint32(0))
	f.Fuzz(func(t *testing.T, op uint8, sha uint64, spa uint32, tha uint64, tpa uint32) {
		p := Packet{op, sha, spa, tha, tpa}
		b, err := Encode(p)
		valid := (op == 1 || op == 2) && (sha|tha)>>48 == 0
		if (err == nil) != valid {
			t.Fatalf("Encode(%+v), expected valid=%v, got %v", p, valid, err)
		}
		if valid {
			got, err := Decode(b[:])
			if err != nil || got != p {
				t.Fatalf("%+v round-tripped to %+v, %v", p, got, err)
			}
		}
	})
}
