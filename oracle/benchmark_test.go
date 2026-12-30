package oracle

import (
	"fmt"
	"testing"
)

var benchmarkRequest = Packet{Op: 1, SHA: 0x020000000001, SPA: 0xc0000001, TPA: 0xc0000002}

func BenchmarkEncode(b *testing.B) {
	b.ReportAllocs()
	b.SetBytes(28)
	for b.Loop() {
		if _, err := Encode(benchmarkRequest); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecode(b *testing.B) {
	data, err := Encode(benchmarkRequest)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(28)
	for b.Loop() {
		if _, err := Decode(data[:]); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLookup(b *testing.B) {
	for _, n := range []int{1, 16, 64, 256, 1024} {
		s := State{
			TTL:      100,
			Capacity: uint32(n),
			Cache:    make(map[Key]Entry, n),
			Trusted:  make(map[Key]uint64, n),
		}
		var hit Key
		for i := range n {
			hit = Key{Interface: 1, VLAN: 10, IP: 0xc0000001 + uint32(i)}
			mac := 0x020000000001 + uint64(i)
			s.Cache[hit] = Entry{MAC: mac}
			s.Trusted[hit] = mac
		}
		miss := hit
		miss.IP++
		for _, tc := range []struct {
			name   string
			key    Key
			now    uint64
			strict bool
			want   uint64
		}{
			{"hit", hit, 1, false, s.Trusted[hit]},
			{"miss", miss, 1, false, 0},
			{"expired", hit, 100, false, 0},
			{"strict_hit", hit, 1, true, s.Trusted[hit]},
		} {
			b.Run(fmt.Sprintf("%s/%d", tc.name, n), func(b *testing.B) {
				state := s
				state.Strict = tc.strict
				if got, ok := Lookup(state, tc.key, tc.now); got != tc.want || ok != (tc.want != 0) {
					b.Fatalf("got (%x, %t), want %x", got, ok, tc.want)
				}
				b.ReportAllocs()
				for b.Loop() {
					Lookup(state, tc.key, tc.now)
				}
			})
		}
	}
}
