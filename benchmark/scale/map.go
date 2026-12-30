package main

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glebvmx/rattler-arp/oracle"
)

func residentKiB() uint64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		panic(err)
	}
	for line := range strings.Lines(string(data)) {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			kib, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil || fields[2] != "kB" {
				panic("invalid VmRSS")
			}
			return kib
		}
	}
	panic("missing VmRSS")
}

func key(i int, collision bool) oracle.Key {
	if collision {
		i *= 16
	}
	return oracle.Key{Interface: 1, VLAN: 10, IP: 0xc0000001 + uint32(i)}
}

func table(n, mode int) oracle.State {
	s := oracle.State{TTL: 100, Capacity: uint32(n), Strict: mode == 2,
		Cache: make(map[oracle.Key]oracle.Entry, n), Trusted: make(map[oracle.Key]uint64, n)}
	for i := range n {
		k := key(i, mode == 3)
		mac := 0x020000000001 + uint64(i)
		s.Cache[k] = oracle.Entry{MAC: mac}
		s.Trusted[k] = mac
	}
	return s
}

func memory(n int) (uint64, uint64) {
	runtime.GC()
	before := residentKiB()
	copies := make([]oracle.State, 131072/n)
	for i := range copies {
		copies[i] = table(n, 2)
	}
	runtime.GC()
	after := residentKiB()
	runtime.KeepAlive(copies)
	return before, after
}

// Keep these loops and fixture parameters aligned with scale() in wire/src/main.rt.
func measureMap(n int) {
	runtime.GOMAXPROCS(1)
	before, after := memory(n)
	fmt.Println(before, after)
	runtime.GC()
	for mode, label := range work {
		s := table(n, mode)
		var samples []int64
		var checksum uint64
		for _, timed := range []bool{true, false} {
			loops := 32768
			if timed {
				loops = 8192
			}
			if label == "replace" {
				loops = 512
			}
			batch := time.Now()
			for i := range loops {
				pos := (i*251 + 17) % n
				if mode == 1 {
					pos += n
				}
				k := key(pos, mode == 3)
				e := oracle.Event{Kind: 2, Now: 1, Key: k, MAC: 0x040000000001 + uint64(i)}
				start := batch
				if timed {
					start = time.Now()
				}
				var value uint64
				if mode == 4 {
					var a oracle.Action
					s, a = oracle.Step(s, e)
					value = 1 + uint64(a.Kind)
				} else {
					value, _ = oracle.Lookup(s, k, 1)
				}
				if timed {
					samples = append(samples, time.Since(start).Nanoseconds())
				}
				checksum += value
			}
			if !timed {
				elapsed := time.Since(batch).Nanoseconds()
				slices.Sort(samples)
				count := len(samples)
				fmt.Println(mode, count, samples[(count*50-1)/100], samples[(count*99-1)/100], loops, elapsed, checksum)
			}
		}
		if mode == 4 {
			k := key((511*251+17)%n, false)
			if got, ok := oracle.Lookup(s, k, 1); !ok || got != 0x040000000001+511 {
				panic("wrong replacement")
			}
		}
	}
}
