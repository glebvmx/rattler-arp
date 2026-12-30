package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

// Construct the expected reply from a full sweep of the Go tables rather
// than repeating the closed-form checksum from the driver.
func reply(t *testing.T, n int) string {
	t.Helper()
	var b strings.Builder
	fmt.Fprintln(&b, "1024 13000")
	for mode := 0; mode < 4; mode++ {
		s := table(n, mode)
		seen := make(map[oracle.Key]bool)
		var sum uint64
		for i := range n {
			pos := (i*251 + 17) % n
			if mode == 1 {
				pos += n
			}
			k := key(pos, mode == 3)
			if seen[k] || mode == 3 && k.IP%16 != 1 {
				t.Fatal("invalid sweep", k)
			}
			seen[k] = true
			mac, ok := oracle.Lookup(s, k, 1)
			if ok != (mode != 1) {
				t.Fatal("unexpected hit", mode, k)
			}
			sum += mac
		}
		fmt.Fprintln(&b, mode, 8192, 31, 59, 32768, 889000, sum*uint64(40960/n))
	}
	fmt.Fprintln(&b, 4, 512, 500, 2300, 512, 560100, 1024)
	return b.String()
}

func TestScaleShapes(t *testing.T) {
	for _, n := range sizes {
		r, err := parse([]byte(reply(t, n)), n)
		if err != nil || len(r.rows) != len(work) || r.rows[4].elapsed != 560100 {
			t.Fatalf("size %d: %+v, %v", n, r, err)
		}
	}
	if got := median([]uint64{500, 900, 2}); got != 500 {
		t.Fatal(got)
	}
}

func TestRejectTrial(t *testing.T) {
	good := reply(t, 16)
	for _, change := range [][2]string{
		{"1024 13000", "1024 1024"},
		{"1 8192", "0 8192"},
		{"8192 31 59", "8191 31 59"},
		{"31 59", "60 59"},
		{"32768 889000", "32768 0"},
		{"32768 889000 0", "32768 889000 1"},
		{"560100 1024", "560100 1023"},
		{"560100 1024", "560100 1024 extra"},
		{"560100 1024", "560100"},
	} {
		bad := strings.Replace(good, change[0], change[1], 1)
		if bad == good {
			t.Fatalf("missing test input %q", change[0])
		}
		if _, err := parse([]byte(bad), 16); err == nil {
			t.Fatalf("accepted %q", change[1])
		}
	}
}
