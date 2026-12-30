package main

import (
	"fmt"
	"strings"
	"testing"
)

func fixtures() (string, string) {
	var r, g strings.Builder
	g.WriteString("goos: linux\ngoarch: amd64\npkg: github.com/glebvmx/rattler-arp/oracle\ncpu: Sample processor\n")
	for _, name := range []string{"Encode", "Decode"} {
		fmt.Fprintf(&r, "%s 1000000 8000000\n", name)
		fmt.Fprintf(&g, "Benchmark%s\t25000000 4.000 ns/op 7000.00 MB/s 0 B/op 0 allocs/op\n", name)
	}
	for _, size := range []struct{ n, count int }{{1, 5010000}, {16, 322500}, {64, 88125}, {256, 29531}, {1024, 14882}} {
		for _, mode := range []string{"hit", "miss", "expired", "strict_hit"} {
			name := fmt.Sprintf("Lookup/%s/%d", mode, size.n)
			fmt.Fprintf(&r, "%s %d %d\n", name, size.count, size.count*12)
			fmt.Fprintf(&g, "Benchmark%s\t12345678 7.125 ns/op 16 B/op 1 allocs/op\n", name)
		}
	}
	g.WriteString("PASS\nok  github.com/glebvmx/rattler-arp/oracle  3.028s\n")
	return r.String(), g.String()
}

func TestParsePair(t *testing.T) {
	r, g := fixtures()
	for _, tc := range []struct {
		engine, raw string
		encode      sample
		last        sample
	}{
		{rattler, r, sample{1000000, 0, 0, 8}, sample{14882, 0, 0, 12}},
		{oracle, g, sample{25000000, 0, 0, 4}, sample{12345678, 16, 1, 7.125}},
	} {
		got, err := parse(tc.engine, tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 22 || got["Encode"] != tc.encode || got["Lookup/strict_hit/1024"] != tc.last {
			t.Fatalf("unexpected %s results: %+v", tc.engine, got)
		}
	}
}

func TestRejectBadEvidence(t *testing.T) {
	r, g := fixtures()
	for _, tc := range []struct {
		name, engine, old, replacement string
	}{
		{"missing Rattler row", rattler, "Decode 1000000 8000000\n", ""},
		{"duplicate Rattler key", rattler, "Encode", "Decode"},
		{"unknown Rattler key", rattler, "Lookup/hit/1 ", "Lookup/hit/8 "},
		{"wrong fixed count", rattler, "5010000 ", "5000000 "},
		{"zero loops", rattler, "1000000 ", "0 "},
		{"zero elapsed", rattler, "8000000", "0"},
		{"fractional elapsed", rattler, "8000000", "4.5"},
		{"overflow", rattler, "8000000", "18446744073709551616"},
		{"extra field", rattler, "8000000", "8000000 extra"},
		{"extra output", rattler, "Encode", "warning\nEncode"},
		{"wrong package", oracle, "rattler-arp/oracle", "rattler-arp/other"},
		{"missing Go benchmark", oracle, "BenchmarkEncode\t25000000 4.000 ns/op 7000.00 MB/s 0 B/op 0 allocs/op\n", ""},
		{"duplicate Go key", oracle, "BenchmarkEncode", "BenchmarkDecode"},
		{"unknown Go key", oracle, "BenchmarkEncode", "BenchmarkOther"},
		{"wrong CPU count", oracle, "BenchmarkEncode", "BenchmarkEncode-8"},
		{"zero iterations", oracle, "25000000", "0"},
		{"invalid time", oracle, "4.000", "NaN"},
		{"infinite time", oracle, "4.000", "+Inf"},
		{"negative time", oracle, "4.000", "-0.2"},
		{"wrong units", oracle, "ns/op", "ms/op"},
		{"invalid throughput", oracle, "7000.00 MB/s", "NaN MB/s"},
		{"missing bytes", oracle, "0 B/op ", ""},
		{"fractional bytes", oracle, "0 B/op", "1.5 B/op"},
		{"negative allocations", oracle, "0 allocs/op", "-1 allocs/op"},
		{"missing PASS", oracle, "PASS\n", ""},
		{"failed Go trial", oracle, "PASS", "FAIL"},
		{"truncated Go result", oracle, "3.028s", ""},
		{"cached Go trial", oracle, "3.028s", "(cached)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := r
			if tc.engine == oracle {
				raw = g
			}
			bad := strings.Replace(raw, tc.old, tc.replacement, 1)
			if bad == raw {
				t.Fatal("test did not alter input")
			}
			if _, err := parse(tc.engine, bad); err == nil {
				t.Fatal("accepted invalid trial")
			}
		})
	}
}

func TestReportUsesPairedRatios(t *testing.T) {
	var pairs []pair
	for _, times := range [][2]float64{{10, 1}, {9, 9}, {30, 10}} {
		p := pair{rattler: {}, oracle: {}}
		for _, w := range workloads {
			p[rattler][w.name] = sample{ns: times[0]}
			p[oracle][w.name] = sample{ns: times[1], bytes: 16, allocs: 1}
		}
		pairs = append(pairs, p)
	}
	got := report(pairs)
	want := "| Encode | 10.000 [9.000, 30.000] | 9.000 [1.000, 10.000] | 3.000 [1.000, 10.000] | 16.000 [16.000, 16.000] | 1.000 [1.000, 1.000] |"
	if !strings.Contains(got, want) || strings.Count(got, "| Lookup/") != 20 || strings.Count(got, "| Decode |") != 1 {
		t.Fatalf("unexpected report:\n%s", got)
	}
	if got := summary([]float64{5, 3, 2, 1}); got != "2.500 [1.000, 5.000]" {
		t.Fatalf("even median: %s", got)
	}
}
