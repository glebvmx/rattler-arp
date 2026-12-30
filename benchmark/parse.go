package main

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const oraclePackage = "github.com/glebvmx/rattler-arp/oracle"

type workload struct {
	name  string
	loops uint64
}

// Match the workload names and fixed loop counts in wire/src/main.rt.
var workloads = func() []workload {
	all := []workload{{"Encode", 1000000}, {"Decode", 1000000}}
	for _, n := range []uint64{1, 16, 64, 256, 1024} {
		for _, mode := range []string{"hit", "miss", "expired", "strict_hit"} {
			all = append(all, workload{fmt.Sprintf("Lookup/%s/%d", mode, n), 10000 + 5000000/n})
		}
	}
	return all
}()

type sample struct {
	loops, bytes, allocs uint64
	ns                   float64
}

type trial map[string]sample

func parse(engine, raw string) (trial, error) {
	var rows [][]string
	for line := range strings.Lines(raw) {
		if fields := strings.Fields(line); len(fields) != 0 {
			rows = append(rows, fields)
		}
	}
	if engine == oracle {
		var err error
		rows, err = goRows(rows)
		if err != nil {
			return nil, err
		}
	} else if engine != rattler {
		return nil, fmt.Errorf("unknown engine %q", engine)
	}
	if len(rows) != len(workloads) {
		return nil, fmt.Errorf("got %d workloads, want %d", len(rows), len(workloads))
	}
	results := trial{}
	for _, fields := range rows {
		name := fields[0]
		var m sample
		var ok bool
		if engine == oracle {
			if !strings.HasPrefix(name, "Benchmark") {
				return nil, fmt.Errorf("expected a Go benchmark, got %q", name)
			}
			name = strings.TrimSuffix(strings.TrimPrefix(name, "Benchmark"), "-1")
			m, ok = goSample(fields)
		} else {
			m, ok = rattlerSample(fields)
		}
		if !ok {
			return nil, fmt.Errorf("invalid measurement for %q", name)
		}
		if _, exists := results[name]; exists {
			return nil, fmt.Errorf("duplicate workload %q", name)
		}
		results[name] = m
	}
	for _, job := range workloads {
		m, ok := results[job.name]
		if !ok {
			return nil, fmt.Errorf("missing workload %q", job.name)
		}
		if engine == rattler && m.loops != job.loops {
			return nil, fmt.Errorf("%s has %d iterations, want %d", job.name, m.loops, job.loops)
		}
	}
	return results, nil
}

func rattlerSample(f []string) (sample, bool) {
	if len(f) != 3 {
		return sample{}, false
	}
	loops, err1 := strconv.ParseUint(f[1], 10, 64)
	total, err2 := strconv.ParseUint(f[2], 10, 64)
	if err1 != nil || err2 != nil || loops == 0 || total == 0 {
		return sample{}, false
	}
	return sample{loops: loops, ns: float64(total) / float64(loops)}, true
}

func goRows(rows [][]string) ([][]string, error) {
	n := len(rows)
	if n < 5 || len(rows[0]) != 2 || rows[0][0] != "goos:" || len(rows[1]) != 2 || rows[1][0] != "goarch:" ||
		len(rows[2]) != 2 || rows[2][0] != "pkg:" || rows[2][1] != oraclePackage {
		return nil, fmt.Errorf("missing or unexpected Go benchmark header")
	}
	last := rows[n-1]
	if len(rows[n-2]) != 1 || rows[n-2][0] != "PASS" || len(last) != 3 || last[0] != "ok" || last[1] != oraclePackage {
		return nil, fmt.Errorf("missing successful Go test result")
	}
	if d, err := time.ParseDuration(last[2]); err != nil || d <= 0 {
		return nil, fmt.Errorf("invalid Go test duration")
	}
	rows = rows[3 : n-2]
	if len(rows) > 0 && rows[0][0] == "cpu:" {
		rows = rows[1:]
	}
	return rows, nil
}

func positive(s string) (float64, bool) {
	n, err := strconv.ParseFloat(s, 64)
	return n, err == nil && n > 0 && !math.IsInf(n, 0)
}

func goSample(f []string) (sample, bool) {
	n := len(f)
	if (n != 8 && n != 10) || f[3] != "ns/op" || f[n-3] != "B/op" || f[n-1] != "allocs/op" {
		return sample{}, false
	}
	if n == 10 {
		if _, ok := positive(f[4]); !ok || f[5] != "MB/s" {
			return sample{}, false
		}
	}
	loops, err1 := strconv.ParseUint(f[1], 10, 64)
	ns, ok := positive(f[2])
	bytes, err2 := strconv.ParseUint(f[n-4], 10, 64)
	allocs, err3 := strconv.ParseUint(f[n-2], 10, 64)
	return sample{loops, bytes, allocs, ns}, ok && loops > 0 && err1 == nil && err2 == nil && err3 == nil
}
