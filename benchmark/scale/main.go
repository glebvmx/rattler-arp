// Command scale compares the retained Rattler worker with the Go map oracle.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	sizes   = []int{16, 256, 4096}
	engines = []string{"vector", "indexed", "go"}
	work    = []string{"hit", "miss", "strict-hit", "collision-hit", "replace"}
)

const rounds = 3

type row struct {
	samples, p50, p99, loops, elapsed, checksum uint64
}

type result struct {
	before, after uint64
	rows          []row
}

func parse(raw []byte, size int) (result, error) {
	in := bytes.NewReader(raw)
	var r result
	if _, err := fmt.Fscan(in, &r.before, &r.after); err != nil || r.before == 0 || r.after <= r.before {
		return result{}, fmt.Errorf("missing or invalid resident sizes")
	}
	for mode, label := range work {
		var id int
		var v row
		_, err := fmt.Fscan(in, &id, &v.samples, &v.p50, &v.p99, &v.loops, &v.elapsed, &v.checksum)
		samples, loops := uint64(8192), uint64(32768)
		// Each odd-stride sweep visits each row exactly once for these powers of two.
		want := (samples + loops) * (2*0x020000000001 + uint64(size-1)) / 2
		switch label {
		case "miss":
			want = 0
		case "replace":
			samples, loops, want = 512, 512, 1024 // two passes returning 1 + actionOK
		}
		if err != nil || id != mode || v.samples != samples || v.loops != loops ||
			v.p50 == 0 || v.p99 < v.p50 || v.elapsed == 0 || v.checksum != want {
			return result{}, fmt.Errorf("invalid %s measurement %+v, expected checksum %d", label, v, want)
		}
		r.rows = append(r.rows, v)
	}
	var extra string
	if _, err := fmt.Fscan(in, &extra); err != io.EOF {
		return result{}, fmt.Errorf("extra worker output")
	}
	return r, nil
}

func measure(ctx context.Context, worker string, engine, sizeID int) (result, error) {
	var cmd *exec.Cmd
	if engines[engine] == "go" {
		// Give the Go map the same fresh-process RSS baseline as each worker.
		self, err := os.Executable()
		if err != nil {
			return result{}, err
		}
		cmd = exec.CommandContext(ctx, self, "-map", strconv.Itoa(sizes[sizeID]))
	} else {
		cmd = exec.CommandContext(ctx, worker, "--scale")
		cmd.Stdin = bytes.NewReader([]byte{byte(engine), byte(sizeID)})
	}
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return result{}, err
	}
	return parse(out, sizes[sizeID])
}

func median(values []uint64) uint64 {
	slices.Sort(values)
	return values[len(values)/2]
}

func run(ctx context.Context, worker string, log io.Writer) (string, error) {
	var report strings.Builder
	fmt.Fprint(&report, "# Single-core ARP cache measurements\n\nMedian of three rotated rounds. See [method](README.md).\n\n")
	fmt.Fprint(&report, "| Rows | Operation | Engine | p50 ns | p99 ns | Mops/s | RSS KiB/table |\n|---:|---|---|---:|---:|---:|---:|\n")
	if _, err := fmt.Fprintln(log, "round\tengine\trows\toperation\tsamples\tp50_ns\tp99_ns\tloops\telapsed_ns\tchecksum\tbefore_KiB\tafter_KiB\tcopies"); err != nil {
		return "", err
	}
	for id, n := range sizes {
		trials := make([][]result, len(engines))
		copies := 131072 / n
		for round := range rounds {
			for j := range engines {
				engine := (round + j) % len(engines)
				r, err := measure(ctx, worker, engine, id)
				if err != nil {
					return "", fmt.Errorf("round %d, %s, %d rows: %w", round+1, engines[engine], n, err)
				}
				trials[engine] = append(trials[engine], r)
				for mode, v := range r.rows {
					if _, err := fmt.Fprintf(log, "%d\t%s\t%d\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n",
						round+1, engines[engine], n, work[mode], v.samples, v.p50, v.p99, v.loops, v.elapsed, v.checksum, r.before, r.after, copies); err != nil {
						return "", err
					}
				}
			}
		}
		for mode, label := range work {
			for engine, group := range trials {
				var p50, p99, elapsed, rss []uint64
				for _, r := range group {
					v := r.rows[mode]
					p50 = append(p50, v.p50)
					p99 = append(p99, v.p99)
					elapsed = append(elapsed, v.elapsed)
					rss = append(rss, r.after-r.before)
				}
				fmt.Fprintf(&report, "| %d | %s | %s | %d | %d | %.4f | %.2f |\n",
					n, label, engines[engine], median(p50), median(p99),
					float64(group[0].rows[mode].loops)*1000/float64(median(elapsed)), float64(median(rss))/float64(copies))
			}
		}
	}
	return report.String(), nil
}

func main() {
	logPath := flag.String("log", "", "new per-trial TSV file")
	mapSize := flag.Int("map", 0, "internal Go child table size")
	flag.Parse()
	if slices.Contains(sizes, *mapSize) && *logPath == "" && flag.NArg() == 0 {
		measureMap(*mapSize)
		return
	}
	worker := os.Getenv("ARP_WORKER")
	if *logPath == "" || worker == "" || *mapSize != 0 || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: ARP_WORKER=/absolute/path go run ./benchmark/scale -log NEWFILE")
		os.Exit(2)
	}
	log, err := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	report, err := run(ctx, worker, log)
	if closeErr := log.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Print(report)
}
