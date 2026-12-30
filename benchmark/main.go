// Command benchmark runs paired measurements from the repository root.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
)

const (
	rattler = "rattler"
	oracle  = "go"
)

type pair map[string]trial

func main() {
	worker := flag.String("worker", os.Getenv("ARP_WORKER"), "path to the Rattler ARP worker")
	logs := flag.String("logs", "", "new or empty directory for all raw trial logs")
	rounds := flag.Int("rounds", 7, "number of measured pairs after one warmup pair")
	flag.Parse()
	if *worker == "" || *logs == "" || *rounds < 1 || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: go run ./benchmark -worker PATH -logs DIR [-rounds N]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, *worker, *logs, *rounds); err != nil {
		fmt.Fprintln(os.Stderr, "benchmark:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, worker, logs string, rounds int) error {
	if err := os.MkdirAll(logs, 0o755); err != nil {
		return err
	}
	files, err := os.ReadDir(logs)
	if err != nil {
		return err
	}
	if len(files) != 0 {
		return fmt.Errorf("log directory %q must be empty", logs)
	}
	order := []string{rattler, oracle}
	var pairs []pair
	for round := 0; round <= rounds; round++ {
		p := pair{}
		for _, engine := range order {
			path := filepath.Join(logs, fmt.Sprintf("%02d-%s.log", round, engine))
			result, err := measure(ctx, engine, worker, path)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			p[engine] = result
		}
		if round != 0 {
			pairs = append(pairs, p)
		}
		slices.Reverse(order)
	}
	_, err = fmt.Print(report(pairs))
	return err
}

func measure(ctx context.Context, engine, worker, path string) (trial, error) {
	var cmd *exec.Cmd
	if engine == oracle {
		cmd = exec.CommandContext(ctx, "go", "test", "./oracle", "-run", "^$", "-bench", ".", "-benchtime=100ms", "-count=1", "-cpu=1")
	} else {
		cmd = exec.CommandContext(ctx, worker, "--bench")
	}
	log, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	cmd.Stdout, cmd.Stderr = log, log
	runErr := cmd.Run()
	closeErr := log.Close()
	if runErr != nil {
		return nil, runErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parse(engine, string(raw))
}

func summary(v []float64) string {
	slices.Sort(v)
	n := len(v)
	median := (v[(n-1)/2] + v[n/2]) / 2
	return fmt.Sprintf("%.3f [%.3f, %.3f]", median, v[0], v[n-1])
}

func report(pairs []pair) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Paired ARP microbenchmarks\n\n%d measured pairs after one warmup pair. ", len(pairs))
	b.WriteString("The warmup runs Rattler first. Each subsequent pair reverses the order. ")
	b.WriteString("Go uses one CPU and a 100 ms benchmark target. Rattler uses fixed iteration counts.\n\n")
	b.WriteString("Each cell gives the median [minimum, maximum]. Ratios divide Rattler time by Go time within each pair.\n\n")
	b.WriteString("| Workload | Rattler ns/op | Go ns/op | Rattler/Go | Go B/op | Go allocs/op |\n")
	b.WriteString("|---|---:|---:|---:|---:|---:|\n")
	for _, job := range workloads {
		var rt, gt, ratios, bytes, allocs []float64
		for _, p := range pairs {
			r, g := p[rattler][job.name], p[oracle][job.name]
			rt = append(rt, r.ns)
			gt = append(gt, g.ns)
			ratios = append(ratios, r.ns/g.ns)
			bytes = append(bytes, float64(g.bytes))
			allocs = append(allocs, float64(g.allocs))
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", job.name, summary(rt), summary(gt), summary(ratios), summary(bytes), summary(allocs))
	}
	return b.String()
}
