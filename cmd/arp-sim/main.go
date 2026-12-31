// Command arp-sim performs differential validation of an ARP worker.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/glebvmx/rattler-arp/simulator"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "arp-sim:", err)
		os.Exit(1)
	}
}

func run() error {
	worker := flag.String("worker", os.Getenv("ARP_WORKER"), "path to the ARP worker executable")
	seed := flag.Uint64("seed", 1, "seed for generated traces")
	steps := flag.Int("steps", simulator.MaxSteps, "total generated events across both policies")
	ipv4 := flag.Bool("ipv4", false, "check a supplied trace with the v1 Ethernet/IPv4 entry point")
	file := flag.String("trace", "", "JSON trace file, or - for stdin")
	flag.Parse()
	if flag.NArg() != 0 || *worker == "" {
		return fmt.Errorf("provide -worker PATH and flags only (see -help)")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if *ipv4 && *file == "" {
		return fmt.Errorf("-ipv4 requires -trace")
	}
	if *file != "" {
		var generated bool
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "seed" || f.Name == "steps" {
				generated = true
			}
		})
		if generated {
			return fmt.Errorf("-trace cannot be combined with -seed or -steps")
		}
		f := os.Stdin
		if *file != "-" {
			var err error
			f, err = os.Open(*file)
			if err != nil {
				return err
			}
			defer f.Close()
		}
		trace, err := simulator.ReadTrace(f)
		if err != nil {
			return fmt.Errorf("trace %q: %w", *file, err)
		}
		if *ipv4 {
			actions, err := simulator.RunIPv4(ctx, *worker, trace)
			if err != nil {
				return err
			}
			var counts [8]int
			for _, a := range actions {
				counts[a.Kind]++
			}
			fmt.Printf("PASS ipv4 trace=%q strict=%t events=%d actions=%v\n", *file, trace.Strict, len(actions), counts)
			return nil
		}
		return check(ctx, *worker, fmt.Sprintf("trace=%q", *file), trace)
	}
	if *steps < 1 || *steps > simulator.MaxSteps {
		return fmt.Errorf("-steps must be between 1 and %d", simulator.MaxSteps)
	}
	for i, n := range []int{(*steps + 1) / 2, *steps / 2} {
		if n == 0 {
			continue
		}
		trace, err := simulator.Generate(*seed, n, i == 1)
		if err != nil {
			return err
		}
		tag := fmt.Sprintf("seed=%d total=%d", *seed, *steps)
		if err := check(ctx, *worker, tag, trace); err != nil {
			return err
		}
	}
	return nil
}

func check(ctx context.Context, worker, tag string, trace simulator.Trace) error {
	tag = fmt.Sprintf("%s strict=%t events=%d", tag, trace.Strict, len(trace.Events))
	result, err := simulator.Run(ctx, worker, trace)
	if err != nil {
		return fmt.Errorf("%s: %w", tag, err)
	}
	fmt.Printf("PASS %s actions=%v\n", tag, result.Actions)
	return nil
}
