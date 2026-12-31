// Command arp-shadow compares an offline capture or a stream of copied decisions.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/glebvmx/rattler-arp/simulator"
)

func main() {
	worker := flag.String("worker", os.Getenv("ARP_WORKER"), "path to the verified ARP worker")
	live := flag.Bool("live", false, "compare an ordered JSONL feed of copied events and reference decisions")
	diff := flag.Bool("diff", false, "compare a version 1 capture and report differing decision fields")
	flag.Parse()
	if flag.NArg() != 0 || *worker == "" || (*live && *diff) {
		fmt.Fprintln(os.Stderr, "usage: arp-shadow [-live|-diff] -worker PATH")
		os.Exit(2)
	}
	compare := run
	if *diff {
		compare = runDiff
	}
	if *live || *diff {
		// Handle a closed stdout as an output error in both modes.
		signal.Ignore(syscall.SIGPIPE)
	}
	if *live {
		compare = runLive
	}
	code, err := compare(context.Background(), *worker, os.Stdin, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "arp-shadow:", err)
	}
	os.Exit(code)
}

func run(ctx context.Context, worker string, in io.Reader, out io.Writer) (int, error) {
	c, err := simulator.ReadCoreCapture(in)
	if err != nil {
		return 2, err
	}
	// Keep normal interrupt behavior on blocking stdin and stdout.
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	report, err := simulator.CompareCore(ctx, worker, c)
	stop()
	if err != nil {
		return 2, err
	}
	if err := json.NewEncoder(out).Encode(report); err != nil {
		return 2, err
	}
	if len(report.Differences) > 0 {
		return 1, fmt.Errorf("%d differing events", len(report.Differences))
	}
	return 0, nil
}

func runLive(ctx context.Context, worker string, in io.Reader, out io.Writer) (int, error) {
	report, err := simulator.CompareLive(ctx, worker, in, out)
	if err != nil {
		return 2, err
	}
	if report.Losses != 0 || report.Differences != 0 {
		return 1, fmt.Errorf("%d differing events, %d interruptions, %d discarded events", report.Differences, report.Losses, report.Discarded)
	}
	return 0, nil
}

func runDiff(ctx context.Context, worker string, in io.Reader, out io.Writer) (int, error) {
	report, err := simulator.CompareDifferential(ctx, worker, in)
	if err != nil {
		return 2, err
	}
	if err := json.NewEncoder(out).Encode(report); err != nil {
		return 2, err
	}
	if len(report.Differences) != 0 {
		return 1, fmt.Errorf("%d differing events", len(report.Differences))
	}
	return 0, nil
}
