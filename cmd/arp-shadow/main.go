// Command arp-shadow compares one offline capture against the ARP worker.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/glebvmx/rattler-arp/simulator"
)

func main() {
	worker := flag.String("worker", os.Getenv("ARP_WORKER"), "path to the verified ARP worker")
	flag.Parse()
	if flag.NArg() != 0 || *worker == "" {
		fmt.Fprintln(os.Stderr, "usage: arp-shadow -worker PATH < capture.json")
		os.Exit(2)
	}
	code, err := run(context.Background(), *worker, os.Stdin, os.Stdout)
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
