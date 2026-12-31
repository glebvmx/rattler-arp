package main

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Exercise stdout as file descriptor 1. An io.Pipe cannot deliver SIGPIPE.
func TestLiveBrokenPipe(t *testing.T) {
	if os.Getenv("ARP_TEST_CLOSED_STDOUT") == "1" {
		flag.CommandLine = flag.NewFlagSet("arp-shadow", flag.ExitOnError)
		os.Args = []string{"arp-shadow", "-live"}
		main()
		return
	}
	liveWorker(t)
	input, err := os.Open("../../simulator/sample-live.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	reader.Close()
	defer writer.Close()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestLiveBrokenPipe$")
	cmd.Env = append(os.Environ(), "ARP_TEST_CLOSED_STDOUT=1")
	var diagnostic bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = input, writer, &diagnostic
	err = cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(diagnostic.String(), "broken pipe") {
		t.Fatalf("expected handled stdout failure with exit 2, got %v (%s)", err, diagnostic.String())
	}
}
