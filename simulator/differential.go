package simulator

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/glebvmx/rattler-arp/core"
)

// DifferentialReport binds a completed comparison to the exact input bytes.
// Source is the producer's declaration. It does not establish provenance.
type DifferentialReport struct {
	Shadow                              bool
	Source, CaptureSHA256, WorkerSHA256 string
	Compared                            int
	Differences                         []DecisionDifference
}

// DecisionDifference locates a disagreement without logging the frame,
// addresses, ticket IDs or cache. Event is one-based, Port is zero-based.
type DecisionDifference struct {
	Event                                int
	Port                                 uint16
	Kind, ExpectedAction, ProposedAction uint8
	Fields                               []string
}

// CompareDifferential compares a bounded version 1 capture against a fresh
// SDK session. Step also checks each snapshot against the independent Go
// transition. No report is returned on input, worker or shutdown failure.
func CompareDifferential(ctx context.Context, worker string, in io.Reader) (DifferentialReport, error) {
	h := sha256.New()
	c, err := ReadCoreCapture(io.TeeReader(in, h))
	if err != nil {
		return DifferentialReport{}, errors.New("invalid differential capture")
	}
	t := c.Trace
	seen := make([]bool, len(t.Ports))
	for i, x := range t.Events {
		if !seen[x.Port] && x.Event.Kind != core.Bind {
			return DifferentialReport{}, fmt.Errorf("event %d: expected initial bind", i+1)
		}
		seen[x.Port] = true
	}
	for i, ok := range seen {
		if !ok {
			return DifferentialReport{}, fmt.Errorf("port %d: missing initial bind", i)
		}
	}
	rt, err := core.Open(ctx, worker, core.Config{TTL: t.TTL, Capacity: t.Capacity, Ports: t.Ports})
	if err != nil {
		return DifferentialReport{}, err
	}
	defer rt.Close()
	report := DifferentialReport{Shadow: true, Source: c.Source, CaptureSHA256: fmt.Sprintf("%x", h.Sum(nil)), WorkerSHA256: core.WorkerSHA256, Differences: []DecisionDifference{}}
	for i, x := range t.Events {
		s, err := rt.Step(ctx, x)
		if err != nil {
			if ctx.Err() != nil {
				return DifferentialReport{}, ctx.Err()
			}
			// Worker diagnostics can include packet contents.
			return DifferentialReport{}, fmt.Errorf("event %d: worker verification failed", i+1)
		}
		want := c.Expected[i]
		if fields := referenceDifferences(s.Result, want); len(fields) > 0 {
			report.Differences = append(report.Differences, DecisionDifference{
				Event: i + 1, Port: x.Port, Kind: x.Event.Kind, ExpectedAction: want.Action.Kind,
				ProposedAction: s.Result.Action.Kind, Fields: fields,
			})
		}
		report.Compared++
	}
	if err := rt.Close(); err != nil {
		return DifferentialReport{}, errors.New("worker shutdown failed")
	}
	if err := ctx.Err(); err != nil {
		return DifferentialReport{}, err
	}
	return report, nil
}
