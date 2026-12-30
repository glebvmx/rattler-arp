package simulator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"slices"

	"github.com/glebvmx/rattler-arp/oracle"
)

// CoreCapture carries decisions recorded independently of the candidate.
// Source describes provenance supplied by the caller. It is not an attestation.
type CoreCapture struct {
	Source   string
	Trace    CoreTrace
	Expected []oracle.CoreResult
}

// Check the JSON shape before allocating variable-length records. Every
// field must be explicit, including zero IDs, false policy and empty arrays.
// encoding/json alone merges duplicate keys and accepts missing fields.
func checkField(d *json.Decoder, name string, typ reflect.Type) error {
	token, err := d.Token()
	if err != nil {
		return err
	}
	switch typ.Kind() {
	case reflect.Struct:
		if token != json.Delim('{') {
			return fmt.Errorf("expected object for %s", name)
		}
		seen := make(map[string]bool, typ.NumField())
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			k, ok := key.(string)
			field, found := typ.FieldByName(k)
			if !ok || !found || seen[k] {
				return fmt.Errorf("unknown or duplicate field in %s", name)
			}
			seen[k] = true
			if err := checkField(d, k, field.Type); err != nil {
				return err
			}
		}
		if len(seen) != typ.NumField() {
			return fmt.Errorf("incomplete %s", name)
		}
		_, err = d.Token()
		return err
	case reflect.Slice:
		// Go serializes nil payloads and empty policy snapshots as null.
		if token == nil && (name == "Data" || name == "Trusted") {
			return nil
		}
		if typ.Elem().Kind() == reflect.Uint8 {
			data, ok := token.(string)
			if !ok || len(data) > 2732 {
				return fmt.Errorf("expected bounded base64 string for %s", name)
			}
			return nil
		}
		if token != json.Delim('[') {
			return fmt.Errorf("expected array for %s", name)
		}
		limit := map[string]int{"Ports": 32, "Peers": 16, "Events": 4096, "Expected": 4096, "Trusted": 64, "Cancelled": 16}[name]
		for i := 0; d.More(); i++ {
			if i >= limit {
				return fmt.Errorf("too many %s", name)
			}
			if err := checkField(d, name, typ.Elem()); err != nil {
				return fmt.Errorf("%s[%d]: %w", name, i, err)
			}
		}
		_, err = d.Token()
		return err
	default:
		if _, nested := token.(json.Delim); nested || token == nil {
			return fmt.Errorf("expected value for %s", name)
		}
		return nil // The typed decoder checks primitive types and numeric widths.
	}
}

// ReadCoreCapture reads one versioned comparison, never a network stream.
func ReadCoreCapture(r io.Reader) (CoreCapture, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxTraceBytes+1))
	if err != nil {
		return CoreCapture{}, err
	}
	if len(data) > maxTraceBytes {
		return CoreCapture{}, fmt.Errorf("capture exceeds %d bytes", maxTraceBytes)
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var c CoreCapture
	if err := checkField(d, "capture", reflect.TypeOf(c)); err != nil {
		return CoreCapture{}, err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return CoreCapture{}, err
	}
	if err := c.validate(); err != nil {
		return CoreCapture{}, err
	}
	return c, nil
}

func (c CoreCapture) validate() error {
	if c.Source != "synthetic" && c.Source != "sanitized" {
		return fmt.Errorf("unknown capture source")
	}
	if err := c.Trace.Validate(); err != nil {
		return err
	}
	if len(c.Expected) != len(c.Trace.Events) {
		return fmt.Errorf("need one reference result per event")
	}
	for i, want := range c.Expected {
		p := c.Trace.Ports[c.Trace.Events[i].Port]
		if want.Action.Kind > 6 || len(want.Cancelled) != len(p.Peers) || len(want.Action.Data) > 2048 {
			return fmt.Errorf("invalid reference result at event %d", i+1)
		}
	}
	return nil
}

type CoreCounters struct {
	Events, Hits, Misses, Rejected, Conflicts                  int
	Requests, Replies, Replaced, Completed, Cancelled, Pending int
}

type CoreDifference struct {
	Event              int // one-based
	Expected, Proposed oracle.CoreResult
}

type CoreReport struct {
	Source      string
	Shadow      bool
	Ports       []CoreCounters
	Differences []CoreDifference
	Snapshots   []CoreSnapshot
}

// CompareCore emits proposals and telemetry only. The caller never supplies
// a transmit callback, neighbor writer or packet buffer to this adapter.
func CompareCore(ctx context.Context, worker string, c CoreCapture) (CoreReport, error) {
	if err := c.validate(); err != nil {
		return CoreReport{}, err
	}
	steps, err := RunCore(ctx, worker, c.Trace)
	if err != nil {
		return CoreReport{}, err
	}
	report := CoreReport{Source: c.Source, Shadow: true, Ports: make([]CoreCounters, len(c.Trace.Ports)),
		Differences: []CoreDifference{}, Snapshots: steps}
	for i, step := range steps {
		got, want := step.Result, c.Expected[i]
		if got.Action.Kind != want.Action.Kind || got.Action.MAC != want.Action.MAC ||
			!bytes.Equal(got.Action.Data, want.Action.Data) || got.Replaced != want.Replaced ||
			got.Completed != want.Completed || !slices.Equal(got.Cancelled, want.Cancelled) {
			report.Differences = append(report.Differences, CoreDifference{Event: i + 1, Expected: want, Proposed: got})
		}
		p := &report.Ports[step.Port]
		p.Events++
		switch got.Action.Kind {
		case 1:
			p.Hits++
		case 2:
			p.Misses++
		case 3:
			p.Rejected++
		case 4:
			p.Conflicts++
		case 5:
			p.Requests++
		case 6:
			p.Replies++
		}
		if got.Replaced != 0 {
			p.Replaced++
		}
		if got.Completed != 0 {
			p.Completed++
		}
		p.Pending = 0
		for j, slot := range step.Core.Slots {
			if slot.Pending {
				p.Pending++
			}
			if got.Cancelled[j] != 0 {
				p.Cancelled++
			}
		}
	}
	return report, nil
}
