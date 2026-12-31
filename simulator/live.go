package simulator

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"

	"github.com/glebvmx/rattler-arp/core"
	"github.com/glebvmx/rattler-arp/internal/corewire"
)

// LiveStart opens a cold observation epoch. The first event for every port
// must be its original successful bind. Epoch is independent of Generation.
type LiveStart struct {
	Version uint8
	Epoch   uint64
	Source  string
	Config  core.Config
}

// LiveEvent pairs a copy with its independently observed decision. Sequence
// counts all ports together, starting at one in each epoch.
type LiveEvent struct {
	Epoch, Sequence uint64
	Input           core.Input
	Expected        core.Result
}

// LiveEnd commits to the next unused sequence number before clean EOF.
type LiveEnd struct {
	Epoch, Next uint64
}

// LiveReport deliberately excludes packet bytes, addresses and ticket IDs.
type LiveReport struct {
	Shadow                                   bool
	Status                                   string
	Epoch                                    uint64
	Sequence                                 uint64
	Port                                     uint16
	Next                                     uint64
	Compared, Differences, Losses, Discarded uint64
	Fields                                   []string `json:",omitempty"`
}

// referenceDifferences compares every outcome field including frame padding
// and slot order. Empty byte slices and nil both mean no packet.
func referenceDifferences(got, want core.Result) []string {
	var fields []string
	if got.Action.Kind != want.Action.Kind {
		fields = append(fields, "Action.Kind")
	}
	if got.Action.MAC != want.Action.MAC {
		fields = append(fields, "Action.MAC")
	}
	if !bytes.Equal(got.Action.Data, want.Action.Data) {
		fields = append(fields, "Action.Data")
	}
	if got.Replaced != want.Replaced {
		fields = append(fields, "Replaced")
	}
	if got.Completed != want.Completed {
		fields = append(fields, "Completed")
	}
	if !slices.Equal(got.Cancelled, want.Cancelled) {
		fields = append(fields, "Cancelled")
	}
	return fields
}

func validReference(want core.Result, slots int) bool {
	return want.Action.Kind <= core.SendReply && len(want.Cancelled) == slots && len(want.Action.Data) <= 2048
}

// Select by a required, disjoint field. The second pass checks the complete
// shape, including duplicate keys, case, nulls, integer widths and bounds.
func liveRecord(line []byte) (any, error) {
	var keys map[string]json.RawMessage
	if json.Unmarshal(line, &keys) != nil {
		return nil, errors.New("malformed live JSON")
	}
	var dst any
	switch {
	case keys["Version"] != nil:
		dst = &LiveStart{}
	case keys["Sequence"] != nil:
		dst = &LiveEvent{}
	case keys["Next"] != nil:
		dst = &LiveEnd{}
	default:
		return nil, errors.New("unknown live record")
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber()
	if checkField(d, "live", reflect.TypeOf(dst).Elem()) != nil || json.Unmarshal(line, dst) != nil {
		return nil, errors.New("invalid live record")
	}
	return dst, nil
}

type observer struct {
	worker  string
	runtime *core.Runtime
	ports   []core.Port
	bound   []bool
	report  LiveReport
}

func (o *observer) close() error {
	if o.runtime == nil {
		return nil
	}
	err := o.runtime.Close()
	o.runtime = nil
	return err
}

func (o *observer) start(ctx context.Context, x *LiveStart) error {
	if o.runtime != nil || x.Version != 1 || x.Epoch <= o.report.Epoch || (x.Source != "synthetic" && x.Source != "sanitized") {
		return errors.New("expected a new cold epoch")
	}
	rt, err := core.Open(ctx, o.worker, x.Config)
	if err != nil {
		return fmt.Errorf("opening shadow worker: %w", err)
	}
	o.runtime = rt
	o.ports = x.Config.Ports
	o.bound = make([]bool, len(o.ports))
	o.report.Epoch, o.report.Next, o.report.Status = x.Epoch, 1, "ready"
	return nil
}

func (o *observer) event(ctx context.Context, x *LiveEvent) error {
	r := &o.report
	if r.Epoch == 0 || x.Epoch != r.Epoch || x.Sequence == 0 || x.Sequence == ^uint64(0) {
		return errors.New("unexpected live epoch or sequence")
	}
	i := x.Input.Port
	if corewire.ValidateEvent(x.Input, len(o.ports)) != nil || !validReference(x.Expected, len(o.ports[i].Peers)) {
		return errors.New("invalid input or reference")
	}
	r.Sequence, r.Port = x.Sequence, i
	if o.runtime == nil || x.Sequence != r.Next {
		r.Discarded++
		r.Status = "discarded"
		if o.runtime != nil {
			r.Losses++
			r.Status = "lost"
			return o.close()
		}
		return nil
	}
	if !o.bound[i] && x.Input.Event.Kind != core.Bind {
		return errors.New("port requires initial bind")
	}
	snap, err := o.runtime.Step(ctx, x.Input)
	if err != nil {
		return fmt.Errorf("shadow step: %w", err)
	}
	if !o.bound[i] {
		if !snap.Core.Active || snap.Result.Action.Kind != core.OK || x.Expected.Action.Kind != core.OK {
			return errors.New("unsuccessful initial bind")
		}
		o.bound[i] = true
	}
	r.Fields = referenceDifferences(snap.Result, x.Expected)
	r.Status = "match"
	if len(r.Fields) != 0 {
		r.Differences++
		r.Status = "difference"
	}
	r.Compared++
	r.Next++
	return nil
}

// CompareLive reads LF-terminated JSON records and emits one report per
// record. Callers own the transport and must unblock any blocked Read or
// Write on cancellation. Only a complete report plus nil error is final.
// A gap retires the worker. Only a fresh epoch may resume comparisons.
func CompareLive(ctx context.Context, worker string, in io.Reader, out io.Writer) (LiveReport, error) {
	o := observer{worker: worker, report: LiveReport{Shadow: true}}
	defer o.close()
	reader := bufio.NewReaderSize(in, 64<<10)
	enc := json.NewEncoder(out)
	for line := uint64(1); ; line++ {
		if err := ctx.Err(); err != nil {
			return LiveReport{}, err
		}
		raw, err := reader.ReadSlice('\n')
		if err != nil {
			return LiveReport{}, fmt.Errorf("live line %d: missing, oversized or truncated record: %w", line, err)
		}
		x, err := liveRecord(raw)
		if err != nil {
			return LiveReport{}, fmt.Errorf("live line %d: %w", line, err)
		}
		r := &o.report
		r.Fields, r.Port, r.Sequence = nil, 0, 0
		switch v := x.(type) {
		case *LiveStart:
			err = o.start(ctx, v)
		case *LiveEvent:
			err = o.event(ctx, v)
		case *LiveEnd:
			if o.runtime == nil || v.Epoch != r.Epoch || v.Next != r.Next || slices.Contains(o.bound, false) {
				return LiveReport{}, fmt.Errorf("live line %d: incomplete epoch", line)
			}
			if err = o.close(); err == nil {
				if _, e := reader.ReadByte(); e != io.EOF {
					return LiveReport{}, errors.New("expected EOF after live end")
				}
				r.Status = "complete"
			}
		}
		if err != nil {
			return LiveReport{}, fmt.Errorf("live line %d: %w", line, err)
		}
		if err := ctx.Err(); err != nil {
			return LiveReport{}, err
		}
		if err := enc.Encode(r); err != nil {
			return LiveReport{}, err
		}
		if r.Status == "complete" {
			return *r, nil
		}
	}
}
