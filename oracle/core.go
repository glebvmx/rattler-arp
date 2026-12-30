package oracle

import (
	"encoding/binary"
	"maps"
	"slices"
)

// These inputs come only from the serialized control plane.
const (
	CoreBind   uint8 = 18
	CoreUpdate uint8 = 19
	CoreFence  uint8 = 20
)

// CorePort fixes the scope and the order of the resolver slots for a trace.
type CorePort struct {
	VRF       uint32
	Interface uint32
	VLAN      uint16
	Peers     []uint32
}

type CoreBinding struct {
	IP  uint32
	MAC uint64
}

type CoreEvent struct {
	Port                 uint16
	VRF                  uint32
	Generation, Revision uint64
	Strict               bool
	Trusted              []CoreBinding
	Event                Event
}

type Core struct {
	VRF                  uint32
	Generation, Revision uint64
	Active               bool
	Local                Key
	MAC                  uint64
	Slots                []Slot
}

type CoreResult struct {
	Action              Action
	Replaced, Completed uint64
	Cancelled           []uint64 // One ticket per slot, zero if none.
}

// NewCore starts an inactive endpoint with a fixed resolver budget.
func NewCore(p CorePort) Core {
	q := Core{
		VRF:   p.VRF,
		Local: Key{Interface: p.Interface, VLAN: p.VLAN},
		Slots: make([]Slot, len(p.Peers)),
	}
	for i, ip := range p.Peers {
		q.Slots[i].Key = Key{Interface: p.Interface, VLAN: p.VLAN, IP: ip}
	}
	return q
}

// CoreStep returns proposals only. The caller validates the port definitions
// and trusted snapshots, selects the State and Core pair by x.Port and retains
// both returned values even on rejection.
func CoreStep(s State, q Core, x CoreEvent) (State, Core, CoreResult) {
	e := x.Event
	q.Slots = slices.Clone(q.Slots)
	r := CoreResult{Cancelled: make([]uint64, len(q.Slots))}
	scope := x.VRF == q.VRF && e.Key.Interface == q.Local.Interface && e.Key.VLAN == q.Local.VLAN
	current := scope && q.Active && x.Generation == q.Generation && x.Revision == q.Revision
	bind := scope && e.Kind == CoreBind && x.Generation > q.Generation && x.Revision != 0
	update := scope && e.Kind == CoreUpdate && q.Active && x.Generation == q.Generation && x.Revision > q.Revision
	if bind || update || (current && e.Kind == CoreFence) {
		// Drain before validating a newer configuration. A failed update
		// consumes its epoch and cannot restore the previous policy.
		for i, v := range q.Slots {
			if v.Pending {
				r.Cancelled[i] = v.High
			}
			q.Slots[i].Pending, q.Slots[i].Attempts = false, 0
		}
		s.Cache, s.Trusted, s.Strict = nil, nil, false
		q.Active = false
		oldNow := s.Now
		s.Now = max(oldNow, e.Now)
		if e.Kind == CoreFence {
			return s, q, r
		}
		q.Generation, q.Revision = x.Generation, x.Revision
		q.Local, q.MAC = e.Key, e.MAC
		if e.Now < oldNow || !q.Local.valid() || !validMAC(q.MAC) || len(e.Data) != 0 {
			r.Action.Kind = actionRejected
			return s, q, r
		}
		q.Active, s.Strict = true, x.Strict
		s.Trusted = make(map[Key]uint64, len(x.Trusted))
		for _, b := range x.Trusted {
			k := q.Local
			k.IP = b.IP
			s.Trusted[k] = b.MAC
		}
		return s, q, r
	}

	if current {
		switch e.Kind {
		case eventTick, eventLookup, eventConfigureStatic, eventRemoveStatic:
			s, r.Action = Step(s, e)
			return s, q, r
		case eventFrameReceive:
			if e.Key == q.Local && e.MAC == q.MAC {
				s, r.Action = Step(s, e)
				return s, q, r
			}
		case eventResolve:
			if e.MAC != q.MAC || len(e.Data) != 12 || binary.BigEndian.Uint32(e.Data) != q.Local.IP {
				break
			}
			for i, v := range q.Slots {
				if e.Key == v.Key {
					next, res := Resolve(s, v, e)
					q.Slots[i], r.Action = res.Slot, res.Action
					r.Replaced, r.Completed = res.Replaced, res.Completed
					return next, q, r
				}
			}
		}
	}

	// An out-of-scope delivery cannot advance this port's clock.
	s.Cache, s.Trusted = maps.Clone(s.Cache), maps.Clone(s.Trusted)
	r.Action.Kind = actionRejected
	return s, q, r
}
