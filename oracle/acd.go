package oracle

import (
	"encoding/binary"
	"maps"
)

const (
	eventACDBegin = 11
	eventACDPoll  = 12
	eventACDReset = 14
	actionDefend  = 9
)

// ACD tracks one local interface, VLAN and MAC. Phases 1 through 4 are
// tentative. The candidate becomes usable on the first announcement (phase 5).
type ACD struct {
	Key       Key
	MAC       uint64
	Phase     uint8
	At        uint64
	Wait      uint16
	Conflicts uint8
	RateAt    uint64
	Defended  bool
	DefenseAt uint64
}

func acdDue(now, at, delay uint64) bool {
	return now >= at && now-at >= delay
}

// EndpointStep is the compatibility name for the ACD transition.
func EndpointStep(s State, q ACD, e Event) (State, ACD, Action) {
	return ACDStep(s, q, e)
}

// ACDStep consumes a single event with time and caller-supplied jitter in ms.
// A link reset leaves the cache and the conflict rate limit intact.
func ACDStep(s State, q ACD, e Event) (State, ACD, Action) {
	s.Cache = maps.Clone(s.Cache)
	s.Trusted = maps.Clone(s.Trusted)
	reject := Action{Kind: actionRejected}
	if e.Now < s.Now {
		return s, q, reject
	}
	s.Now = e.Now
	if !e.Key.valid() || !validMAC(e.MAC) || e.MAC != q.MAC ||
		e.Key.Interface != q.Key.Interface || e.Key.VLAN != q.Key.VLAN ||
		(e.Kind != eventACDBegin && e.Key.IP != q.Key.IP) {
		return s, q, reject
	}

	var action Action
	switch e.Kind {
	case eventACDBegin, eventACDPoll:
		if len(e.Data) != 2 {
			return s, q, reject
		}
		jitter := binary.BigEndian.Uint16(e.Data)
		if jitter > 1000 {
			return s, q, reject
		}
		if e.Kind == eventACDBegin {
			if q.Phase != 0 || (q.Conflicts >= 10 && !acdDue(s.Now, q.RateAt, 60000)) {
				return s, q, reject
			}
			q.Key, q.Phase, q.At, q.Wait = e.Key, 1, s.Now, jitter
			q.RateAt, q.Defended, q.DefenseAt = s.Now, false, 0
		} else {
			action = q.poll(s.Now, jitter)
		}
	case eventACDReset:
		if len(e.Data) != 0 {
			return s, q, reject
		}
		q.reset(s.Now)
	case eventFrameReceive:
		action = q.observe(&s, e)
	default:
		return s, q, reject
	}
	return s, q, action
}

func (q *ACD) reset(now uint64) {
	q.Phase, q.At, q.Wait = 0, now, 0
	q.Defended, q.DefenseAt = false, 0
}

func (q ACD) broadcast(kind uint8) Action {
	p := Packet{Op: arpRequest, SHA: q.MAC, SPA: q.Key.IP, TPA: q.Key.IP}
	if kind == actionSendRequest {
		p.SPA = 0
	}
	frame, err := EncodeFrame(p, q.Key.VLAN)
	if err != nil {
		return Action{Kind: actionRejected}
	}
	return Action{Kind: kind, Data: frame}
}

func (q *ACD) poll(now uint64, jitter uint16) Action {
	if q.Phase == 0 || q.Phase > 6 {
		return Action{Kind: actionRejected}
	}
	if q.Phase == 6 || !acdDue(now, q.At, uint64(q.Wait)) {
		return Action{}
	}
	q.Phase++
	q.At = now
	if q.Phase == 2 {
		q.RateAt = now
	}
	switch q.Phase {
	case 2, 3:
		q.Wait = 1000 + jitter
	case 4, 5:
		q.Wait = 2000
	case 6:
		q.Wait = 0
	}
	if q.Phase <= 4 {
		return q.broadcast(actionSendRequest)
	}
	return q.broadcast(actionSendAnnouncement)
}

func (q *ACD) conflict(now uint64) Action {
	if q.Conflicts < 10 {
		q.Conflicts++
	}
	q.RateAt = now
	if q.Phase <= 4 || (q.Defended && !acdDue(now, q.DefenseAt, 10000)) {
		q.reset(now)
		return Action{Kind: actionConflict}
	}
	q.Defended, q.DefenseAt = true, now
	return q.broadcast(actionDefend)
}

func (q *ACD) observe(s *State, e Event) Action {
	if q.Phase == 0 || q.Phase > 6 {
		return Action{Kind: actionRejected}
	}
	p, broadcast, err := decodeEnvelope(e.Data, q.MAC, q.Key.VLAN)
	if err != nil {
		return Action{Kind: actionRejected}
	}
	if p.SPA == 0 {
		if p.Op != arpRequest || !broadcast || p.TPA != q.Key.IP {
			return Action{Kind: actionRejected}
		}
		if p.SHA == q.MAC {
			return Action{}
		}
		if q.Phase <= 4 {
			return q.conflict(s.Now)
		}
		return q.reply(e, p)
	}
	if p.SPA == q.Key.IP && (q.Phase <= 4 || p.SHA != q.MAC) {
		return q.conflict(s.Now)
	}
	if q.Phase <= 4 {
		return Action{}
	}
	a := s.apply(e)
	if a.Kind == actionRejected && p.Op == arpRequest && p.TPA == q.Key.IP && p.SPA != q.Key.IP && validIP(p.SPA) {
		sender := q.Key
		sender.IP = p.SPA
		row := s.Cache[sender]
		if s.permitted(sender, p.SHA) && (!row.Static || row.MAC == p.SHA) {
			return q.reply(e, p)
		}
	}
	return a
}

func (q ACD) reply(e Event, p Packet) Action {
	return e.send(actionSendReply, Packet{Op: arpReply, SHA: q.MAC, SPA: q.Key.IP, THA: p.SHA, TPA: p.SPA})
}
