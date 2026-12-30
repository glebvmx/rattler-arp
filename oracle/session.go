package oracle

import "maps"

// Only the adapter may issue these control events.
const (
	SessionBind  uint8 = 16
	SessionFence uint8 = 17
)

// Session identifies one interface lifetime. A VLAN, IP and MAC can all
// recur at the same interface index after deletion.
type Session struct {
	Generation uint64
	Active     bool
	Local      Key
	MAC        uint64
}

// SessionStep starts from a zero Session. A new binding retires the previous
// lifetime even when the new identity is invalid. A fence takes effect even
// if its timestamp regresses. Neither operation transfers policy or cache rows.
func SessionStep(s State, q Session, g uint64, e Event) (State, Session, Action) {
	switch {
	case e.Kind == SessionBind && g > q.Generation:
		q = Session{
			Generation: g, Local: e.Key, MAC: e.MAC,
			Active: e.Now >= s.Now && e.Key.valid() && validMAC(e.MAC) && len(e.Data) == 0,
		}
		s.Now, s.Cache, s.Trusted = max(s.Now, e.Now), nil, nil
		if !q.Active {
			return s, q, Action{Kind: actionRejected}
		}
		return s, q, Action{Kind: actionOK}
	case e.Kind == SessionFence && g == q.Generation:
		q.Active = false
		s.Now, s.Cache, s.Trusted = max(s.Now, e.Now), nil, nil
		return s, q, Action{Kind: actionOK}
	case q.Active && g == q.Generation && e.Key.Interface == q.Local.Interface && e.Key.VLAN == q.Local.VLAN:
		frame := e.Kind == eventFrameRequest || e.Kind == eventFrameReceive
		if e.Kind == eventLookup || (frame && e.Key == q.Local && e.MAC == q.MAC) {
			next, a := Step(s, e)
			return next, q, a
		}
	}
	// Events outside the session cannot advance its clock.
	s.Cache, s.Trusted = maps.Clone(s.Cache), maps.Clone(s.Trusted)
	return s, q, Action{Kind: actionRejected}
}
