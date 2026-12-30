package oracle

import "maps"

// ProxyRule authorizes one target IP on one ingress interface and VLAN.
// The route owner supplies the current VRF, egress and selected prefix length.
// It must clear Unicast for directed broadcasts and other non-forwardable
// destinations. A prefix never grants permission for additional targets.
type ProxyRule struct {
	Enabled bool
	VRF     uint32
	Target  Key
	Egress  uint32
	Prefix  uint8
	Unicast bool
}

// ProxyStep evaluates an Ethernet request against an explicit rule in the
// caller's VRF. It never learns or refreshes a binding. As in Step, a rejected
// event can advance time and the returned maps are independent of the inputs.
func ProxyStep(s State, vrf uint32, r ProxyRule, e Event) (State, Action) {
	s.Cache = maps.Clone(s.Cache)
	s.Trusted = maps.Clone(s.Trusted)
	reject := Action{Kind: actionRejected}
	if e.Now < s.Now {
		return s, reject
	}
	s.Now = e.Now
	if e.Kind != eventFrameReceive || !e.Key.valid() || !r.Enabled || r.VRF != vrf ||
		!r.Unicast || r.Prefix == 0 || r.Prefix > 32 || r.Egress == 0 || r.Egress == e.Key.Interface {
		return s, reject
	}
	p, err := DecodeFrame(e.Data, e.MAC, e.Key.VLAN)
	if err != nil || p.Op != arpRequest || p.SHA == e.MAC || !validIP(p.SPA) || !validIP(p.TPA) ||
		p.SPA == p.TPA || p.SPA == e.Key.IP || p.TPA == e.Key.IP {
		return s, reject
	}
	target, sender := e.Key, e.Key
	target.IP, sender.IP = p.TPA, p.SPA
	if target != r.Target || !s.permitted(sender, p.SHA) {
		return s, reject
	}
	if entry := s.Cache[sender]; entry.Static && entry.MAC != p.SHA {
		return s, reject
	}
	return s, e.send(actionSendReply, Packet{Op: arpReply, SHA: e.MAC, SPA: p.TPA, THA: p.SHA, TPA: p.SPA})
}
