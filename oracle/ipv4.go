package oracle

import "maps"

func ipv4Envelope(e Event) bool {
	n := len(e.Data)
	switch e.Kind {
	case eventTick:
		return e.Key == (Key{}) && e.MAC == 0 && n == 0
	case eventLookup, eventRemoveStatic:
		return e.Key.valid() && e.MAC == 0 && n == 0
	case eventConfigureStatic, eventFrameAnnounce:
		return e.Key.valid() && validMAC(e.MAC) && n == 0
	case eventFrameRequest:
		return e.Key.valid() && validMAC(e.MAC) && n == 4
	case eventFrameReceive:
		limit := 1518
		if e.Key.VLAN == untagged {
			limit = 1514
		}
		return e.Key.valid() && validMAC(e.MAC) && n >= 60 && n <= limit
	default:
		return false
	}
}

// IPv4Step accepts canonical Ethernet/IPv4 events. Invalid envelopes leave
// the clock unchanged. Admitted events follow Step's time and policy rules
// even when the target address or frame content is invalid.
func IPv4Step(s State, e Event) (State, Action) {
	if ipv4Envelope(e) {
		return Step(s, e)
	}
	s.Cache = maps.Clone(s.Cache)
	s.Trusted = maps.Clone(s.Trusted)
	return s, Action{Kind: actionRejected}
}
