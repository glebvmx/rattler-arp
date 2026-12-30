package oracle

import "maps"

// Lease names one client on one ingress link. Until is an exclusive deadline
// in the same monotonic millisecond timebase as the events.
type Lease struct {
	Key        Key
	MAC, Until uint64
}

// Inspector and State belong to a single VRF, interface and VLAN. Keep the
// configuration fixed for the lifetime of that pair. A trusted ingress skips
// only the DHCP check. Limit counts received frames in each aligned second.
type Inspector struct {
	Local   Key
	MAC     uint64
	Trusted bool
	Limit   uint16
	Window  uint64
	Used    uint16
	Version uint64
	Leases  map[Key]Lease
}

func inspectionState(s State, q Inspector, now uint64) (State, Inspector, bool) {
	s.Cache = maps.Clone(s.Cache)
	s.Trusted = maps.Clone(s.Trusted)
	q.Leases = maps.Clone(q.Leases)
	if now < s.Now {
		return s, q, false
	}
	s.Now = now
	return s, q, q.Local.valid() && validMAC(q.MAC)
}

func (q Inspector) scoped(k Key) bool {
	return k.valid() && k.Interface == q.Local.Interface && k.VLAN == q.Local.VLAN
}

// Publish is reserved for the privileged DHCP binding publisher. Every newer
// snapshot retires the old one, even if validation fails. A rejected newer
// version leaves no leases and requires a higher version to recover.
func Publish(s State, q Inspector, now, version uint64, rows []Lease) (State, Inspector, Action) {
	s, q, ok := inspectionState(s, q, now)
	reject := Action{Kind: actionRejected}
	if !ok || version <= q.Version {
		return s, q, reject
	}
	q.Version, q.Leases = version, nil
	maps.DeleteFunc(s.Cache, func(_ Key, v Entry) bool { return !v.Static })
	if len(rows) > 256 {
		return s, q, reject
	}
	next := make(map[Key]Lease, len(rows))
	var previous uint32
	for _, row := range rows {
		if !q.scoped(row.Key) || row.Key.IP <= previous || row.Key.IP == q.Local.IP ||
			!validMAC(row.MAC) || row.MAC == q.MAC || row.Until <= now {
			return s, q, reject
		}
		next[row.Key] = row
		previous = row.Key.IP
	}
	q.Leases = next
	return s, q, Action{Kind: actionOK}
}

func (q Inspector) admits(k Key, mac, now uint64) bool {
	if q.Trusted {
		return true
	}
	row, ok := q.Leases[k]
	return q.Version != 0 && ok && row.Key == k && row.MAC == mac && now < row.Until
}

// Inspect gates Ethernet receive and lookup on the current binding. Static
// configuration remains an administrative operation. It never grants a lease.
func Inspect(s State, q Inspector, e Event) (State, Inspector, Action) {
	s, q, ok := inspectionState(s, q, e.Now)
	reject := Action{Kind: actionRejected}
	if !ok || !q.scoped(e.Key) {
		return s, q, reject
	}
	switch e.Kind {
	case eventLookup:
		mac, hit := Lookup(s, e.Key, e.Now)
		if !hit || !q.admits(e.Key, mac, e.Now) {
			return s, q, Action{Kind: actionMiss}
		}
		return s, q, Action{Kind: actionHit, MAC: mac}
	case eventConfigureStatic, eventRemoveStatic:
		// The ordinary state transition enforces strict policy.
	case eventFrameReceive:
		if e.Key != q.Local || e.MAC != q.MAC {
			return s, q, reject
		}
		if window := e.Now / 1000; window != q.Window {
			q.Window, q.Used = window, 0
		}
		if q.Used >= q.Limit {
			return s, q, reject
		}
		q.Used++
		p, err := DecodeFrame(e.Data, q.MAC, q.Local.VLAN)
		if err != nil || p.SHA == q.MAC {
			return s, q, reject
		}
		sender := q.Local
		sender.IP = p.SPA
		if !q.admits(sender, p.SHA, e.Now) {
			return s, q, reject
		}
	default:
		return s, q, reject
	}
	action := s.apply(e)
	return s, q, action
}
