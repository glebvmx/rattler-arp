package oracle

import (
	"encoding/binary"
	"maps"
)

const (
	eventTick uint8 = iota
	eventLookup
	eventConfigureStatic
	eventRemoveStatic
	eventRequest
	eventAnnounce
	eventReceive
	eventFrameReceive
	eventFrameRequest
	eventFrameAnnounce
)

const (
	actionOK uint8 = iota
	actionHit
	actionMiss
	actionRejected
	actionConflict
	actionSendRequest
	actionSendReply
	actionSendAnnouncement
)

// Key distinguishes a priority tag (VLAN 0) from an untagged interface (VLAN 65535).
type Key struct {
	Interface uint32
	VLAN      uint16
	IP        uint32
}

type Entry struct {
	MAC    uint64
	At     uint64
	Static bool
}

type State struct {
	Now, TTL uint64
	Capacity uint32
	Strict   bool
	Cache    map[Key]Entry
	Trusted  map[Key]uint64
}

type Event struct {
	Kind uint8
	Now  uint64
	Key  Key
	MAC  uint64
	Data []byte
}

type Action struct {
	Kind uint8
	MAC  uint64
	Data []byte
}

func validIP(ip uint32) bool { return ip > 0 && ip < 0xe0000000 }

func validMAC(mac uint64) bool {
	return mac > 0 && mac < 1<<48 && mac&(1<<40) == 0
}

func (k Key) valid() bool {
	return k.Interface != 0 && validVLAN(k.VLAN) && validIP(k.IP)
}

func (s State) permitted(k Key, mac uint64) bool {
	if !s.Strict {
		return true
	}
	trusted, ok := s.Trusted[k]
	return ok && mac == trusted
}

func (v Entry) expired(now, ttl uint64) bool {
	return !v.Static && (now < v.At || now-v.At >= ttl)
}

// Lookup checks the binding at now without advancing the clock or purging entries.
func Lookup(s State, key Key, now uint64) (uint64, bool) {
	if now < s.Now || !key.valid() {
		return 0, false
	}
	v, ok := s.Cache[key]
	if !ok || v.expired(now, s.TTL) || !s.permitted(key, v.MAC) {
		return 0, false
	}
	return v.MAC, true
}

func (s State) purge(cache map[Key]Entry, scope *Key) {
	maps.DeleteFunc(cache, func(k Key, v Entry) bool {
		sameScope := scope == nil || (k.Interface == scope.Interface && k.VLAN == scope.VLAN)
		return sameScope && v.expired(s.Now, s.TTL)
	})
}

func (s *State) store(k Key, mac uint64, static bool) bool {
	if !static && s.TTL == 0 {
		return false
	}
	remaining := len(s.Cache)
	if _, exists := s.Cache[k]; exists {
		remaining--
	}
	if uint64(remaining) >= uint64(s.Capacity) {
		// Commit the purge only if the new binding fits.
		kept := maps.Clone(s.Cache)
		delete(kept, k)
		s.purge(kept, &k)
		if uint64(len(kept)) >= uint64(s.Capacity) {
			return false
		}
		s.Cache = kept
	}
	if s.Cache == nil {
		s.Cache = make(map[Key]Entry)
	}
	s.Cache[k] = Entry{MAC: mac, At: s.Now, Static: static}
	return true
}

func (e Event) send(kind uint8, p Packet) Action {
	switch e.Kind {
	case eventFrameReceive, eventFrameRequest, eventFrameAnnounce:
		frame, err := EncodeFrame(p, e.Key.VLAN)
		if err != nil {
			return Action{Kind: actionRejected}
		}
		return Action{Kind: kind, Data: frame}
	}
	b, err := Encode(p)
	if err != nil {
		return Action{Kind: actionRejected}
	}
	return Action{Kind: kind, Data: b[:]}
}

func (s *State) receive(e Event) Action {
	var p Packet
	var err error
	if e.Kind == eventFrameReceive {
		p, err = DecodeFrame(e.Data, e.MAC, e.Key.VLAN)
	} else {
		p, err = Decode(e.Data)
	}
	if err != nil || !validMAC(p.SHA) || !validIP(p.SPA) || !validIP(p.TPA) {
		return Action{Kind: actionRejected}
	}
	if p.SPA == e.Key.IP {
		if p.SHA != e.MAC {
			return Action{Kind: actionConflict}
		}
		return Action{Kind: actionRejected}
	}

	sender := e.Key
	sender.IP = p.SPA
	if !s.permitted(sender, p.SHA) {
		return Action{Kind: actionRejected}
	}
	old, present := s.Cache[sender]
	if old.Static && old.MAC != p.SHA {
		return Action{Kind: actionConflict}
	}
	local := p.TPA == e.Key.IP
	if !local && (!present || old.expired(s.Now, s.TTL)) {
		return Action{Kind: actionRejected}
	}
	if !old.Static && !s.store(sender, p.SHA, false) {
		return Action{Kind: actionRejected}
	}
	if local && p.Op == arpRequest {
		return e.send(actionSendReply, Packet{Op: arpReply, SHA: e.MAC, SPA: e.Key.IP, THA: p.SHA, TPA: p.SPA})
	}
	return Action{Kind: actionOK}
}

// Step returns a state with independent maps. Every non-regressing event advances
// the clock, including a rejected event or a conflict.
func Step(s State, e Event) (State, Action) {
	s.Cache = maps.Clone(s.Cache)
	s.Trusted = maps.Clone(s.Trusted)
	if e.Now < s.Now {
		return s, Action{Kind: actionRejected}
	}
	s.Now = e.Now
	action := s.apply(e)
	return s, action
}

func (s *State) apply(e Event) Action {
	if e.Kind == eventTick {
		s.purge(s.Cache, nil)
		return Action{Kind: actionOK}
	}
	if !e.Key.valid() {
		return Action{Kind: actionRejected}
	}
	switch e.Kind {
	case eventLookup:
		if mac, ok := Lookup(*s, e.Key, e.Now); ok {
			return Action{Kind: actionHit, MAC: mac}
		}
		return Action{Kind: actionMiss}
	case eventConfigureStatic:
		if !validMAC(e.MAC) || !s.permitted(e.Key, e.MAC) || !s.store(e.Key, e.MAC, true) {
			return Action{Kind: actionRejected}
		}
		return Action{Kind: actionOK}
	case eventRemoveStatic:
		if !s.Cache[e.Key].Static {
			return Action{Kind: actionRejected}
		}
		delete(s.Cache, e.Key)
		return Action{Kind: actionOK}
	}

	if !validMAC(e.MAC) {
		return Action{Kind: actionRejected}
	}
	switch e.Kind {
	case eventRequest, eventFrameRequest:
		if len(e.Data) != 4 {
			return Action{Kind: actionRejected}
		}
		target := binary.BigEndian.Uint32(e.Data)
		if !validIP(target) {
			return Action{Kind: actionRejected}
		}
		return e.send(actionSendRequest, Packet{Op: arpRequest, SHA: e.MAC, SPA: e.Key.IP, TPA: target})
	case eventAnnounce, eventFrameAnnounce:
		return e.send(actionSendAnnouncement, Packet{Op: arpRequest, SHA: e.MAC, SPA: e.Key.IP, TPA: e.Key.IP})
	case eventReceive, eventFrameReceive:
		return s.receive(e)
	default:
		return Action{Kind: actionRejected}
	}
}
