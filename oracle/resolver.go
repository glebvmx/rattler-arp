package oracle

import (
	"encoding/binary"
	"maps"
)

const (
	eventResolve = 10
	retryMS      = 1000
	maxAttempts  = 3
)

// Slot tracks one remote neighbor. Initialize only Key, then carry the returned
// Slot forward. High survives completion. Sent and At rate-limit later tickets.
type Slot struct {
	Key      Key
	High     uint64
	Pending  bool
	Attempts uint8
	Sent     bool
	At       uint64
}

// Resolution identifies both tickets when a replacement finishes immediately.
// A zero ticket means there was no corresponding retirement.
type Resolution struct {
	Slot      Slot
	Action    Action
	Replaced  uint64
	Completed uint64
}

// Resolve handles event 10. Key is remote, MAC is local, and Data holds the
// local IPv4 address followed by a big-endian ticket. Ticket zero polls the
// slot. Feed replies through Step before polling. All times are milliseconds.
func Resolve(s State, q Slot, e Event) (State, Resolution) {
	s.Cache = maps.Clone(s.Cache)
	s.Trusted = maps.Clone(s.Trusted)
	rejected := Resolution{Slot: q, Action: Action{Kind: actionRejected}}
	if e.Now < s.Now {
		return s, rejected
	}
	s.Now = e.Now
	if e.Kind != eventResolve || e.Key != q.Key || !q.Key.valid() || !validMAC(e.MAC) || len(e.Data) != 12 {
		return s, rejected
	}
	ip := binary.BigEndian.Uint32(e.Data[:4])
	ticket := binary.BigEndian.Uint64(e.Data[4:])
	if !validIP(ip) || ip == q.Key.IP || (ticket != 0 && ticket <= q.High) {
		return s, rejected
	}

	due := !q.Sent || (s.Now >= q.At && s.Now-q.At >= retryMS)
	var result Resolution
	if ticket != 0 {
		if q.Pending {
			result.Replaced = q.High
			if q.Attempts >= maxAttempts && due {
				q.Attempts = 0
			}
		}
		q.High, q.Pending = ticket, true
	}
	if !q.Pending {
		return s, Resolution{Slot: q}
	}

	mac, hit := Lookup(s, q.Key, s.Now)
	switch {
	case hit || s.Now == ^uint64(0) || (q.Attempts >= maxAttempts && due):
		result.Completed = q.High
		q.Pending, q.Attempts = false, 0
		if hit {
			result.Action = Action{Kind: actionHit, MAC: mac}
		} else {
			result.Action = Action{Kind: actionMiss}
		}
	case due:
		frame, err := EncodeFrame(Packet{Op: arpRequest, SHA: e.MAC, SPA: ip, TPA: q.Key.IP}, q.Key.VLAN)
		if err != nil {
			return s, rejected
		}
		result.Action = Action{Kind: actionSendRequest, Data: frame}
		q.Attempts++
		q.Sent, q.At = true, s.Now
	}
	result.Slot = q
	return s, result
}
