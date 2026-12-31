package host

import (
	"context"
	"errors"
	"net/netip"
	"slices"

	"github.com/glebvmx/rattler-arp/internal/worker"
	"github.com/glebvmx/rattler-arp/oracle"
)

// Lifetime must accompany every command, including delayed timer callbacks.
type Lifetime struct {
	VRF, Interface uint32
	VLAN           uint16
	Generation     uint64
}

// Config fixes one local identity and up to 16 direct peers. A positive
// InspectionLimit selects externally addressed, untrusted DHCP ingress.
type Config struct {
	Lifetime
	Local           uint32
	MAC, TTL        uint64
	Capacity        uint32
	Subnet, Ingress netip.Prefix
	Peers           []uint32
	InspectionLimit uint16
}

// Runtime commands are values. Only the administrative owner may submit
// leases, inspection snapshots, static bindings and proxy authorizations.
type (
	Begin   struct{ Lease Lease }
	Renew   struct{ Lease Lease }
	Poll    struct{}
	Receive struct{ Frame []byte }
	Resolve struct {
		IP     uint32
		Ticket uint64
		Packet Datagram
	}
	Lookup struct{ IP uint32 }
	Static struct {
		IP  uint32
		MAC uint64
	} // MAC zero removes a static binding.
	Publish struct {
		Version uint64
		Leases  []oracle.Lease
	}
	Proxy struct {
		Frame            []byte
		Target, Physical uint32
		Network          netip.Prefix
		Routes           []Route
	}
	Ticket struct {
		IP uint32
		ID uint64
	}
)

// Result carries one verified action. Deadline is the next address or
// resolver timer. Poll the indicated neighbor with a zero ticket, or use
// Poll for an address deadline (TimerIP zero). Loss cancels pending tickets.
type Result struct {
	Action    oracle.Action
	Address   Notice
	Delivery  Delivery
	Cancelled []Ticket
	Deadline  uint64
	TimerIP   uint32
	Scheduled bool
}

var ErrClosed = worker.ErrClosed

// Runtime handles share a single serialized owner. Close every successful Open.
type Runtime struct{ s *session }

type session struct {
	gate    chan struct{}
	process *worker.Process
	cfg     Config
	current model
	delay   func() []byte
}

type model struct {
	state     oracle.State
	client    Client
	inspector oracle.Inspector
	neighbors []Neighbor
}

func (c Config) key(ip uint32) oracle.Key {
	return oracle.Key{Interface: c.Interface, VLAN: c.VLAN, IP: ip}
}

func Open(ctx context.Context, path string, cfg Config) (*Runtime, error) {
	c, err := NewClient(cfg.Interface, cfg.VLAN, cfg.MAC)
	if err != nil || cfg.Generation == 0 || cfg.Capacity > 64 || cfg.TTL == 0 || len(cfg.Peers) > 16 ||
		!Permit(cfg.Local, cfg.Subnet, OnLink) || cfg.Subnet != cfg.Subnet.Masked() {
		return nil, ErrInvalid
	}
	cfg.Peers = slices.Clone(cfg.Peers)
	m := model{state: oracle.State{TTL: cfg.TTL, Capacity: cfg.Capacity}, client: *c,
		inspector: oracle.Inspector{Local: cfg.key(cfg.Local), MAC: cfg.MAC, Limit: cfg.InspectionLimit}}
	for i, ip := range cfg.Peers {
		n, err := NewNeighbor(cfg.key(ip), cfg.Local, cfg.MAC, cfg.Subnet, cfg.Ingress)
		if err != nil || slices.Contains(cfg.Peers[:i], ip) {
			return nil, ErrInvalid
		}
		m.neighbors = append(m.neighbors, *n)
	}
	p, err := worker.Open(ctx, path, "--host-stream", cfg.header())
	if err != nil {
		return nil, err
	}
	return &Runtime{&session{gate: make(chan struct{}, 1), process: p, cfg: cfg, current: m, delay: jitter}}, nil
}

// Step accepts Begin, Renew, Poll, Receive, Resolve, Lookup, Static, Publish
// or Proxy. Expiry supersedes the command and returns only the loss notice.
// ErrInvalid leaves the model untouched. A rejected wire action may advance
// the clock or revoke a snapshot. A failed exchange permanently fences I/O.
func (r *Runtime) Step(ctx context.Context, life Lifetime, now uint64, command any) (Result, error) {
	s := r.s
	if s == nil {
		return Result{}, ErrClosed
	}
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
	if s.process.Closed() {
		return Result{}, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if life != s.cfg.Lifetime || now < s.current.state.Now || now > ^uint64(0)-60000 {
		return Result{}, ErrInvalid
	}
	// Oracle transitions copy maps. Pending datagrams are immutable until
	// the matching report commits the new slots and transfers ownership.
	next := s.current
	next.neighbors = slices.Clone(next.neighbors)
	req, result, err := next.prepare(s.cfg, now, command, s.delay)
	if err != nil {
		return Result{}, err
	}
	data, err := s.process.Exchange(ctx, req)
	if err != nil {
		return Result{}, err
	}
	if err = next.verify(data, &result); err != nil {
		return Result{}, s.process.Fail(err)
	}
	s.current = next
	result.Deadline, result.Scheduled = next.client.Deadline()
	for _, n := range next.neighbors {
		if n.slot.Pending && (!result.Scheduled || n.slot.At+1000 < result.Deadline) {
			result.Deadline, result.TimerIP, result.Scheduled = n.slot.At+1000, n.slot.Key.IP, true
		}
	}
	return result, nil
}

func (m *model) prepare(c Config, now uint64, command any, delay func() []byte) ([]byte, Result, error) {
	e := oracle.Event{Now: now, Key: c.key(c.Local), MAC: c.MAC}
	var out Result
	var rule oracle.ProxyRule
	var table Publish
	var err error
	inspected := c.InspectionLimit != 0
	active := inspected || m.client.detector.Phase >= 5
	if expires := m.client.lease.Expires; expires != 0 && now >= expires {
		e.Kind = 14
		m.state, out.Address, err = m.client.Step(m.state, now, nil)
	} else {
		// Only a well-formed request for a different address may skip
		// local receive processing. ACD must see competing claims even
		// during probing and before any route or target authorization.
		if p, ok := command.(Proxy); ok && !inspected && len(p.Frame) <= 2048 {
			frame, decodeErr := oracle.DecodeFrame(p.Frame, c.MAC, c.VLAN)
			if decodeErr != nil || frame.Op != 1 || frame.SPA == c.Local || frame.TPA == c.Local {
				command = Receive{Frame: p.Frame}
			}
		}
		switch x := command.(type) {
		case Begin:
			if inspected || x.Lease.IP != c.Local || x.Lease.Subnet != c.Subnet {
				return nil, out, ErrInvalid
			}
			e.Kind, e.Data = 11, delay()
			m.state, out.Address, err = m.client.begin(m.state, now, x.Lease, e.Data)
		case Renew:
			if err = m.client.Renew(now, x.Lease); err != nil {
				return nil, out, err
			}
			m.state, out.Action = oracle.Step(m.state, e)
		case Poll:
			if inspected || m.client.detector.Phase == 0 {
				return nil, out, ErrInvalid
			}
			e.Kind, e.Data = 12, delay()
			m.state, out.Address, err = m.client.advance(m.state, now, e.Kind, c.Local, e.Data)
		case Receive:
			if len(x.Frame) > 2048 || (!inspected && m.client.detector.Phase == 0) {
				return nil, out, ErrInvalid
			}
			e.Kind, e.Data = 7, x.Frame
			if inspected {
				m.state, m.inspector, out.Action = oracle.Inspect(m.state, m.inspector, e)
			} else {
				m.state, out.Address, err = m.client.advance(m.state, now, e.Kind, c.Local, e.Data)
				// A malformed frame is a checked rejection, not a host error.
				if errors.Is(err, ErrInvalid) {
					out.Address.Action.Kind = 3
					err = nil
				}
			}
		case Static, Lookup:
			switch v := x.(type) {
			case Lookup:
				e.Kind, e.Key, e.MAC = 1, c.key(v.IP), 0
			case Static:
				e.Kind, e.Key, e.MAC = 2, c.key(v.IP), v.MAC
				if v.MAC == 0 {
					e.Kind = 3
				}
			}
			if !active || e.Key.IP == c.Local || !Permit(e.Key.IP, c.Subnet, OnLink) {
				return nil, out, ErrInvalid
			}
			if inspected {
				m.state, m.inspector, out.Action = oracle.Inspect(m.state, m.inspector, e)
			} else {
				m.state, out.Action = oracle.Step(m.state, e)
			}
		case Resolve:
			i := slices.Index(c.Peers, x.IP)
			if !active || i < 0 {
				return nil, out, ErrInvalid
			}
			n := &m.neighbors[i]
			e = n.event(now, x.Ticket)
			view := m.state
			if inspected {
				row := m.inspector.Leases[e.Key]
				if row.Until <= now || row.MAC != view.Cache[e.Key].MAC {
					view.Cache = nil
				}
			}
			_, out.Delivery, err = n.Resolve(view, now, x.Ticket, x.Packet)
			m.state.Now = now
			out.Action = out.Delivery.Action
		case Publish:
			if !inspected {
				return nil, out, ErrInvalid
			}
			e.Kind = 15
			table = x
			// A newer invalid table must revoke the old version even when
			// too large to fit the transport. Send one invalid sentinel row.
			if len(table.Leases) > 64 {
				table.Leases = []oracle.Lease{{}}
			}
			m.state, m.inspector, out.Action = oracle.Publish(m.state, m.inspector, now, x.Version, table.Leases)
		case Proxy:
			if inspected || !active || len(x.Frame) > 2048 {
				return nil, out, ErrInvalid
			}
			e.Kind, e.Data = 7, x.Frame
			in := Link{VRF: c.VRF, Interface: c.Interface, Physical: x.Physical, Subnet: c.Subnet}
			var ok bool
			rule, ok = ProxyRule(x.Network, in, c.key(x.Target), e, x.Routes)
			if !ok {
				return nil, out, ErrInvalid
			}
			m.state, out.Action = oracle.ProxyStep(m.state, c.VRF, rule, e)
		default:
			return nil, out, ErrInvalid
		}
	}
	if err != nil {
		return nil, out, err
	}
	if !inspected && (e.Kind == 7 && !rule.Enabled || e.Kind >= 11 && e.Kind <= 14) {
		out.Action = out.Address.Action
	}
	if out.Address.Lost != 0 {
		m.state.Cache = nil
		out.Cancelled = m.drain()
	}
	return request(c, e, rule, table), out, nil
}

func (m *model) drain() []Ticket {
	var tickets []Ticket
	for i := range m.neighbors {
		n := &m.neighbors[i]
		if n.slot.Pending {
			tickets = append(tickets, Ticket{n.slot.Key.IP, n.slot.High})
			n.slot.Pending, n.slot.Attempts, n.pending = false, 0, Datagram{}
		}
	}
	return tickets
}

// Fence returns still-owned tickets exactly once, even after a worker error.
func (r *Runtime) Fence() ([]Ticket, error) {
	if r.s == nil {
		return nil, nil
	}
	s := r.s
	s.gate <- struct{}{}
	defer func() { <-s.gate }()
	return s.current.drain(), s.process.Close()
}

// Close discards remaining tickets. Use Fence to reconcile them explicitly.
func (r *Runtime) Close() error { _, err := r.Fence(); return err }
