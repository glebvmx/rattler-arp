// Package linuxarp connects one Linux Ethernet endpoint to the verified
// session transition. It is a bounded integration adapter. Its caller owns
// the address, serializes all operations and supplies monotone milliseconds.
package linuxarp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/glebvmx/rattler-arp/oracle"
	"github.com/glebvmx/rattler-arp/simulator"
)

const (
	sessionTTL      = 30000
	sessionCapacity = 64
	maxHistory      = 256
)

var (
	// ErrChanged retires the port. Revalidate configuration and use a fresh generation.
	ErrChanged = errors.New("Linux ARP session retired")
	// ErrEmpty means the nonblocking poll did not produce an inbound ARP packet.
	ErrEmpty = errors.New("no incoming ARP frame")
	// ErrLimit requires a fresh snapshot before any more packets can be processed.
	ErrLimit = errors.New("Linux ARP replay limit reached")
)

// Port has a single serialized owner. Copies refer to the same lifetime.
// Close releases both descriptors. Every failure that makes their identity
// uncertain permanently disables the port.
type Port struct{ *lifetime }

type lifetime struct {
	worker          string
	local           oracle.Key
	mac, generation uint64
	packet, monitor int
	history         []simulator.SessionEvent
}

// Open checks a host-authorized snapshot after subscribing to link and IPv4
// notifications. Use the Ethernet parent index for a tagged endpoint. The IP
// belongs to this user-space endpoint and must not be answered by the kernel.
func Open(ctx context.Context, worker string, local oracle.Key, mac, generation, now uint64) (*Port, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if generation == 0 || local.Interface == 0 || local.Interface > 0x7fffffff {
		return nil, errors.New("invalid interface or generation")
	}
	monitor, err := openMonitor()
	if err != nil {
		return nil, err
	}
	p := &Port{&lifetime{worker: worker, local: local, mac: mac, generation: generation, packet: -1, monitor: monitor}}
	ok := false
	defer func() {
		if !ok {
			p.Close()
		}
	}()
	link, err := net.InterfaceByIndex(int(local.Interface))
	if err != nil {
		return nil, err
	}
	if link.Flags&(net.FlagUp|net.FlagRunning|net.FlagBroadcast) != net.FlagUp|net.FlagRunning|net.FlagBroadcast ||
		len(link.HardwareAddr) != 6 || binary.BigEndian.Uint64(append([]byte{0, 0}, link.HardwareAddr...)) != mac {
		return nil, fmt.Errorf("%w: interface flags or MAC", ErrChanged)
	}
	p.packet, err = openPacket(link.Index)
	if err != nil {
		return nil, err
	}
	a, err := p.apply(ctx, oracle.Event{Kind: oracle.SessionBind, Now: now, Key: local, MAC: mac})
	if err != nil {
		return nil, err
	}
	if a.Kind != 0 {
		return nil, errors.New("worker rejected Linux identity")
	}
	ok = true
	return p, nil
}

// Close is idempotent. No replay or network operation can recover a retired port.
func (p *Port) Close() error {
	if p == nil || p.lifetime == nil {
		return nil
	}
	var errs []error
	for _, fd := range []int{p.packet, p.monitor} {
		if fd >= 0 {
			errs = append(errs, syscall.Close(fd))
		}
	}
	p.packet, p.monitor = -1, -1
	p.history = nil
	return errors.Join(errs...)
}

func (p *Port) retire(ctx context.Context, now uint64, cause error) error {
	history := append(p.history, simulator.SessionEvent{Generation: p.generation, Event: oracle.Event{Kind: oracle.SessionFence, Now: now}})
	// Socket closure must not depend on worker availability.
	closed := p.Close()
	a, err := simulator.RunSession(ctx, p.worker, sessionTTL, sessionCapacity, history)
	if err == nil && a.Kind != 0 {
		err = errors.New("worker rejected fence")
	}
	if cause == nil && closed == nil && err == nil {
		return ErrChanged
	}
	return errors.Join(ErrChanged, cause, closed, err)
}

// Check drains the monitor without consuming data. Missing or ambiguous
// notifications have the same effect as a deletion of the bound device.
func (p *Port) Check(ctx context.Context, now uint64) error {
	if p == nil || p.lifetime == nil || p.packet < 0 || p.monitor < 0 {
		return ErrChanged
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if invalid, err := changed(p.monitor, int(p.local.Interface)); invalid || err != nil {
		return p.retire(ctx, now, err)
	}
	return nil
}

func (p *Port) apply(ctx context.Context, e oracle.Event) (oracle.Action, error) {
	if err := p.Check(ctx, e.Now); err != nil {
		return oracle.Action{}, err
	}
	if len(p.history) >= maxHistory {
		return oracle.Action{}, p.retire(ctx, e.Now, ErrLimit)
	}
	next := append(p.history, simulator.SessionEvent{Generation: p.generation, Event: e})
	a, err := simulator.RunSession(ctx, p.worker, sessionTTL, sessionCapacity, next)
	if err != nil {
		return oracle.Action{}, errors.Join(ErrChanged, err, p.Close())
	}
	// The batch replay may have taken time. Check again before exposing a
	// lookup or sending only the last worker action on the bound socket.
	if err := p.Check(ctx, e.Now); err != nil {
		return oracle.Action{}, err
	}
	p.history = next
	if a.Kind == 5 || a.Kind == 6 {
		if err := sendFrame(p.packet, int(p.local.Interface), a.Data); err != nil {
			return oracle.Action{}, p.retire(ctx, e.Now, err)
		}
	}
	return a, nil
}

// Request emits a worker-generated Ethernet request for target (host-order IPv4).
func (p *Port) Request(ctx context.Context, now uint64, target uint32) (oracle.Action, error) {
	if p == nil || p.lifetime == nil {
		return oracle.Action{}, ErrChanged
	}
	return p.apply(ctx, oracle.Event{Kind: 8, Now: now, Key: p.local, MAC: p.mac, Data: binary.BigEndian.AppendUint32(nil, target)})
}

// Receive polls one packet. A reply emitted by the worker is sent exactly once.
func (p *Port) Receive(ctx context.Context, now uint64) (oracle.Action, error) {
	if err := p.Check(ctx, now); err != nil {
		return oracle.Action{}, err
	}
	data, err := receiveFrame(p.packet, int(p.local.Interface))
	if errors.Is(err, errFrame) {
		return oracle.Action{Kind: 3}, nil
	}
	if err != nil {
		return oracle.Action{}, p.retire(ctx, now, err)
	}
	if data == nil {
		return oracle.Action{}, ErrEmpty
	}
	return p.apply(ctx, oracle.Event{Kind: 7, Now: now, Key: p.local, MAC: p.mac, Data: data})
}

// Lookup checks a single neighbor on this port at the supplied time.
func (p *Port) Lookup(ctx context.Context, now uint64, target uint32) (oracle.Action, error) {
	if p == nil || p.lifetime == nil {
		return oracle.Action{}, ErrChanged
	}
	key := p.local
	key.IP = target
	return p.apply(ctx, oracle.Event{Kind: 1, Now: now, Key: key})
}
