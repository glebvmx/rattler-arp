package host

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

func runtimeConfig() Config {
	return Config{Lifetime: Lifetime{VRF: 3, Interface: 1, VLAN: 100, Generation: 5}, Local: local, MAC: mac, TTL: 4000, Capacity: 4, Subnet: network, Peers: []uint32{remote, remote + 1}}
}

func TestHostAdmission(t *testing.T) {
	cfg := runtimeConfig()
	for _, change := range []func(*Config){
		func(c *Config) { c.Generation = 0 }, func(c *Config) { c.Capacity = 65 }, func(c *Config) { c.Peers = []uint32{remote, remote} }, func(c *Config) { c.VLAN = 4095 },
		func(c *Config) { c.Local = remote }, func(c *Config) { c.TTL = 0 }, func(c *Config) { c.Peers = make([]uint32, 17) },
	} {
		c := cfg
		change(&c)
		if _, err := Open(t.Context(), "", c); !errors.Is(err, ErrInvalid) {
			t.Fatal(c, err)
		}
	}
	if _, err := Open(t.Context(), os.Args[0], cfg); err == nil {
		t.Fatal("unverified worker")
	}
	m := model{}
	if m.verify(nil, &Result{}) == nil {
		t.Fatal("short reply")
	}
	var b bytes.Buffer
	put(&b, oracle.ACD{}, uint64(0), uint16(0), uint64(0), uint16(0), uint64(0), uint64(0))
	b.Write(make([]byte, 25))
	if err := m.verify(b.Bytes(), &Result{}); err != nil {
		t.Fatal(err)
	}
	for i := range b.Bytes() {
		b.Bytes()[i] = 1
		if m.verify(b.Bytes(), &Result{}) == nil {
			t.Fatalf("unverified byte %d", i)
		}
		b.Bytes()[i] = 0
	}
	b.WriteByte(0)
	if m.verify(b.Bytes(), &Result{}) == nil {
		t.Fatal("trailing bytes")
	}
}

type runLink struct {
	t *testing.T
	*Runtime
	Config
	trace *history
}

func openLink(t *testing.T, c Config) runLink {
	t.Helper()
	path := os.Getenv("ARP_WORKER")
	if path == "" {
		t.Skip("requires ARP_WORKER")
	}
	r, err := Open(t.Context(), path, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
	h := &history{Config: c}
	r.s.delay = func() []byte {
		v := uint16((len(h.Steps)*197 + 311) % 1001)
		h.jitter = &v
		return binary.BigEndian.AppendUint16(nil, v)
	}
	return runLink{t, r, c, h}
}

func (l runLink) step(now uint64, cmd any, kind uint8) Result {
	l.t.Helper()
	got, err := l.capture(now, cmd)
	if err != nil || got.Action.Kind != kind {
		l.t.Fatalf("%T at %d: got %+v err %v want %d", cmd, now, got, err, kind)
	}
	return got
}
func (l runLink) invalid(now uint64, cmd any) {
	l.t.Helper()
	if _, err := l.capture(now, cmd); !errors.Is(err, ErrInvalid) {
		l.t.Fatalf("%T: %v", cmd, err)
	}
}

func (l runLink) activate() {
	l.t.Helper()
	got := l.step(0, Begin{Lease{IP: l.Local, Server: local + 10, Subnet: network, Expires: 30000}}, 0)
	l.invalid(0, Resolve{IP: l.Peers[0]})
	for i, k := range []uint8{5, 5, 5, 7, 7} {
		if !got.Scheduled || got.TimerIP != 0 {
			l.t.Fatal(got)
		}
		got = l.step(got.Deadline, Poll{}, k)
		if (i >= 3) != (got.Address.Active == l.Local) {
			l.t.Fatal(got)
		}
	}
}

type history struct {
	Config Config
	Steps  []json.RawMessage
	jitter *uint16
}

type cacheEntry struct {
	Key oracle.Key
	oracle.Entry
}

// Encode immediately, before a caller can reuse a datagram or route slice.
// All keys in one history share an interface and VLAN.
func (l runLink) capture(now uint64, cmd any) (Result, error) {
	h := l.trace
	h.jitter = nil
	got, err := l.Step(l.t.Context(), l.Lifetime, now, cmd)
	m := l.s.current
	q := m.inspector
	event := struct {
		Now             uint64
		Kind            string
		Command         any
		Jitter          *uint16
		Invalid         bool
		Result          Result
		Clock           uint64
		Cache           []cacheEntry
		Detector        oracle.ACD
		Lease           Lease
		Retry           uint64
		Window, Version uint64
		Used            uint16
		Leases          []oracle.Lease
		Slots           []oracle.Slot
		Queues          []Datagram
	}{Now: now, Kind: fmt.Sprintf("%T", cmd), Command: cmd, Jitter: h.jitter, Invalid: errors.Is(err, ErrInvalid),
		Result: got, Clock: m.state.Now, Detector: m.client.detector, Lease: m.client.lease, Retry: m.client.retry,
		Window: q.Window, Version: q.Version, Used: q.Used}
	for k, v := range m.state.Cache {
		event.Cache = append(event.Cache, cacheEntry{k, v})
	}
	slices.SortFunc(event.Cache, func(a, b cacheEntry) int { return int(a.Key.IP) - int(b.Key.IP) })
	for _, v := range q.Leases {
		event.Leases = append(event.Leases, v)
	}
	slices.SortFunc(event.Leases, func(a, b oracle.Lease) int { return int(a.Key.IP) - int(b.Key.IP) })
	for _, n := range m.neighbors {
		event.Slots = append(event.Slots, n.slot)
		event.Queues = append(event.Queues, n.pending)
	}
	row, e := json.Marshal(event)
	if e != nil {
		l.t.Fatal(e)
	}
	h.Steps = append(h.Steps, row)
	return got, err
}

func record(t *testing.T, name string, links ...runLink) {
	t.Helper()
	var histories []*history
	for _, l := range links {
		histories = append(histories, l.trace)
	}
	b, err := json.Marshal(struct {
		Name      string
		Histories []*history
	}{name, histories})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("runtime-evidence %s", b)
}

func TestHostPeers(t *testing.T) {
	for _, vlan := range []uint16{65535, 100} {
		a := runtimeConfig()
		a.VLAN = vlan
		b := a
		b.Local, b.MAC, b.Peers = remote, mac+1, []uint32{local}
		from, to := openLink(t, a), openLink(t, b)
		from.activate()
		to.activate()
		from.step(11000, Receive{nil}, 3)
		req := from.step(12000, Resolve{remote, 1, packet(local, 17, 1)}, 5)
		if !req.Scheduled || req.TimerIP != remote || req.Deadline != 13000 {
			t.Fatal(req)
		}
		d := packet(local, 17, 2)
		replaced := from.step(12001, Resolve{remote, 2, d}, 0)
		d.IP[20] = 9
		if replaced.Delivery.Replaced != 1 {
			t.Fatal(replaced)
		}
		from.invalid(12001, Resolve{remote, 2, d})
		reply := to.step(12002, Receive{req.Action.Data}, 6)
		from.step(12003, Receive{reply.Action.Data}, 0)
		hit := from.step(12003, Resolve{IP: remote}, 1)
		if hit.Delivery.Completed != 2 || hit.Action.MAC != mac+1 || !bytes.Equal(hit.Delivery.Packet.IP, packet(local, 17, 2).IP) {
			t.Fatal(hit)
		}
		from.step(12004, Resolve{IP: remote}, 0)
		from.step(16003, Lookup{remote}, 2)
		record(t, "peers", from, to)
	}
}

func TestHostLoss(t *testing.T) {
	l := openLink(t, runtimeConfig())
	l.activate()
	l.step(12000, Static{remote + 1, mac + 2}, 0)
	wrong, err := oracle.EncodeFrame(oracle.Packet{Op: 1, SHA: mac + 3, SPA: remote + 1, TPA: local}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if r := l.step(12000, Receive{wrong}, 4); r.Address.Lost != 0 || r.Address.Decline != nil {
		t.Fatal(r)
	}
	l.step(12001, Resolve{remote, 5, packet(local, 17, 1)}, 5)
	l.step(12002, Receive{claim(t, local)}, 9)
	lost := l.step(12003, Receive{claim(t, local)}, 4)
	if lost.Address.Lost != local || len(lost.Address.Decline) != 300 || !slices.Equal(lost.Cancelled, []Ticket{{remote, 5}}) {
		t.Fatal(lost)
	}
	lease := Lease{IP: local, Server: local + 10, Subnet: network, Expires: 40000}
	l.invalid(22002, Begin{lease})
	got := l.step(22003, Begin{lease}, 0)
	for _, kind := range []uint8{5, 5, 5, 7, 7} {
		got = l.step(got.Deadline, Poll{}, kind)
	}
	l.step(33000, Lookup{remote + 1}, 2)
	l.invalid(33000, Resolve{remote, 5, packet(local, 17, 1)})
	lease.Expires = 45000
	l.step(33001, Renew{lease}, 0)
	l.step(44999, Resolve{remote, 6, packet(local, 17, 1)}, 5)
	expired := l.step(45000, Resolve{remote, 7, packet(local, 17, 1)}, 0)
	if expired.Address.Lost != local || expired.Address.Decline != nil || !slices.Equal(expired.Cancelled, []Ticket{{remote, 6}}) {
		t.Fatal(expired)
	}
	record(t, "loss", l)
}

func TestHostInspection(t *testing.T) {
	cfg := runtimeConfig()
	cfg.InspectionLimit = 2
	l := openLink(t, cfg)
	l.invalid(1, Begin{})
	l.invalid(1, Proxy{})
	table := []oracle.Lease{{Key: peer, MAC: mac + 1, Until: 2000}}
	frame, err := oracle.EncodeFrame(oracle.Packet{Op: 1, SHA: mac + 1, SPA: remote, TPA: local}, 100)
	if err != nil {
		t.Fatal(err)
	}
	l.step(1, Receive{frame}, 3)
	l.step(1, Publish{1, table}, 0)
	l.step(1, Receive{nil}, 3)
	l.step(1, Receive{frame}, 3)
	l.step(1000, Receive{frame}, 6)
	l.step(1999, Resolve{remote, 1, packet(local, 17, 1)}, 1)
	l.step(2000, Lookup{remote}, 2)
	l.step(2000, Static{remote, mac + 1}, 0)
	l.step(2000, Resolve{remote, 2, packet(local, 17, 1)}, 5)
	table[0].Until = 5000
	l.step(2001, Publish{2, table}, 0)
	l.step(2001, Lookup{remote}, 1)
	l.step(2001, Publish{3, make([]oracle.Lease, 65)}, 3)
	l.step(2001, Publish{3, table}, 3)
	l.step(2001, Lookup{remote}, 2)
	l.step(2001, Resolve{IP: remote}, 0)
	l.step(2001, Publish{4, table}, 0)
	recovered := l.step(2001, Resolve{IP: remote}, 1)
	if recovered.Delivery.Completed != 2 {
		t.Fatal(recovered)
	}
	record(t, "inspection", l)
}

func TestHostLifetime(t *testing.T) {
	cfg := runtimeConfig()
	cfg.InspectionLimit = 1
	l := openLink(t, cfg)
	for _, change := range []func(*Lifetime){
		func(s *Lifetime) { s.Generation++ }, func(s *Lifetime) { s.Interface++ }, func(s *Lifetime) { s.VRF++ }, func(s *Lifetime) { s.VLAN++ },
	} {
		x := cfg
		change(&x.Lifetime)
		if _, err := l.Step(t.Context(), x.Lifetime, 50, Lookup{remote}); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
		other := openLink(t, x)
		other.step(0, Resolve{remote, 1, packet(local, 17, 0)}, 5)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := l.Step(ctx, cfg.Lifetime, 50, Lookup{remote}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	cfg.Peers[0] = 0
	l.step(10, Resolve{remote, 1, packet(local, 17, 0)}, 5)
	l.invalid(9, Lookup{remote})
	l.invalid(10, Receive{make([]byte, 2049)})
	l.s.process.Abort()
	if _, err := l.Step(t.Context(), l.Lifetime, 10, Lookup{remote}); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	ids, err := l.Fence()
	if err != nil || !slices.Equal(ids, []Ticket{{remote, 1}}) {
		t.Fatal(ids, err)
	}
	if ids, err = l.Fence(); err != nil || len(ids) != 0 {
		t.Fatal(ids, err)
	}
}

func TestHostProxyAndTimeout(t *testing.T) {
	cfg := runtimeConfig()
	cfg.Ingress = netip.MustParsePrefix("10.0.2.0/24")
	l := openLink(t, cfg)
	l.activate()
	target := uint32(0x0a000104)
	frame, err := oracle.EncodeFrame(oracle.Packet{Op: 1, SHA: mac + 1, SPA: remote, TPA: target}, 100)
	if err != nil {
		t.Fatal(err)
	}
	out := Link{Interface: 2, Physical: 4, VRF: 3, Subnet: netip.MustParsePrefix("10.0.1.0/24")}
	p := Proxy{frame, target, 3, netip.MustParsePrefix("10.0.0.0/16"), []Route{{Link: out, Prefix: out.Subnet, Unicast: true}}}
	l.step(12000, p, 6)
	p.Routes[0].Physical = 3
	l.invalid(12000, p)
	l.step(12000, Lookup{remote}, 2)
	got := l.step(12000, Resolve{remote, 4, packet(0x0a000204, 17, 1)}, 5)
	for _, kind := range []uint8{5, 5, 2} {
		if got.Delivery.ICMP != nil {
			t.Fatal(got)
		}
		got = l.step(got.Deadline, Resolve{IP: remote}, kind)
	}
	if got.Delivery.Completed != 4 || len(got.Delivery.ICMP) == 0 || checksum(got.Delivery.ICMP) != 0 {
		t.Fatal(got)
	}
	l.step(16000, Resolve{remote, 5, packet(0x0a000204, 17, 1)}, 5)
	p.Routes[0].Physical = 4
	p.Frame, err = oracle.EncodeFrame(oracle.Packet{Op: 1, SHA: mac + 1, SPA: local, TPA: target}, 100)
	if err != nil {
		t.Fatal(err)
	}
	l.step(16001, p, 9)
	lost := l.step(16002, p, 4)
	if lost.Address.Lost != local || len(lost.Address.Decline) != 300 || !slices.Equal(lost.Cancelled, []Ticket{{remote, 5}}) {
		t.Fatal(lost)
	}
	record(t, "proxy-timeout", l)
}

func TestHostBounds(t *testing.T) {
	cfg := runtimeConfig()
	cfg.InspectionLimit, cfg.Capacity = 1, 64
	var leases []oracle.Lease
	cfg.Peers = nil
	for i := range uint32(64) {
		ip := remote + i
		if i < 16 {
			cfg.Peers = append(cfg.Peers, ip)
		}
		leases = append(leases, oracle.Lease{Key: cfg.key(ip), MAC: mac + 1 + uint64(i), Until: 1000})
	}
	l := openLink(t, cfg)
	l.step(0, Publish{1, leases}, 0)
	for _, row := range leases {
		l.step(0, Static{row.Key.IP, row.MAC}, 0)
	}
	l.step(0, Static{remote + 64, mac + 80}, 3)
	l.step(0, Receive{make([]byte, 2048)}, 3)
	for i := range 300 {
		l.step(uint64(i), Lookup{remote + 63}, 1)
	}
	// A queued event must never reach the worker on cancellation.
	l.s.gate <- struct{}{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := l.Step(ctx, cfg.Lifetime, 500, Lookup{remote})
	<-l.s.gate
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	l.step(300, Lookup{remote}, 1)
}
