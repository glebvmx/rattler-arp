package host

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

func start(t *testing.T, l Lease) (*Client, oracle.State) {
	t.Helper()
	c, err := NewClient(1, 100, mac)
	if err != nil {
		t.Fatal(err)
	}
	s, n, err := c.Begin(oracle.State{}, 0, l)
	if err != nil || n.Active != 0 {
		t.Fatal(n, err)
	}
	return c, s
}

func claim(t *testing.T, ip uint32) []byte {
	t.Helper()
	f, err := oracle.EncodeFrame(oracle.Packet{Op: 1, SHA: mac + 1, SPA: ip, TPA: ip}, 100)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestAddressTimers(t *testing.T) {
	l := Lease{IP: remote, Server: local, Subnet: network, Expires: 12000}
	c, s := start(t, l)
	var last uint64
	for i, kind := range []uint8{5, 5, 5, 7, 7} {
		due, ok := c.Deadline()
		if !ok || (i == 0 && due > 1000) || ((i == 1 || i == 2) && (due-last < 1000 || due-last > 2000)) || (i >= 3 && due-last != 2000) {
			t.Fatal(i, due, last)
		}
		if due > 0 {
			if _, n, err := c.Step(s, due-1, nil); err != nil || n.Action.Kind != 0 {
				t.Fatal("early poll", n, err)
			}
		}
		var n Notice
		var err error
		s, n, err = c.Step(s, due, nil)
		if err != nil || n.Action.Kind != kind || (n.Active == remote) != (i >= 3) {
			t.Fatal(i, n, err)
		}
		last = due
	}
	l.Expires = 15000
	if err := c.Renew(last, l); err != nil {
		t.Fatal(err)
	}
	if at, ok := c.Deadline(); !ok || at != 15000 {
		t.Fatal(at)
	}
	if err := c.Renew(15000, l); err == nil {
		t.Fatal("expired renewal")
	}
	_, n, err := c.Step(s, 15000, claim(t, remote))
	if err != nil || n.Lost != remote || n.Decline != nil || n.Active != 0 {
		t.Fatal(n, err)
	}
	if _, ok := c.Deadline(); ok {
		t.Fatal("expired timer")
	}
}

func TestDHCPDecline(t *testing.T) {
	l := Lease{IP: remote, Server: local, XID: 0x11223344, Subnet: network, Expires: 30000}
	c, s := start(t, l)
	s, n, err := c.Step(s, 1, claim(t, remote))
	b := n.Decline
	if err != nil || n.Lost != remote || n.Active != 0 || n.RetryAt != 10001 || len(b) != 300 ||
		!bytes.Equal(b[:8], []byte{1, 1, 6, 0, 17, 34, 51, 68}) || !bytes.Equal(b[8:28], make([]byte, 20)) ||
		!bytes.Equal(b[28:34], []byte{2, 0, 0, 0, 0, 1}) || binary.BigEndian.Uint32(b[236:]) != 0x63825363 ||
		!bytes.Equal(b[240:256], []byte{53, 1, 4, 54, 4, 10, 0, 0, 1, 50, 4, 10, 0, 0, 2, 255}) {
		t.Fatal(n, err)
	}
	if _, _, err = c.Begin(s, 10000, l); err == nil {
		t.Fatal("early restart")
	}
	l.IP++
	if _, _, err = c.Begin(s, 10001, l); err != nil {
		t.Fatal(err)
	}
}

func TestLinkLocalConflict(t *testing.T) {
	prefix := netip.MustParsePrefix("169.254.0.0/16")
	ip := Candidate(0)
	c, s := start(t, Lease{IP: ip, Subnet: prefix})
	for i := 1; i <= 10; i++ {
		s2, n, err := c.Step(s, uint64(i), claim(t, ip))
		if err != nil || n.Lost != ip || n.Active != 0 || n.Decline != nil {
			t.Fatal(i, n, err)
		}
		next := Candidate(ip)
		if ip == next || !Permit(next, prefix, OnLink) || Permit(next, prefix, Internal) {
			t.Fatal(next)
		}
		l := Lease{IP: next, Subnet: prefix}
		if i == 10 {
			if n.RetryAt != 60010 {
				t.Fatal(n)
			}
			if _, _, err = c.Begin(s2, n.RetryAt-1, l); err == nil {
				t.Fatal("rate limit")
			}
		}
		s, _, err = c.Begin(s2, n.RetryAt, l)
		if err != nil {
			t.Fatal(err)
		}
		ip = next
	}
}

// An ARP binding conflict and loss of our own lease share action 4. The
// detector phase distinguishes them, including during the announcement gap.
func TestStaticNeighborConflict(t *testing.T) {
	l := Lease{IP: remote, Server: local, Subnet: network, Expires: 30000}
	c, s := start(t, l)
	k := peer
	k.IP = local
	s.Cache = map[oracle.Key]oracle.Entry{k: {MAC: mac + 2, Static: true}}
	s.Capacity = 1
	for i := range 5 {
		now, _ := c.Deadline()
		var err error
		s, _, err = c.Step(s, now, nil)
		if err != nil {
			t.Fatal(err)
		}
		if i < 3 {
			continue
		}
		at, ok := c.Deadline()
		f, err := oracle.EncodeFrame(oracle.Packet{Op: 1, SHA: mac + 1, SPA: local, TPA: remote}, 100)
		if err != nil {
			t.Fatal(err)
		}
		var n Notice
		s, n, err = c.Step(s, now+1, f)
		after, scheduled := c.Deadline()
		if err != nil || n.Action.Kind != 4 || n.Active != remote || n.Lost != 0 || n.Decline != nil || !ok || !scheduled || at != after || s.Cache[k].MAC != mac+2 {
			t.Fatalf("neighbor conflict retired the active lease at phase %d", c.detector.Phase)
		}
	}
	_, n, err := c.Step(s, l.Expires, nil)
	if err != nil || n.Lost != remote || n.Decline != nil {
		t.Fatal("lease expiry after neighbor conflict")
	}
}
