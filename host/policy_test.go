package host

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

func TestSpecialAddresses(t *testing.T) {
	for _, tc := range []struct {
		addr                    string
		mask                    int
		local, internal, global bool
	}{
		{"0.1.2.3", 8, false, false, false}, {"127.0.0.1", 8, false, false, false},
		{"10.0.0.0", 24, false, false, false}, {"10.0.0.255", 24, false, false, false},
		{"10.0.0.0", 31, true, true, false}, {"10.0.0.1", 31, true, true, false},
		{"100.127.255.254", 10, true, true, false}, {"100.128.0.1", 10, true, true, true},
		{"169.254.0.255", 16, false, false, false}, {"169.254.1.0", 16, true, false, false},
		{"169.254.254.255", 16, true, false, false}, {"169.254.255.0", 16, false, false, false},
		{"172.31.255.1", 12, true, true, false}, {"192.0.0.7", 24, true, true, false},
		{"192.0.0.8", 24, false, false, false}, {"192.0.0.9", 24, true, true, true},
		{"192.0.0.10", 24, true, true, true}, {"192.0.0.170", 24, false, false, false},
		{"192.0.2.1", 24, false, false, false}, {"192.31.196.1", 24, true, true, true},
		{"192.52.193.1", 24, true, true, true}, {"192.88.99.1", 24, false, false, false},
		{"192.88.99.2", 24, true, true, false}, {"192.168.1.1", 16, true, true, false},
		{"192.175.48.1", 24, true, true, true}, {"198.19.2.1", 15, true, true, false},
		{"198.51.100.1", 24, false, false, false}, {"203.0.113.1", 24, false, false, false},
		{"224.0.0.1", 32, false, false, false}, {"240.1.1.1", 32, false, false, false},
		{"255.255.255.255", 32, false, false, false},
	} {
		a := netip.MustParseAddr(tc.addr)
		ip := a.As4()
		for scope, want := range []bool{tc.local, tc.internal, tc.global, false} {
			if got := Permit(binary.BigEndian.Uint32(ip[:]), netip.PrefixFrom(a, tc.mask).Masked(), Scope(scope)); got != want {
				t.Fatal(tc.addr, scope, got)
			}
		}
	}
}

func TestProxyPolicy(t *testing.T) {
	in := Link{1, 1, 1, network}
	out := Link{1, 2, 2, netip.MustParsePrefix("10.0.1.0/24")}
	target := oracle.Key{Interface: 1, VLAN: 100, IP: 0x0a000102}
	valid := Route{out, out.Subnet, true}
	same := valid
	same.Physical = 1
	wrong := valid
	wrong.VRF = 2
	blocked := valid
	blocked.Prefix = netip.MustParsePrefix("10.0.1.2/32")
	blocked.Unicast = false
	def := Route{out, netip.MustParsePrefix("0.0.0.0/0"), true}
	check := func(sender uint32, rs []Route) bool {
		f, err := oracle.EncodeFrame(oracle.Packet{Op: 1, SHA: mac + 1, SPA: sender, TPA: target.IP}, 100)
		if err != nil {
			t.Fatal(err)
		}
		req := oracle.Event{Kind: 7, Key: oracle.Key{Interface: 1, VLAN: 100, IP: local}, MAC: mac, Data: f}
		_, ok := ProxyRule(netip.MustParsePrefix("10.0.0.0/16"), in, target, req, rs)
		return ok
	}
	if !check(remote, []Route{valid}) {
		t.Fatal("no valid route")
	}
	for _, rs := range [][]Route{nil, {def}, {valid, valid}, {same}, {wrong}, {valid, blocked}, {blocked, valid}} {
		if check(remote, rs) {
			t.Fatal(rs)
		}
	}
	if check(0x0a0000ff, []Route{valid}) {
		t.Fatal("sender broadcast")
	}
	target.IP = 0x0a0001ff
	if check(remote, []Route{valid}) {
		t.Fatal("target broadcast")
	}
	target.IP = 0x0a010102
	valid.Subnet = netip.MustParsePrefix("10.1.1.0/24")
	valid.Prefix = valid.Subnet
	if check(remote, []Route{valid}) {
		t.Fatal("foreign network")
	}
}
