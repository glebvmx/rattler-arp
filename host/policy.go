// Package host supplies bounded, single-writer host decisions for the ARP
// transitions. It never configures interfaces, transmits or owns a route table.
package host

import (
	"encoding/binary"
	"net/netip"

	"github.com/glebvmx/rattler-arp/oracle"
)

type Scope uint8

const (
	OnLink Scope = iota
	Internal
	Global
)

func address(ip uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ip)
	return netip.AddrFrom4(b)
}

// Permit checks a unicast peer in its actual subnet. The policy uses the
// intersection of IANA source and destination eligibility. A /31 is a
// point-to-point link and a /32 denotes a single host.
func Permit(ip uint32, subnet netip.Prefix, scope Scope) bool {
	a := address(ip)
	if scope > Global || subnet.Bits() <= 0 || !subnet.Contains(a) || ip>>24 == 0 || ip >= 0xe0000000 || a.IsLoopback() {
		return false
	}
	if subnet.Bits() < 31 {
		host := ^uint32(0) >> subnet.Bits()
		if ip&host == 0 || ip&host == host {
			return false
		}
	}
	if a.IsLinkLocalUnicast() {
		return scope == OnLink && ip >= 0xa9fe0100 && ip <= 0xa9fefeff
	}
	if a.IsPrivate() || ip>>22 == 0x64400000>>22 || ip>>17 == 0xc6120000>>17 {
		return scope != Global
	}
	switch ip >> 8 {
	case 0xc00000:
		// More-specific assignments in the IETF protocol block.
		return ip == 0xc0000009 || ip == 0xc000000a || (ip <= 0xc0000007 && scope != Global)
	case 0xc05863:
		return ip == 0xc0586302 && scope != Global
	case 0xc00002, 0xc63364, 0xcb0071:
		return false
	}
	return true
}

// Link identifies both the logical port and the underlying physical network.
type Link struct {
	VRF, Interface, Physical uint32
	Subnet                   netip.Prefix
}

// Route is a snapshot of a directly connected route or a blocking entry.
// The caller supplies the complete set for the current routing decision.
type Route struct {
	Link
	Prefix  netip.Prefix
	Unicast bool
}

// ProxyRule authorizes only the administratively selected target. More
// specific negative routes and equal-cost ambiguity fail closed.
func ProxyRule(network netip.Prefix, in Link, target oracle.Key, request oracle.Event, routes []Route) (oracle.ProxyRule, bool) {
	var deny oracle.ProxyRule
	if request.Kind != 7 || request.Key.Interface != in.Interface || request.Key.VLAN != target.VLAN || !Permit(request.Key.IP, in.Subnet, Internal) {
		return deny, false
	}
	p, err := oracle.DecodeFrame(request.Data, request.MAC, target.VLAN)
	if err != nil || p.Op != 1 || p.TPA != target.IP || p.SHA == request.MAC || p.SPA == request.Key.IP {
		return deny, false
	}
	sender := p.SPA
	if network.Bits() <= 0 || network != network.Masked() || !network.Contains(address(sender)) || !network.Contains(address(target.IP)) || network.Bits() >= in.Subnet.Bits() {
		return deny, false
	}
	if in.Physical == 0 || in.Interface == 0 || target.Interface != in.Interface ||
		(target.VLAN > 4094 && target.VLAN != 65535) || !Permit(sender, in.Subnet, Internal) || in.Subnet.Contains(address(target.IP)) {
		return deny, false
	}
	best := -1
	var selected Route
	tie := false
	for _, r := range routes {
		if r.VRF != in.VRF {
			continue
		}
		if !r.Prefix.IsValid() || r.Prefix != r.Prefix.Masked() {
			return deny, false
		}
		if !r.Prefix.Contains(address(target.IP)) || r.Prefix.Bits() < best {
			continue
		}
		tie = r.Prefix.Bits() == best
		best, selected = r.Prefix.Bits(), r
	}
	if best <= 0 || network.Bits() >= selected.Subnet.Bits() || tie || !selected.Unicast || selected.Interface == 0 || selected.Interface == in.Interface ||
		selected.Physical == 0 || selected.Physical == in.Physical || !Permit(target.IP, selected.Subnet, Internal) {
		return deny, false
	}
	return oracle.ProxyRule{Enabled: true, VRF: in.VRF, Target: target, Egress: selected.Interface, Prefix: uint8(best), Unicast: true}, true
}
