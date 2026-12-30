package oracle

import (
	"bytes"
	"maps"
	"reflect"
	"testing"
)

const (
	proxyRequestHex = "ffffffffffff0211223344558100000a0806" +
		"0001080006040001021122334455c0000002000000000000c0000003" + pad14
	proxyReplyHex = "0211223344550200000000018100000a0806" +
		"0001080006040002020000000001c0000003021122334455c0000002" + pad14
)

func checkProxy(t *testing.T, s State, vrf uint32, r ProxyRule, e Event, reply []byte) {
	t.Helper()
	before := s
	before.Cache, before.Trusted = maps.Clone(s.Cache), maps.Clone(s.Trusted)
	frame := bytes.Clone(e.Data)
	next, got := ProxyStep(s, vrf, r, e)
	want := Action{Kind: actionRejected}
	if reply != nil {
		want = Action{Kind: actionSendReply, Data: reply}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rule %+v event %+v produced %+v, want %+v", r, e, got, want)
	}
	expected := before
	expected.Now = max(s.Now, e.Now)
	if !reflect.DeepEqual(next, expected) {
		t.Fatalf("state %+v, want %+v", next, expected)
	}
	clear(next.Cache)
	clear(next.Trusted)
	if !reflect.DeepEqual(s, before) || !bytes.Equal(frame, e.Data) {
		t.Fatal("ProxyStep modified or aliased its input")
	}
}

func TestProxyRules(t *testing.T) {
	e := Event{eventFrameReceive, 5, local, localMAC, wire(t, proxyRequestHex)}
	s := State{Now: 4, TTL: 1, Capacity: 1, Cache: map[Key]Entry{other: {otherMAC, 1, false}}}
	r := ProxyRule{Enabled: true, VRF: 7, Target: other, Egress: 2, Prefix: 24, Unicast: true}
	reply := wire(t, proxyReplyHex)
	checkProxy(t, s, 7, r, e, reply)
	for name, edit := range map[string]func(*ProxyRule){
		"disabled":      func(r *ProxyRule) { r.Enabled = false },
		"vrf":           func(r *ProxyRule) { r.VRF++ },
		"interface":     func(r *ProxyRule) { r.Target.Interface++ },
		"vlan":          func(r *ProxyRule) { r.Target.VLAN++ },
		"same-prefix":   func(r *ProxyRule) { r.Target.IP++ },
		"no-egress":     func(r *ProxyRule) { r.Egress = 0 },
		"same-egress":   func(r *ProxyRule) { r.Egress = local.Interface },
		"default-route": func(r *ProxyRule) { r.Prefix = 0 },
		"bad-prefix":    func(r *ProxyRule) { r.Prefix = 33 },
		"non-unicast":   func(r *ProxyRule) { r.Unicast = false },
	} {
		t.Run(name, func(t *testing.T) {
			bad := r
			edit(&bad)
			checkProxy(t, s, 7, bad, e, nil)
		})
	}
	r.VRF = 0
	e.Now = s.Now
	copy(e.Data[:6], wire(t, "020000000001"))
	copy(e.Data[36:42], wire(t, "ffffffffffff")) // Request THA is ignored.
	for _, prefix := range []uint8{1, 32} {
		r.Prefix = prefix
		checkProxy(t, s, 0, r, e, reply)
	}
}

func TestProxySenderPolicy(t *testing.T) {
	e := Event{eventFrameReceive, 10, local, localMAC, wire(t, proxyRequestHex)}
	r := ProxyRule{Enabled: true, Target: other, Egress: 2, Prefix: 32, Unicast: true}
	reply := wire(t, proxyReplyHex)
	s := State{Strict: true, Capacity: 1, TTL: 10, Cache: map[Key]Entry{}}
	checkProxy(t, s, 0, r, e, nil)
	s.Trusted = map[Key]uint64{{2, 10, peer.IP}: peerMAC, {1, 11, peer.IP}: peerMAC, other: peerMAC}
	checkProxy(t, s, 0, r, e, nil)
	s.Trusted[peer] = otherMAC
	checkProxy(t, s, 0, r, e, nil)
	s.Trusted[peer] = peerMAC
	checkProxy(t, s, 0, r, e, reply)
	for _, strict := range []bool{true, false} {
		s.Strict = strict
		s.Cache[peer] = Entry{peerMAC, 1, true}
		checkProxy(t, s, 0, r, e, reply)
		s.Cache[peer] = Entry{otherMAC, 1, true}
		checkProxy(t, s, 0, r, e, nil)
		s.Cache[peer] = Entry{otherMAC, 1, false}
		checkProxy(t, s, 0, r, e, reply)
	}
}

func TestProxyRejectsInvalidInput(t *testing.T) {
	e := Event{eventFrameReceive, 8, local, localMAC, wire(t, proxyRequestHex)}
	r := ProxyRule{Enabled: true, Target: other, Egress: 2, Prefix: 32, Unicast: true}
	s := State{Now: 7, TTL: 1, Capacity: 1, Cache: map[Key]Entry{peer: {peerMAC, 1, false}}}
	for _, bad := range []Event{
		{eventFrameReceive, 6, local, localMAC, e.Data},
		{eventReceive, 8, local, localMAC, e.Data},
		{eventFrameReceive, 8, Key{1, 10, 0}, localMAC, e.Data},
		{eventFrameReceive, 8, local, 0, e.Data},
		{eventFrameReceive, 8, local, localMAC, e.Data[:59]},
	} {
		checkProxy(t, s, 0, r, bad, nil)
	}
	for _, p := range []Packet{
		{arpReply, peerMAC, peer.IP, localMAC, other.IP},
		{arpRequest, localMAC, peer.IP, 0, other.IP},
		{arpRequest, peerMAC, 0, 0, other.IP},
		{arpRequest, peerMAC, 0xe0000000, 0, other.IP},
		{arpRequest, peerMAC, local.IP, 0, other.IP},
		{arpRequest, peerMAC, other.IP, 0, other.IP},
		{arpRequest, peerMAC, peer.IP, 0, 0},
		{arpRequest, peerMAC, peer.IP, 0, 0xffffffff},
		{arpRequest, peerMAC, peer.IP, 0, local.IP},
	} {
		frame, err := EncodeFrame(p, local.VLAN)
		if err != nil {
			t.Fatal(err)
		}
		e.Data = frame
		r.Target.IP = p.TPA // Preserve the exact rule match to isolate packet validation.
		checkProxy(t, s, 0, r, e, nil)
	}
}
