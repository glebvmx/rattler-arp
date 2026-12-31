package simulator

import (
	"bytes"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

func resolverReceive(local oracle.Key, addr, now uint64, frame []byte) oracle.Event {
	return oracle.Event{Kind: frameReceive, Now: now, Key: local, MAC: addr, Data: frame}
}

// The responder processes the captured request as an ordinary frame event.
func resolverAnswer(t *testing.T, worker, name string, local oracle.Key, addr, now uint64, request []byte) []byte {
	t.Helper()
	peer := host(1)
	peer.VLAN = local.VLAN
	tr := Trace{TTL: 2000, Capacity: 1, Strict: true, Trusted: []Binding{{peer, mac(1)}},
		Events: []oracle.Event{resolverReceive(local, addr, now, request)}}
	return replayResolver(t, worker, name, peer, tr, 6)[0].Action.Data
}

func TestResolverPeers(t *testing.T) {
	worker := workerPath(t)
	t.Run("loss-and-recovery", func(t *testing.T) {
		a, b, c := scope(host(1), 1), scope(host(2), 1), scope(host(3), 1)
		client := Trace{TTL: 2000, Capacity: 4, Strict: true, Trusted: []Binding{{b, mac(2)}},
			Events: []oracle.Event{resolveEvent(b, 0, 101), resolveEvent(b, 999, 0), resolveEvent(b, 1000, 0)}}
		first := replayResolver(t, worker, "retry", b, client, 5, 0, 5)
		// Drop the first request and deliver only the retry.
		retry := first[2].Action.Data
		reply := resolverAnswer(t, worker, "trusted-reply", b, mac(2), 1001, retry)
		wrongVID := bytes.Clone(reply)
		wrongVID[15] ^= 1

		// An unrelated peer answers a separate real request on the same VLAN.
		other := client
		other.Events = []oracle.Event{resolveEvent(c, 1001, 1)}
		query := replayResolver(t, worker, "other-query", c, other, 5)
		unknown := resolverAnswer(t, worker, "untrusted-reply", c, mac(3), 1002, query[0].Action.Data)
		client.Events = append(client.Events,
			resolverReceive(a, mac(1), 1100, wrongVID), resolveEvent(b, 1100, 0),
			resolverReceive(a, mac(1), 1200, unknown), resolveEvent(b, 1201, 0),
			resolverReceive(a, mac(1), 1500, reply), resolveEvent(b, 1501, 0),
			oracle.Event{Kind: lookup, Now: 3499, Key: b},
			oracle.Event{Kind: lookup, Now: 3500, Key: b}, resolveEvent(b, 3500, 102))
		got := replayResolver(t, worker, "delayed-recovery", b, client, 5, 0, 5, 3, 0, 3, 0, 0, 1, 1, 2, 5)
		if !bytes.Equal(got[2].Action.Data, retry) || got[2].Slot.Attempts != 2 || len(got[6].Cache) != 0 ||
			!got[7].Slot.Pending || got[8].Completed != 101 || got[8].Action.MAC != mac(2) {
			t.Fatal("unexpected retry, admission or completion after delayed delivery")
		}
	})

	t.Run("timeout-and-late-reply", func(t *testing.T) {
		a, b := host(1), host(2)
		client := Trace{TTL: 2000, Capacity: 1, Strict: true, Trusted: []Binding{{b, mac(2)}},
			Events: []oracle.Event{
				resolveEvent(b, 0, 9), resolveEvent(b, 1000, 0), resolveEvent(b, 2000, 0),
				resolveEvent(b, 2999, 0), resolveEvent(b, 3000, 0),
			}}
		before := replayResolver(t, worker, "timeout", b, client, 5, 5, 5, 0, 2)
		reply := resolverAnswer(t, worker, "late-reply", b, mac(2), 2001, before[2].Action.Data)
		client.Events = append(client.Events,
			resolverReceive(a, mac(1), 3001, reply), resolveEvent(b, 3002, 0), resolveEvent(b, 3003, 10))
		got := replayResolver(t, worker, "after-timeout", b, client, 5, 5, 5, 0, 2, 0, 0, 1)
		if got[4].Completed != 9 || got[6].Completed != 0 || got[6].Slot.Pending || got[7].Completed != 10 {
			t.Fatal("late reply resurrected a retired ticket or failed to satisfy a new one")
		}
	})

	t.Run("replacement-and-mac-change", func(t *testing.T) {
		a, b := host(1), host(2)
		client := Trace{TTL: 2000, Capacity: 1, Events: []oracle.Event{resolveEvent(b, 0, 20), resolveEvent(b, 100, 21)}}
		pending := replayResolver(t, worker, "replacement", b, client, 5, 0)
		request := pending[0].Action.Data
		first := resolverAnswer(t, worker, "original-mac", b, mac(2), 150, request)
		changed := resolverAnswer(t, worker, "changed-mac", b, mac(4), 250, request)
		client.Events = append(client.Events,
			resolverReceive(a, mac(1), 200, first), resolveEvent(b, 201, 0),
			resolverReceive(a, mac(1), 300, changed), resolveEvent(b, 301, 22))
		got := replayResolver(t, worker, "updated-binding", b, client, 5, 0, 0, 1, 0, 1)
		if got[1].Replaced != 20 || got[1].Slot.Attempts != 1 || got[3].Completed != 21 ||
			got[3].Action.MAC != mac(2) || got[5].Completed != 22 || got[5].Action.MAC != mac(4) {
			t.Fatal("unexpected ticket retirement or stale hardware address")
		}
	})
}

// A cache miss alone is not a terminal failure (RFC 1812 section 3.3.2).
func TestRouterResolution(t *testing.T) {
	peer := host(2)
	bad := frameBytes(t, toLocal+untagged+peerReply)
	bad[6] |= 1
	bad[22] |= 1
	broadcast := bytes.Clone(bad)
	for i := 0; i < 6; i++ {
		broadcast[6+i] = 255
		broadcast[22+i] = 255
	}
	tr := Trace{TTL: 2000, Capacity: 1, Events: []oracle.Event{
		resolveEvent(peer, 0, 1),
		resolverReceive(host(1), mac(1), 50, bad),
		resolverReceive(host(1), mac(1), 99, broadcast),
		resolveEvent(peer, 999, 0), resolveEvent(peer, 1000, 0),
		resolveEvent(peer, 2000, 0), resolveEvent(peer, 2999, 0), resolveEvent(peer, 3000, 0),
	}}
	results := replayResolver(t, workerPath(t), "", peer, tr, 5, 3, 3, 0, 5, 5, 0, 2)
	for i, r := range results {
		last := i == len(results)-1
		if len(r.Cache) != 0 || r.Slot.Pending == last || (!last && r.Completed != 0) || (last && r.Completed != 1) {
			t.Fatalf("unexpected resolution at %d ms: %+v", r.Now, r)
		}
	}
}
