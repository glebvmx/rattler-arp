package simulator

import (
	"bytes"
	"testing"

	"github.com/glebvmx/rattler-arp/oracle"
)

func acdStartup(q oracle.ACD) []oracle.Event {
	return []oracle.Event{
		acdTimer(q, acdBegin, 0, 0), acdTimer(q, acdPoll, 0, 0),
		acdTimer(q, acdPoll, 1000, 0), acdTimer(q, acdPoll, 2000, 0),
		acdTimer(q, acdPoll, 4000, 0), acdTimer(q, acdPoll, 6000, 0),
	}
}

func TestACDPeers(t *testing.T) {
	worker := workerPath(t)
	run := func(t *testing.T, name string, q oracle.ACD, strict bool, events []oracle.Event, kinds ...uint8) []acdSnapshot {
		t.Helper()
		tr := Trace{TTL: 5000, Capacity: 4, Strict: strict, Events: events}
		return replayACD(t, worker, name, q, tr, kinds...)
	}
	a, b := acdNode(1, 65535), acdNode(2, 65535)
	t.Run("simultaneous-probes", func(t *testing.T) {
		left := acdStartup(a)[:2]
		right := acdStartup(b)[:2]
		x := run(t, "left-probe", a, true, left, 0, 5)[1].Action.Data
		y := run(t, "right-probe", b, false, right, 0, 5)[1].Action.Data
		// Each node hears its own transmission before the other node's probe.
		left = append(left, acdFrame(a, 1, x), acdFrame(a, 2, y))
		right = append(right, acdFrame(b, 1, y), acdFrame(b, 2, x))
		run(t, "left-loss", a, true, left, 0, 5, 0, 4)
		run(t, "right-loss", b, false, right, 0, 5, 0, 4)
	})

	t.Run("defense-boundaries", func(t *testing.T) {
		claim := run(t, "peer-claim", b, false, acdStartup(b), 0, 5, 5, 5, 7, 7)[5].Action.Data
		left := append(acdStartup(a), acdFrame(a, 7000, claim))
		first := run(t, "first-defense", a, true, left, 0, 5, 5, 5, 7, 7, 9)
		right := append(acdStartup(b), acdFrame(b, 7001, first[6].Action.Data))
		counter := run(t, "peer-defense", b, false, right, 0, 5, 5, 5, 7, 7, 9)[6].Action.Data
		early := run(t, "defense-9999", a, true, append(left, acdFrame(a, 16999, counter)), 0, 5, 5, 5, 7, 7, 9, 4)
		exact := run(t, "defense-10000", a, true, append(left, acdFrame(a, 17000, counter)), 0, 5, 5, 5, 7, 7, 9, 9)
		if early[7].ACD.Phase != 0 || early[7].ACD.Defended || exact[7].ACD.DefenseAt != 17000 ||
			exact[7].ACD.Conflicts != 2 || !bytes.Equal(exact[7].Action.Data, first[5].Action.Data) {
			t.Fatal("wrong defense state or announcement at the 10-second boundary")
		}
	})

	t.Run("vid-recovery", func(t *testing.T) {
		left, right := acdNode(1, 100), acdNode(2, 100)
		probe := run(t, "tagged-probe", right, false, acdStartup(right)[:2], 0, 5)[1].Action.Data
		wrong := bytes.Clone(probe)
		wrong[15] ^= 1
		events := append(acdStartup(left), acdFrame(left, 6001, wrong), acdFrame(left, 6002, probe))
		got := run(t, "corrected-vid", left, false, events, 0, 5, 5, 5, 7, 7, 3, 6)
		if got[5].ACD != got[6].ACD || len(got[7].Cache) != 0 {
			t.Fatal("wrong VID changed state or a zero sender address was learned")
		}
	})

	t.Run("link-change", func(t *testing.T) {
		claim := run(t, "link-peer", b, false, acdStartup(b), 0, 5, 5, 5, 7, 7)[5].Action.Data
		next := a
		next.Key.IP = host(3).IP
		events := append(acdStartup(a),
			acdFrame(a, 6001, incomingFrame(1, 2, a.Key.VLAN)), acdFrame(a, 6002, claim),
			acdLinkReset(a, 6003), acdTimer(a, acdPoll, 6004, 0),
			acdTimer(next, acdBegin, 6005, 0), acdTimer(a, acdPoll, 6006, 0), acdTimer(next, acdPoll, 6007, 0))
		got := run(t, "link-reset-and-new-candidate", a, false, events, 0, 5, 5, 5, 7, 7, 6, 9, 0, 3, 0, 3, 5)
		reset := got[8].ACD
		if reset.Phase != 0 || reset.Defended || reset.RateAt != 6002 || reset.Conflicts != 1 ||
			len(got[8].Cache) != 1 || got[12].ACD.Key != next.Key {
			t.Fatal("link reset failed to retain conflict history and cache or select a new candidate")
		}
	})

	t.Run("active-probe", func(t *testing.T) {
		probe := run(t, "foreign-probe", b, false, acdStartup(b)[:2], 0, 5)[1].Action.Data
		// The first announcement already permits use of the address.
		events := append(acdStartup(a)[:5], acdFrame(a, 4001, probe))
		active := run(t, "active-permissive", a, false, events, 0, 5, 5, 5, 7, 6)
		strict := run(t, "active-strict", a, true, events, 0, 5, 5, 5, 7, 6)
		reply := active[5].Action.Data
		p, err := oracle.Decode(reply[14:42])
		if err != nil || !bytes.Equal(strict[5].Action.Data, reply) || p.Op != 2 || p.TPA != 0 || p.THA != b.MAC || len(active[5].Cache)+len(strict[5].Cache) != 0 {
			t.Fatal("unexpected response to a zero sender address")
		}
		run(t, "probe-reply-loss", b, false, append(acdStartup(b)[:2], acdFrame(b, 4002, reply)), 0, 5, 4)
	})

	t.Run("jitter-boundaries", func(t *testing.T) {
		initial := a
		initial.Key.IP = 0
		events := []oracle.Event{acdTimer(a, acdBegin, 0, 1001), acdTimer(a, acdBegin, 0, 137)}
		for _, p := range []struct {
			now    uint64
			jitter uint16
		}{
			{136, 1}, {137, 1001}, {137, 777}, {1913, 100}, {1914, 1000},
			{3913, 2}, {3914, 213}, {5913, 300}, {5914, 4}, {7913, 1}, {7914, 10}, {99999, 8},
		} {
			events = append(events, acdTimer(a, acdPoll, p.now, p.jitter))
		}
		got := run(t, "jitter", initial, false, events, 3, 0, 0, 3, 5, 0, 5, 0, 5, 0, 7, 0, 7, 0)
		if got[4].ACD.Wait != 1777 || got[6].ACD.Wait != 2000 || got[13].ACD.Phase != 6 {
			t.Fatal("incorrect jitter interval or final phase")
		}
	})

	t.Run("rate-limit", func(t *testing.T) {
		claim := run(t, "rate-peer", b, false, acdStartup(b)[:5], 0, 5, 5, 5, 7)[4].Action.Data
		var events []oracle.Event
		var kinds []uint8
		for i := range uint64(10) {
			now := 5000 + 2*i
			events = append(events, acdTimer(a, acdBegin, now, 0), acdFrame(a, now+1, claim))
			kinds = append(kinds, 0, 4)
		}
		// Begin can precede the first probe by a random delay. Starting another
		// candidate 60s after Begin would put its first probe only 59s later.
		next := a
		next.Key.IP = host(3).IP
		spacing := append(events[:len(events):len(events)],
			acdTimer(a, acdBegin, 65019, 1000), acdTimer(a, acdPoll, 66019, 0),
			acdLinkReset(a, 66020), acdTimer(next, acdBegin, 125019, 0),
			acdTimer(next, acdPoll, 125019, 0), acdTimer(next, acdBegin, 126018, 0),
			acdTimer(next, acdBegin, 126019, 0), acdTimer(next, acdPoll, 126019, 0))
		spaced := run(t, "different-candidates", a, false, spacing,
			append(kinds, 0, 5, 0, 3, 3, 3, 0, 5)...)
		if spaced[22].ACD.RateAt != 66019 || spaced[27].Now-spaced[21].Now != 60000 ||
			spaced[21].ACD.Key == spaced[27].ACD.Key {
			t.Fatal("link reset or jitter defeated the interval between first probes")
		}
		// The tenth loss was at 5019 ms. Link reset must preserve the limit.
		events = append(events, acdLinkReset(a, 5020), acdTimer(a, acdBegin, 65018, 0),
			acdTimer(a, acdBegin, 65019, 0), acdFrame(a, 65020, claim))
		got := run(t, "rate-boundary", a, false, events, append(kinds, 0, 3, 0, 4)...)
		if got[23].ACD.Conflicts != 10 || got[23].ACD.RateAt != 65020 {
			t.Fatal("conflict count failed to saturate or rate timer failed to restart")
		}
	})
}
