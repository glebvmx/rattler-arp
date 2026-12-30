//go:build arpe2e

package linuxarp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glebvmx/rattler-arp/oracle"
	"github.com/glebvmx/rattler-arp/simulator"
)

// Run only inside a fresh user and network namespace. The kernel owns
// 192.0.2.2 in a second namespace. Only the worker answers for 192.0.2.1.
func TestLinuxPeers(t *testing.T) {
	for _, vlan := range []uint16{65535, 100} {
		t.Run(fmt.Sprintf("vlan=%d", vlan), func(t *testing.T) {
			testLinuxPeer(t, vlan)
		})
	}
}

func isolatedNetwork(t *testing.T, ctx context.Context) func(...string) string {
	t.Helper()
	run := func(args ...string) string {
		t.Helper()
		c, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		out, err := exec.CommandContext(c, args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	origin := os.Getenv("ARP_ORIG_NS")
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil || !strings.HasPrefix(origin, "net:[") || self == origin ||
		run("ip", "-o", "link", "show", "up") != "" ||
		run("ip", "-4", "route", "show", "table", "all") != "" ||
		run("ip", "-6", "route", "show", "table", "all") != "" {
		t.Fatal("expected a fresh, isolated test network namespace")
	}
	return run
}

func testLinuxPeer(t *testing.T, vlan uint16) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	run := isolatedNetwork(t, ctx)
	origin := os.Getenv("ARP_ORIG_NS")
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	// Do not use named network namespaces or touch the host mount table.
	child := exec.CommandContext(ctx, "unshare", "--net", "--", "sleep", "60")
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	}()
	pid := strconv.Itoa(child.Process.Pid)
	for deadline := time.Now().Add(3 * time.Second); ; {
		other, err := os.Readlink("/proc/" + pid + "/ns/net")
		if err == nil && other != self && other != origin {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("peer namespace not ready: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	peer := func(args ...string) string {
		t.Helper()
		return run(append([]string{"nsenter", "--target", pid, "--net", "--"}, args...)...)
	}
	dev := "arp7b"
	if vlan == 100 {
		dev = "arp7b.100"
	}
	pair := func() {
		t.Helper()
		run("ip", "link", "add", "name", "arp7a", "index", "777", "type", "veth", "peer", "name", "arp7b")
		run("ip", "link", "set", "arp7b", "netns", pid)
		run("ip", "link", "set", "arp7a", "address", "02:00:00:00:00:01", "up")
		peer("ip", "link", "set", "arp7b", "address", "02:00:00:00:00:02", "up")
		if vlan == 100 {
			peer("ip", "link", "add", "link", "arp7b", "name", dev, "type", "vlan", "id", "100")
			peer("ip", "link", "set", dev, "up")
		}
		peer("ip", "addr", "add", "192.0.2.2/24", "dev", dev)
	}
	pair()
	const mac, target, peerMAC = 0x020000000001, 0xc0000202, 0x020000000002
	key := oracle.Key{Interface: 777, VLAN: vlan, IP: 0xc0000201}
	type observation struct {
		Generation uint64
		Now        uint64
		Operation  string
		Action     oracle.Action
		Neighbor   string
	}
	var log []observation
	var inputs []simulator.SessionEvent
	var port *Port
	var gen, now uint64
	record := func(op string, action oracle.Action, neighbor string) {
		log = append(log, observation{gen, now, op, action, neighbor})
	}
	lookup := func(hit bool) {
		t.Helper()
		now++
		a, err := port.Lookup(ctx, now, target)
		if err != nil || (hit && (a.Kind != 1 || a.MAC != peerMAC)) || (!hit && a.Kind != 2) {
			t.Fatalf("lookup hit=%t: %+v %v", hit, a, err)
		}
		record("lookup", a, "")
	}
	bind := func(k oracle.Key) {
		t.Helper()
		gen++
		now++
		p, err := Open(ctx, os.Getenv("ARP_WORKER"), k, mac, gen, now)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		port = p
		record(fmt.Sprintf("bind-vlan-%d", k.VLAN), oracle.Action{}, "")
		lookup(false)
	}
	closePort := func() {
		t.Helper()
		inputs = append(inputs, port.history...)
		if err := port.Close(); err != nil {
			t.Fatal(err)
		}
	}
	fence := func(reason string) {
		t.Helper()
		inputs = append(inputs, port.history...)
		now++
		// Expect a parsed change AND a verified worker fence. A socket
		// failure or a failed replay also wraps ErrChanged but fails here.
		if err := port.Check(ctx, now); err != ErrChanged {
			t.Fatalf("%s failed to fence generation %d: %v", reason, gen, err)
		}
		inputs = append(inputs, simulator.SessionEvent{Generation: gen, Event: oracle.Event{Kind: oracle.SessionFence, Now: now}})
		if _, err := port.Lookup(ctx, now, target); err == nil {
			t.Fatal("a stale handle served a lookup")
		}
		if _, err := port.Request(ctx, now, target); err == nil {
			t.Fatal("a stale handle sent a request")
		}
		record(reason, oracle.Action{}, "")
	}
	receive := func(kind uint8) {
		t.Helper()
		now++
		for deadline := time.Now().Add(3 * time.Second); ; {
			a, err := port.Receive(ctx, now)
			if errors.Is(err, ErrEmpty) && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			if err != nil || a.Kind != kind {
				t.Fatalf("receive want kind %d: %+v %v", kind, a, err)
			}
			rx := port.history[len(port.history)-1].Event
			pkt, err := oracle.DecodeFrame(rx.Data, mac, vlan)
			if err != nil || rx.Kind != 7 || pkt.SPA != target || pkt.SHA != peerMAC || pkt.TPA != key.IP {
				t.Fatalf("unexpected kernel frame: %+v %v", pkt, err)
			}
			record("receive", a, "")
			return
		}
	}
	neighbor := func() string {
		return peer("ip", "-4", "neigh", "show", "to", "192.0.2.1", "dev", dev)
	}
	checkBoth := func() {
		t.Helper()
		lookup(true)
		entry := neighbor()
		if !strings.HasPrefix(entry, "192.0.2.1 ") || !strings.Contains(entry, " lladdr 02:00:00:00:00:01 ") ||
			strings.Contains(entry, "FAILED") || strings.Contains(entry, "INCOMPLETE") {
			t.Fatalf("unexpected Linux neighbor on %s: %q", dev, entry)
		}
		record("ip-neigh", oracle.Action{}, entry)
	}
	forget := func() {
		t.Helper()
		peer("ip", "-4", "neigh", "del", "192.0.2.1", "dev", dev)
		if entry := neighbor(); entry != "" {
			t.Fatalf("neighbor still present: %q", entry)
		}
	}
	trigger := func() {
		peer("bash", "--noprofile", "--norc", "-c", "printf x >/dev/udp/192.0.2.1/9")
	}
	resolve := func() {
		t.Helper()
		now++
		a, err := port.Request(ctx, now, target)
		if err != nil || a.Kind != 5 || len(a.Data) != 60 {
			t.Fatalf("request: %+v %v", a, err)
		}
		record("request", a, "")
		receive(0)
		checkBoth()
	}

	// A real Linux request on the wrong VLAN must not learn or answer.
	wrong := key
	wrong.VLAN = 101
	bind(wrong)
	trigger()
	receive(3)
	lookup(false)
	if entry := neighbor(); !strings.Contains(entry, "INCOMPLETE") {
		t.Fatalf("wrong VLAN should leave Linux unresolved: %q", entry)
	} else {
		record("ip-neigh", oracle.Action{}, entry)
	}
	forget()
	closePort()
	bind(key)
	resolve()
	closePort()
	bind(key) // Restart with a warm Linux neighbor but a cold worker cache.
	forget()
	trigger()
	receive(6)
	checkBoth()

	run("ip", "addr", "add", "192.0.2.253/32", "dev", "arp7a")
	fence("newaddr")
	bind(key)
	resolve() // DELADDR must retire a session with a live neighbor.
	run("ip", "addr", "del", "192.0.2.253/32", "dev", "arp7a")
	fence("deladdr")
	bind(key)
	resolve()
	run("ip", "link", "del", "arp7a")
	pair() // Reuse the index and both MACs before polling the old monitor.
	fence("dellink-reuse")
	bind(key)
	resolve()
	closePort()
	// Exhaust an independent replay history through the public API. A
	// copied handle must not outlive the descriptors it shares.
	budget, err := Open(ctx, os.Getenv("ARP_WORKER"), key, mac, gen+1, now)
	if err != nil {
		t.Fatal(err)
	}
	defer budget.Close()
	handle := *budget
	for i := 1; i < maxHistory; i++ {
		if a, err := budget.Lookup(ctx, now, target); err != nil || a.Kind != 2 {
			t.Fatalf("history entry %d: %+v %v", i+1, a, err)
		}
	}
	if _, err := budget.Lookup(ctx, now, target); !errors.Is(err, ErrLimit) {
		t.Fatalf("excess operation did not retire port: %v", err)
	}
	if err := handle.Check(ctx, now); err != ErrChanged || handle.history != nil {
		t.Fatal("copied handle retained the expired session")
	}
	run("ip", "link", "del", "arp7a")

	// A single Linux peer makes each expected cache either empty or a
	// singleton. Include the full oracle snapshot for every replay input.
	type snapshot struct {
		Session oracle.Session
		Action  oracle.Action
		Peer    *oracle.Entry
	}
	var expected []snapshot
	state := oracle.State{TTL: sessionTTL, Capacity: sessionCapacity}
	var q oracle.Session
	for _, v := range inputs {
		var a oracle.Action
		state, q, a = oracle.SessionStep(state, q, v.Generation, v.Event)
		snap := snapshot{Session: q, Action: a}
		k := q.Local
		k.IP = target
		if entry, ok := state.Cache[k]; ok {
			snap.Peer = &entry
		}
		if len(state.Cache) > 1 || (len(state.Cache) == 1 && snap.Peer == nil) {
			t.Fatal("unexpected peer in replay cache")
		}
		expected = append(expected, snap)
	}
	data, err := json.Marshal(struct {
		Local    oracle.Key
		Target   uint32
		Inputs   []simulator.SessionEvent
		Expected []snapshot
		Events   []observation
	}{key, target, inputs, expected, log})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("linux-evidence %s", data)
}
