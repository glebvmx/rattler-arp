//go:build arpe2e

package linuxarp

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/glebvmx/rattler-arp/core"
	"github.com/glebvmx/rattler-arp/oracle"
	"github.com/glebvmx/rattler-arp/simulator"
)

// Reconstruct the IPv4 unicast path for a configured LAN client renewing
// its lease. Linux owns the gateway. Only fixed peer stimuli go on the
// disposable wire. Mirror the observed outcomes as they arrive.
func TestLinuxCore(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	run := isolatedNetwork(t, ctx)
	run("ip", "link", "add", "name", "gw", "index", "777", "type", "veth", "peer", "name", "client")
	defer run("ip", "link", "del", "gw")
	run("ip", "link", "set", "gw", "address", "02:00:00:00:00:01", "up")
	run("ip", "link", "set", "client", "address", "02:00:00:00:00:02", "up")
	run("ip", "link", "add", "link", "gw", "name", "lan", "type", "vlan", "id", "100")
	run("ip", "link", "set", "lan", "up")
	run("ip", "addr", "add", "192.0.2.1/24", "brd", "+", "dev", "lan")
	client, err := net.InterfaceByName("client")
	if err != nil {
		t.Fatal(err)
	}
	index := client.Index
	fd, err := openPacket(index)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	receive := func(op uint8, retry []byte) []byte {
		t.Helper()
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			frame, err := receiveFrame(fd, index)
			if err != nil {
				t.Fatal(err)
			}
			if frame == nil {
				time.Sleep(2 * time.Millisecond)
				continue
			}
			// If the test process was delayed, an exact retransmission
			// can precede the reply. Never ignore a different frame.
			if bytes.Equal(frame, retry) {
				t.Log("skipped duplicate Linux request")
				continue
			}
			p, err := oracle.DecodeFrame(frame, 0x020000000002, 100)
			if err != nil || p.Op != op || p.SHA != 0x020000000001 || p.SPA != 0xc0000201 || p.TPA != 0xc0000202 {
				t.Fatalf("unexpected Linux frame for op %d: %+v, %v", op, p, err)
			}
			return frame
		}
		t.Fatal("timed out waiting for Linux ARP")
		return nil
	}
	send := func(s string) []byte {
		t.Helper()
		frame, err := hex.DecodeString(s + strings.Repeat("00", 14))
		if err != nil {
			t.Fatal(err)
		}
		if err := sendFrame(fd, index, frame); err != nil {
			t.Fatal(err)
		}
		return frame
	}
	neighbor := func() string {
		return run("ip", "-4", "neigh", "show", "to", "192.0.2.2", "dev", "lan")
	}
	const mac = 0x020000000001
	local := oracle.Key{Interface: 777, VLAN: 100, IP: 0xc0000201}
	remote := oracle.Key{Interface: 777, VLAN: 100, IP: 0xc0000202}
	capture := simulator.CoreCapture{Source: "sanitized", Trace: simulator.CoreTrace{
		Version: 1, TTL: 30000, Capacity: 1,
		Ports: []oracle.CorePort{{Interface: 777, VLAN: 100, Peers: []uint32{remote.IP}}},
	}}
	probe := newLiveProbe(ctx, t)
	header := simulator.LiveStart{Version: 1, Epoch: 1, Source: capture.Source, Config: core.Config{Ports: capture.Trace.Ports, TTL: capture.Trace.TTL, Capacity: capture.Trace.Capacity}}
	probe.push(t, header, "ready")
	record := func(e oracle.Event, a oracle.Action, completed uint64) {
		e.Now = uint64(len(capture.Trace.Events) + 1)
		capture.Trace.Events = append(capture.Trace.Events, oracle.CoreEvent{Generation: 1, Revision: 1, Event: e})
		capture.Expected = append(capture.Expected, oracle.CoreResult{Action: a, Completed: completed, Cancelled: []uint64{0}})
		idx := len(capture.Trace.Events) - 1
		mirrored := simulator.LiveEvent{Epoch: 2, Sequence: e.Now, Input: capture.Trace.Events[idx], Expected: capture.Expected[idx]}
		if idx == 0 {
			// Drop sequence 2, then deliver it late. Neither copy may be applied.
			lost := mirrored
			lost.Epoch = 1
			probe.push(t, lost, "match")
			lost.Sequence = 3
			probe.push(t, lost, "lost")
			lost.Sequence = 2
			probe.push(t, lost, "discarded")
			header.Epoch = 2
			probe.push(t, header, "ready")
		}
		probe.push(t, mirrored, "match")
	}
	// Stamps, the ticket and its retirement are the adapter's mapping
	// of the observed lifecycle, not fields in Linux's neighbor table.
	record(oracle.Event{Kind: oracle.CoreBind, Key: local, MAC: mac}, oracle.Action{}, 0)
	record(oracle.Event{Kind: 1, Key: remote}, oracle.Action{Kind: 2}, 0)
	ticket := []byte{192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	if entry := neighbor(); entry != "" {
		t.Fatalf("unexpected warm neighbor %q", entry)
	}
	earlyDelivery(t, fd)
	if entry := neighbor(); entry != "" {
		t.Fatal("early delivery populated neighbor", entry)
	}
	// A single UDP byte triggers the kernel lookup without running DHCP.
	run("bash", "--noprofile", "--norc", "-c", "printf x >/dev/udp/192.0.2.2/9")
	request := receive(1, nil)
	if entry := neighbor(); !strings.Contains(entry, "INCOMPLETE") {
		t.Fatalf("missing unresolved neighbor %q", entry)
	}
	record(oracle.Event{Kind: 10, Key: remote, MAC: mac, Data: ticket}, oracle.Action{Kind: 5, Data: request}, 0)
	if entry := neighbor(); !strings.Contains(entry, "INCOMPLETE") {
		t.Fatal("shadow modified unresolved neighbor", entry)
	}
	reply := send("0200000000010200000000028100006408060001080006040002" +
		"020000000002c0000202020000000001c0000201")
	for deadline := time.Now().Add(time.Second); ; {
		entry := neighbor()
		if strings.Contains(entry, " lladdr 02:00:00:00:00:02 REACHABLE") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unconfirmed neighbor %q", entry)
		}
		time.Sleep(2 * time.Millisecond)
	}
	record(oracle.Event{Kind: 7, Key: local, MAC: mac, Data: reply}, oracle.Action{}, 0)
	expectDelivery(t, fd, 'x', request)
	run("bash", "--noprofile", "--norc", "-c", "printf w >/dev/udp/192.0.2.2/9")
	expectDelivery(t, fd, 'w', nil)
	t.Log("verified early, broadcast, cold and warm UDP delivery")
	poll := []byte{192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0}
	record(oracle.Event{Kind: 10, Key: remote, MAC: mac, Data: poll}, oracle.Action{Kind: 1, MAC: 0x020000000002}, 1)
	query := send("ffffffffffff0200000000028100006408060001080006040001" +
		"020000000002c0000202000000000000c0000201")
	answer := receive(2, request)

	before := neighbor()
	record(oracle.Event{Kind: 7, Key: local, MAC: mac, Data: query}, oracle.Action{Kind: 6, Data: answer}, 0)
	probe.push(t, simulator.LiveEnd{Epoch: 2, Next: 7}, "complete")
	if after := neighbor(); after != before || !strings.Contains(after, " lladdr 02:00:00:00:00:02 ") {
		t.Fatalf("neighbor changed at disconnect: %q -> %q", before, after)
	}
	for end := time.Now().Add(50 * time.Millisecond); time.Now().Before(end); {
		if extra, err := receiveFrame(fd, index); err != nil || extra != nil {
			t.Fatalf("unexpected ARP emission %x: %v", extra, err)
		}
		time.Sleep(time.Millisecond)
	}
	// The kernel still owns the address after disconnect.
	send("ffffffffffff0200000000028100006408060001080006040001" + "020000000002c0000202000000000000c0000201")
	if !bytes.Equal(receive(2, nil), answer) {
		t.Fatal("owner reply changed after disconnect")
	}
	data, err := json.Marshal(capture)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("core-linux-evidence %s", data)
	report, err := simulator.CompareCore(ctx, os.Getenv("ARP_WORKER"), capture)
	if err != nil || len(report.Differences) != 0 {
		t.Fatalf("shadow comparison: %v, differences: %+v", err, report.Differences)
	}
	// A change to a reference frame must be visible even in padding.
	answer[len(answer)-1] ^= 1
	report, err = simulator.CompareCore(ctx, os.Getenv("ARP_WORKER"), capture)
	if err != nil || len(report.Differences) != 1 || report.Differences[0].Event != 6 {
		t.Fatalf("altered reference: %v, differences: %+v", err, report.Differences)
	}
}
