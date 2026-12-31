package core_test

import (
	"context"
	"fmt"
	"os"

	"github.com/glebvmx/rattler-arp/core"
)

func ExampleRuntime_Step() {
	ctx := context.Background()
	rt, err := core.Open(ctx, os.Getenv("ARP_WORKER"), core.Config{
		TTL: 30000, Capacity: 16,
		Ports: []core.Port{{VRF: 7, Interface: 1, VLAN: core.Untagged, Peers: []uint32{0xc0000202}}},
	})
	if err != nil {
		panic(err)
	}
	defer func() {
		if err := rt.Close(); err != nil {
			panic(err)
		}
	}()
	x := core.Input{VRF: 7, Generation: 1, Revision: 1, Event: core.Event{
		Kind: core.Bind, Now: 1, Key: core.Key{Interface: 1, VLAN: core.Untagged, IP: 0xc0000201}, MAC: 0x020000000001,
	}}
	bound, err := rt.Step(ctx, x)
	if err != nil {
		panic(err)
	}
	if !bound.Core.Active {
		panic("inactive port")
	}
	x.Event.Kind = core.Resolve
	x.Event.Now = 2
	x.Event.Data = core.ResolveData(x.Event.Key.IP, 11)
	x.Event.Key.IP = 0xc0000202
	proposal, err := rt.Step(ctx, x)
	if err != nil {
		panic(err)
	}
	fmt.Println(proposal.Result.Action.Kind == core.SendRequest)

	// Retire the unresolved ticket before closing the port.
	x.Event = core.Event{Kind: core.Fence, Now: 3, Key: core.Key{Interface: 1, VLAN: core.Untagged}}
	fenced, err := rt.Step(ctx, x)
	if err != nil {
		panic(err)
	}
	fmt.Println(fenced.Result.Cancelled[0])
}
