# Core SDK for Go

[Example](core/example_test.go) · [Public API](core/runtime.go) · [Event rules](CORE.md#events) · [Tests](core/sdk_test.go) · [Roadmap](ROADMAP.md#integration-roadmap-through-v200)

Use `github.com/glebvmx/rattler-arp/core` to evaluate ARP events one at a time. Each runtime starts one local Rattler process. It retains separate cache, policy, clock and resolution slots per port between calls. It never sends a frame or writes a neighbor. Rattler NOS compatibility requires [separate evaluation](ROADMAP.md#optional-consumer-evaluation). For address checks, inspected ingress and packet queues use the separate [host runtime](HOST.md#unified-runtime).

## Start a session

Use the v1.4.0 Go sources and matching Linux x86-64 worker. The new host stream changes the executable digest. Upgrade the SDK and worker together. Core does not drive ACD. The common frame encoder now broadcasts Link-Local replies. The source archive omits executables. Obtain the retained worker from the [verified checkout](PROOFS.md#reproduce-the-checks), check the [manifest](ci/stand/proofs.sha256) and set `ARP_WORKER` to its absolute path for the example and tests. Use an immutable regular executable on a trusted filesystem with procfs mounted. The SDK takes the path explicitly. It hashes the opened file, checks `core.WorkerSHA256` and executes that descriptor with an empty environment.

```go
rt, err := core.Open(ctx, workerPath, core.Config{
    TTL: 30000, Capacity: 16,
    Ports: []core.Port{{VRF: 7, Interface: 1, VLAN: core.Untagged,
        Peers: []uint32{0xc0000202}}},
})
if err != nil {
    return err
}
```

Always call `rt.Close()` and check its error. The [complete example](core/example_test.go) binds a port, requests resolution and fences the port to retire ticket 11. The host drives the following sequence.

1. Submit `core.Input` through `rt.Step(ctx, input)` in causal order. Set `Port` to the zero-based index and retain the original VRF, generation, revision and link metadata on every delivery. Begin with `core.Bind` at a positive generation and revision. Supply complete trusted policy only on bind and update. Represent addresses as integers in network significance order and time in monotonic milliseconds per port.
2. Use `Lookup`, `Tick`, `InstallStatic`, `RemoveStatic`, `Receive` and `Resolve` according to the [event contract](CORE.md#events). Use `ResolveData(localIP, ticket)` for a new request and ticket zero to poll. The host services timers, owns packet buffers and interprets `Result.Replaced`, `Completed` and per-slot `Cancelled` exactly once.
3. Inspect `Snapshot.Result.Action`, `Snapshot.Core` and all retirements even on `Rejected`. A bad newer configuration can cancel work and deactivate a port. Fence the previous generation before reuse or a VRF move. Poll after learning a binding. Forward no proposal automatically.
4. Fence each active port before shutdown to collect cancellations. Close discards the worker and checks EOF and exit. Opening a new session starts empty. The host must invalidate stale inputs, reconcile tickets and cooldowns, and bind fresh generations from validated policy.

## Limits and failures

A session accepts 1–32 distinct VRF/interface/VLAN tuples. Each has 1–16 fixed peer slots, 0–64 cache rows and up to 64 trusted rows. Event data is limited to 2,048 bytes. Port and peer order remain fixed. Reopen to change topology. The 4,096-event limit of a batch capture does not apply to a stream. The runtime retains current state rather than accumulating an event log. The host bounds queued callers and retained snapshots.

Calls serialize within one session. Order concurrent producers before submitting if order matters. Do not mutate input slices during a call. The host may reuse them after return. Returned snapshots own their data. Each response is checked against a separate Go model before delivery. This costs extra CPU and memory. No latency or failover guarantee is implied.

| Outcome | Host action |
| --- | --- |
| `errors.Is(err, core.ErrInput)` | Fix the envelope. No event was dispatched. |
| Context cancellation before admission | The caller can drop the unsent event. The session remains usable unless closed separately. |
| `errors.Is(err, core.ErrClosed)` | Stop using this session. A failed exchange may have advanced the worker. Discard pending proposals, fence the old session and reconcile before recovery. Never retry automatically. |
| No Go error | Process the verified snapshot including any rejection or conflict. |

Step checks the context after serializing the event, immediately before reserving the next sequence number. Passing this check admits the exchange. Cancellation racing the first write can therefore terminate the session even if the worker never received a full request. The startup context controls the handshake. Each handshake and event exchange has a 60-second ceiling and honors earlier context cancellation. In-flight cancellation closes the runtime and wraps both the context error and `ErrClosed` for Step. Close waits for serialized work, then allows five seconds for shutdown. No background restart occurs.

## Local protocol

The private `--core-stream` mode uses a little-endian 32-bit request length followed by at most 4,096 bytes. The first request contains the existing Core header with version byte 2 and the complete port list. Each later request contains exactly one existing Core event. A zero length ends the session. Replies contain a little-endian 64-bit sequence and 32-bit byte length. Sequence zero acknowledges configuration with an empty body. Each event increments the sequence and carries one full snapshot of at most 8,192 bytes. The reader rejects invalid lengths, truncation, extra bytes within the reply, sequence errors and semantic mismatches. The original `--core` protocol and version 1 JSON captures are unchanged.

The [stand](ci/README.md) compares both captures with batch results and independent expected actions. Two additional tests transfer the emitted Ethernet request and reply between actual worker ports on tagged and untagged links. See [verification boundaries](PROOFS.md#trusted-base) and [security responsibilities](SECURITY.md).
