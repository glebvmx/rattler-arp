# Live shadow receiver

[Sample feed](simulator/sample-live.jsonl) · [Go types](simulator/live.go) · [Core SDK](SDK.md) · [Event rules](CORE.md#events) · [Integration roadmap](ROADMAP.md#integration-roadmap-through-v200)

The v1.2.0 receiver checks copies of events and independent decisions as they arrive. It starts the [worker pinned for this release](ci/stand/proofs.sha256) once per epoch. It exposes no transmit, route, packet-queue or neighbor-write callback. The established owner continues to serve traffic. The stand uses Linux as that owner. The planned Rattler NOS producer has not been tested.

## Try the sample

Set `ARP_WORKER` to the absolute path of the verified executable on Linux x86-64. The [source release](ci/README.md) omits the executable. See [SDK prerequisites](SDK.md#start-a-session). From this checkout run

```sh
go run ./cmd/arp-shadow -live < simulator/sample-live.jsonl
```

Expect a ready report, six matches and a complete report with `Next=7`. Without `-live`, the command still reads one [offline capture](CORE.md). The Go entry point is `simulator.CompareLive(ctx, worker, in, out)`. It reads from an `io.Reader`, writes to an `io.Writer` and returns the final report and error. The caller owns the transport and must unblock reads and writes on cancellation.

## Producer contract

Send UTF-8 JSON objects, one per line, each including its final LF within 64 KiB. Field names and integer widths follow the [Go types](simulator/live.go). Supply every input field once with exact case. Unknown fields, duplicate keys, malformed payloads and trailing documents fail. Use integer encoding without floating-point conversion. The original [Core limits and byte conventions](CORE.md#capture-format-version-1) apply to each event, port and reference. There is no 4,096-event batch limit.

| Record | Required fields and meaning |
| --- | --- |
| `LiveStart` | `Version` 1, positive `Epoch`, `Source` of `synthetic` or `sanitized`, and `Config` with TTL in milliseconds, capacity and ordered ports. Start from empty dynamic state. |
| `LiveEvent` | `Epoch`, `Sequence`, `Input` and `Expected`. Supply the original VRF, interface, VLAN, generation, policy revision and time in the SDK input. Record the independent reference before comparing. |
| `LiveEnd` | `Epoch` and `Next` equal to the next unused sequence number. Close the input after this line. Every declared port must have received an initial successful bind. |

Use a single sequence across all ports in an epoch. Begin at 1 and reserve the maximum uint64 for the terminal `Next`. Assign sequence numbers before any queue that may drop a copy. Preserve port and slot order. A port's first event must bind it successfully on both sides. Feed authoritative policy updates, timers, static configuration, deliveries and ticket retirements in causal order. Keep late events' original stamps. The reference covers action kind, MAC, every frame byte including padding, replaced and completed tickets, and the cancellation vector in slot order.

## Loss and recovery

A duplicate, gap or out-of-order event retires the worker before applying that event. The receiver reports `lost` with the observed `Sequence` and expected `Next`. Further well-formed events from the affected epoch produce `discarded`. The old session cannot resume. To recover on that stream, send another start with a strictly greater epoch and repeat each port's initial bind from a known cold boundary. Epochs order observations independently of interface generations.

A new worker cannot infer warm cache rows, pending buffers, prior ticket watermarks or rate limits. A fresh header alone cannot reconstruct those values. If a real owner is warm, replay a complete, independently recorded history from a known cold point or stop comparison. Never reset the owner for this purpose. Cross-connection freshness and replay protection belong to the producer. The receiver keeps no persistent epoch ledger.

Reports are incremental. `Shadow` is always true. `Status` is `ready`, `match`, `difference`, `lost`, `discarded` or `complete`. Event reports identify the port and sequence. `Fields` lists differing names without embedding addresses, packet contents or ticket IDs. Compared, Differences, Losses and Discarded are cumulative across recovered epochs. Losses counts interruptions, not the unknown number of missing copies. Require a final complete report and a successful shutdown before using the totals.

| Executable exit | Meaning |
| --- | --- |
| 0 | Complete stream with no differences or interruptions. |
| 1 | Complete stream with differences or recovered loss. Review every discrepancy. |
| 2 | Invalid or truncated stream, failed worker or transport error. Discard incomplete results. |

Invoke a built command directly to distinguish nonzero exit codes. Drain output concurrently. The receiver can block on either pipe. Keep it off the forwarding path and bound the producer's copy queue. On disconnect, stop copying and discard candidate state. Never use reports as permission to send or modify neighbors.

## Evidence and remaining dependency

[Command tests](cmd/arp-shadow/live_test.go) cover multiple VRFs, duplicate and missing copies, late delivery, pending work at reset, every reference field and broken pipes. The [isolated VLAN test](linuxarp/core_linux_test.go) mirrors bind, lookup, resolution, reply, poll and reverse request while Linux owns the address. It exercises a sequence gap and recovery, checks the observed neighbor and watches for extra ARP frames for 50 ms after comparison. Linux must answer again after disconnect. The capture tolerates exact Linux request retries before the reply. It cannot attribute a byte-identical duplicate during that interval. The [stand](ci/README.md) retains both reports and compares the original six-event capture byte for byte.

These tests cover the receiver and one Linux observation path. The Rattler NOS integration requires a separately authorized copy producer and reference decisions for the [next integration tests](ROADMAP.md#integration-roadmap-through-v200). Live Rattler NOS delivery, deployment and ownership transfer have not been tested.
