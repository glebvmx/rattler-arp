# HOP NOS Core shadow replay

[Design](DESIGN.md#hop-nos-core-boundary) · [Example capture](simulator/sample-core.json) · [CLI](cmd/arp-shadow/main.go) · [Proofs](PROOFS.md#obligations)

This is a proposed offline contract owned by rattler-arp. The bundled example and peer scenarios are synthetic. No Core API, trace provenance or deployment has been verified. The existing neighbor owner keeps all authority.

## Run a comparison

Use a retained worker that matches [the manifest](ci/stand/proofs.sha256). The command reads one bounded capture on stdin and writes JSON to stdout. It does not open network sockets, issue Netlink operations, change a route or transmit any proposed frame. The worker path is a trusted local executable.

```sh
export ARP_WORKER="$PWD/bazel-bin/wire/worker"
go run ./cmd/arp-shadow < simulator/sample-core.json
```

In this example VRF 7 binds one endpoint, submits ticket 11, ignores a reply marked with a future revision, learns from the current reply and completes ticket 11 at the next poll. The lookup at 112 ms misses because the row learned at 12 ms has a TTL of 100 ms.

| Executable exit | Meaning |
| --- | --- |
| 0 | The worker matched the Go model and every proposed result matched the supplied reference. |
| 1 | The worker matched the Go model but at least one reference decision differed. See `Differences`. |
| 2 | Input, execution, verification or output failed. Discard the report. |

Use the executable directly when distinguishing these exit codes. `go run` can report both failures as exit 1.

## Capture format, version 1

The [Go types](simulator/shadow.go) define the JSON field names. Supply all fields with exact case, once each. Unknown or duplicate fields and trailing documents fail. Use integer literals without rounding, especially for 64-bit timestamps and tickets. Encode IPv4 and MAC as unsigned integers in network significance order. Byte strings use standard base64. Empty `Data` and `Trusted` may also be explicit `null`. The overall document limit is 16 MiB.

- `Source` is `synthetic` or `sanitized`. This label is a declaration by the capture producer.
- `Trace` contains `Version` 1, `TTL` in milliseconds, `Capacity` from 0 through 64 per port, `Ports` and `Events`. Array order is the serialization order. The clock is per port.
- Each of 1–32 ports declares a unique tuple of `VRF`, `Interface` and `VLAN`, plus 1–16 distinct IPv4 `Peers` in fixed slot order. Interface zero is invalid. VLAN 65535 means untagged. VLAN 0 is a priority tag. VRF zero is valid.
- Each of 1–4,096 events carries a zero-based `Port` index, independently captured `VRF`, `Generation`, `Revision`, `Strict`, `Trusted` and an `Event`. Only bind and update can supply a policy. A trusted snapshot holds at most 64 unique IPv4 keys accepted by the [library predicate](src/lib.rt#L4) and a valid MAC per key, as `IP` and `MAC`. The trusted writer must also enforce site-specific address restrictions.
- `Event` contains `Kind`, `Now` in milliseconds, `Key` with `Interface`, `VLAN` and `IP`, `MAC` and `Data` of at most 2,048 bytes. Capture each delivery's original scope, including late frames. The adapter never repairs a stale stamp by assigning the current one.
- `Expected` contains one independently recorded outcome per event in matching order. Each outcome includes `Action` with `Kind`, `MAC` and `Data`, ticket IDs `Replaced` and `Completed`, and `Cancelled` with one ID per declared slot. Zero means no retirement. Compare every frame byte, including padding. Action kinds are 0 for no output, 1 for hit, 2 for miss, 3 for rejection, 4 for conflict, 5 for a proposed request and 6 for a proposed reply. Do not derive acceptance references from the candidate.

## Events

The selected port owns the cache, allowlist and resolver slots. The worker checks the captured VRF and link against that port. A stale or out-of-scope envelope cannot advance its clock. Administrators must be distinguished from packet sources before building a capture.

| Kind | Meaning and fields |
| --- | --- |
| 18 | Bind a strictly newer generation with a positive revision. Supply local key, local MAC, empty data and the complete policy. |
| 19 | Replace configuration in the active generation at a strictly higher revision. Same payload as bind. |
| 20 | Fence the exact active generation and revision, even with a late timestamp. Supply the link. |
| 0 | Purge expired dynamic entries on the selected port. Supply the link. |
| 1 | Look up the remote key at the supplied time. |
| 2, 3 | Install a static remote key and MAC or remove a static key. These are control-plane commands. |
| 7 | Receive Ethernet bytes without FCS, using the exact local key and MAC. |
| 10 | Resolve a declared remote key, using the local MAC. Supply the four local IPv4 bytes and an eight-byte per-peer ticket in big-endian order. Zero polls the existing slot. |

For unused fields use zero or empty values. Only 18 and 19 can advance the lifetime stamp. Other events require the exact active stamp. Data events use the existing [ARP rules](DESIGN.md#state-and-transition-rules) and [resolver](DESIGN.md#next-hop-resolution). Poll after a reply to complete a pending ticket. No raw transmit command is exposed.

A newer admitted configuration first invalidates both tables and cancels every pending ticket. A regressing timestamp, invalid local identity or nonempty configuration payload consumes the new stamp and leaves the endpoint inactive. A malformed capture envelope fails before replay. A successful update starts with empty cache and the new trust snapshot. Reapply authorized static rows explicitly. Fencing also clears policy. A restart in the trace consists of fencing each old endpoint and binding a higher generation. For a VRF move, fence the old port before binding the destination.

Each slot keeps its ticket high-water mark and last request time across reconfiguration of that port. The trace does not persist those values across independent invocations. The real owner must handle restart persistence, scope changes, physical-link cooldown, timer service, buffer cancellation and arbitration. Never concatenate disjoint captures as if they shared state.

## Evidence and rollback

[RunCore](simulator/core.go) checks each reported clock, identity, policy, slot, action, retirement and cache against the independent [Go transition](oracle/core.go). [CompareCore](simulator/shadow.go) then compares actions and retirements against the external reference by position. It reports every differing event with a one-based index, expected and proposed decisions. The reference does not attest to internal state.

`Shadow` is always true. `Ports` contains counters in input order. Requests and replies count proposals. `Pending` is the final number of occupied slots. `Snapshots` contains the complete addressed port after each event, including any expired rows awaiting purge. A raw snapshot is unsuitable as a forwarding table. Output can exceed input size. Restrict access to captures and reports.

For Core acceptance, record the contract revision, owner approval, capture provenance and digest, tested commit, worker digest, reports and disposition of differences. Use consistently anonymized examples covering VRF isolation, interface reuse, configuration replacement, retries, cancellation and recovery. Validate rollback with the existing owner before considering any handover.

To stop shadow operation, stop feeding copies, discard the candidate state and keep the existing owner serving neighbors. No packet queue, timer, neighbor entry or socket changes hands in this adapter. If a future integration transfers ownership, it must first fence candidate outputs and reconcile outstanding tickets before restoring the previous writer from its own validated state. That cutover is outside this contract.
