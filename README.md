<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/qedran-dark.svg">
  <img src="assets/qedran-light.svg" width="360" alt="QEDRAN — Quod Erat Demonstrandum.">
</picture>

# ARP for Ethernet and IPv4

[Qedran](https://github.com/glebvmx/rattler) · **Designed for AI. Verified by mathematics.**

AnTT results apply only to the stated properties and assumptions. Full compiler correctness remains open.

[Русский](README.ru.md) · [Design](DESIGN.md) · [Proofs](PROOFS.md) · [Simulator](simulator/README.md) · [Measurements](benchmark/results/measurements.md) · [Roadmap](ROADMAP.md)

A deterministic ARP library for Ethernet/IPv4. The [Qedran core](src/lib.rt) decodes 28-byte payloads, learns scoped bindings, resolves lookups and emits packets for an adapter to send. [AnTT](PROOFS.md) checks its contracts. An independent Go model checks the executable on replayed events.

**v1.4.0 · [Unified host runtime](HOST.md#unified-runtime).** Use one verified worker per link lifetime. Schedule address and neighbor timers, keep the newest datagram and reconcile pending tickets on loss. Choose ACD with proxy policy or DHCP inspection for a configured address. The [standalone roadmap](ROADMAP.md) targets long-running Linux operation next.

**v1.3.2 · [Host decisions](HOST.md).** The default ACD detector now answers valid Probes under strict learning and can answer permitted Requests even when insertion fails. Both encoders broadcast Link-Local replies. Review the [migration notes](API.md#optional-endpoint-and-profile-admission) and update the SDK and worker together.

**v1.3.1 · [Standards audit](CONFORMANCE.md).** The optional endpoint can answer Probes and eligible Requests under cache pressure. It supports Link-Local broadcast replies. See [profile admission and migration](API.md#optional-endpoint-and-profile-admission) and use the matching worker with the SDK.

**v1.3.0 · [Differential replay](DIFFERENTIAL.md).** Run `arp-shadow -diff` on a version 1 capture. The report identifies the input and worker by digest and lists differing decision fields for each event. Five offline histories cover renewal, loss, retries, timeout, VRF moves and policy changes.

**v1.2.0 · [Live shadow receiver](LIVE.md).** Feed ordered copies and independent decisions to `arp-shadow -live`. A gap stops comparison until a fresh epoch. The Linux stand checks disconnect and continued service by the existing owner. See the [separate Rattler NOS evaluation](ROADMAP.md#optional-consumer-evaluation).

**v1.1.0 · [Go Core SDK](SDK.md).** Open one local worker, step through events and close the session. Each reply is checked against the Go model. The host retains all packet and neighbor authority. See the [roadmap through v2.0.0](ROADMAP.md#integration-roadmap-through-v200).

**v1.0.0 stabilizes the [Ethernet/IPv4 API](API.md).** Pass a canonical event and the previous state to `ipv4_step`. A raw payload command or malformed envelope leaves even the clock unchanged. Once a frame is admitted, content or policy rejection can advance time without changing the cache. See the [RFC matrix and resource limits](CONFORMANCE.md) and [independent verification report](VERIFICATION.md).

**[Historical offline shadow adapter](CORE.md).** Replay ordered events for separate VRFs and interface lifetimes. Compare proposed actions and ticket retirements with a supplied reference. The adapter has no send or neighbor-write path. [Synthetic peer tests](simulator/README.md#core-shadow-replay) cover moves and restart. A [sanitized LAN renewal trace](CORE.md#lan-renewal-trace) compares proposals with ARP frames observed on isolated Linux. The owner [accepted the offline contract and trace](ROADMAP.md#offline-acceptance).

**Optional [cache index](DESIGN.md#indexed-cache).** It supports up to 4,096 cache entries and 4,096 trusted bindings. [AnTT checks](PROOFS.md#obligations) that the index preserves reference actions and state across finite traces. [Peer exchanges](simulator/README.md#indexed-cache) exercise collisions, expiry and recovery.

**[Linux adapter](DESIGN.md#linux-sessions).** A bound packet socket exchanges ARP with Linux. Link or IPv4 changes retire the session. Reusing the same interface index starts with an empty cache. Run the [two isolated Linux exchanges](simulator/README.md#linux-sessions) with a retained worker. This bounded adapter is intended for integration testing.

**[Dynamic ARP Inspection](DESIGN.md#dynamic-arp-inspection).** An untrusted ingress needs a live binding for the sender on that interface and VLAN. A lease expiring at 20 ms prevents a lookup at 20 ms even if the cache TTL is longer. A trusted ingress still enforces frame validity, strict policy and its frame limit.

**[Variable address lengths](DESIGN.md#explicit-profiles) and [Proxy ARP](DESIGN.md#proxy-arp).** Select a wire profile before decoding. Proxy replies require a separate permission for one target on a specific VRF, interface and VLAN. A matching sender alone cannot authorize a reply.

**IPv4 address conflict detection.** A candidate stays tentative through three probes and the subsequent two-second wait. The first announcement permits use. The detector can defend an active address and relinquish it on repeated conflict. The host supplies frames, timestamps and random delays. See the [RFC 5227 profile and strict policy limits](DESIGN.md#address-conflict-detection).

## Follow one binding

A request from 192.0.2.2 arrives on interface 1, VLAN 10, at 100 ms. The target is local. With a matching trusted MAC and a 30 ms TTL the core returns a reply. A lookup hits at 129 ms and misses at 130 ms even if no timer has fired. A lookup on VLAN 20 misses throughout. See the [checked witness](proofs/Cache.antt) and [receive rules](DESIGN.md).

In strict mode, learning, replies to nonzero senders, static installation and lookup hits require an exact IP/MAC pair on that interface and VLAN. Rejecting a packet leaves the cache intact. A sender can still copy an allowed pair. [ARP provides no authentication](SECURITY.md).

## Try the Go reference

Use Go 1.27.5 to reproduce CI. The Go packages depend only on the standard library.

```sh
go test -count=1 ./oracle
go test -count=1 ./...
```

The second command skips worker-dependent tests unless `ARP_WORKER` is set. These Go checks alone do not establish a Rattler proof.

## Run the checked worker

With the [pinned toolchain and offline dependencies](PROOFS.md#reproduce-the-checks) configured, run from a clean checkout on Linux x86-64.

```sh
export EXPECTED_SHA="$(git rev-parse HEAD)"
FRESH_CHECK=1 bash ci/stand/check.sh
export ARP_WORKER="$PWD/bazel-bin/wire/worker"
go run ./cmd/arp-sim -ipv4 -trace simulator/sample-ethernet.json
go run ./cmd/arp-shadow < simulator/sample-core.json
go test -count=1 -run '^Test(Ethernet|Resolver|ACD|Profile|Proxy|Inspection|Core|IPv4)' -v ./simulator
go run ./cmd/arp-sim -seed 826 -steps 100000
```

Use the fresh check only on a new independent verification setup. The release procedure reuses the original outputs. The [simulator](simulator/README.md) compares action fields, transmitted bytes and every cache entry after every event.

## Use the library

In a Bazel consumer, add `bazel_dep(name = "rattler_arp", version = "1.4.0")`, a `local_path_override` to the extracted source directory and a separate override for the pinned `rattle` module. Depend on `@rattler_arp//:arp`. The crate name is `arp`.

- [`ipv4_step(State, &Event) -> (State, Action)`](API.md#canonical-events) is the stable transition for frames, lookups and administration. The remaining entry points include lower-level operations and optional profiles.
- `decode(&[u8]) -> Option<Packet>` and `encode(Packet) -> Option<[u8; 28]>` implement the [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html) payload profile. Structural validity and permission to learn a sender are separate checks.
- `decode_profile` and `encode_profile` handle Request and Reply with four opaque addresses. For example, lengths 2 and 3 require exactly 18 bytes.
- `proxy_step(State, u32, ProxyRule, &Event)` evaluates a received Ethernet request without learning. The adapter supplies the current routing decision and must exclude broadcasts.
- `step(State, &Event) -> (State, Action)` consumes the previous state. Only the host performs I/O.
- `ethernet_step` accepts frame events 7–9. Set the local interface, VLAN, IPv4 and MAC explicitly. `frame_payload` validates the link header before returning 28 bytes or an empty vector. `encode_frame` converts an outgoing packet and VLAN into a padded 60-byte frame without FCS. See the [frame boundary](DESIGN.md#ethernet-ii-adapter) and [example trace](simulator/sample-ethernet.json).
- [`acd_step(State, Acd, &Event)`](DESIGN.md#address-conflict-detection) returns the next cache state, detector and action. Route frame input through this transition once. Gate ordinary use of the candidate on `usable` and successful transmission of the first announcement.
- [`resolve(State, Slot, &Event) -> (State, Resolution)`](DESIGN.md#next-hop-resolution) accepts a new ticket or polls a slot. After a reply, call `ethernet_step` and then poll the slot. Inspect both retirement fields on every call.
- `publish` replaces the DHCP lease snapshot for one inspector. `inspect` handles scoped lookup, static administration and Ethernet receive. Carry both returned states forward even on rejection. See [publisher responsibilities](SECURITY.md#inspection-authority).
- `core_step` checks the port, generation and revision. On a drain, apply `core_cancel` to each slot. See [the replay contract](CORE.md).
- `session_step` handles bind, fence, receive, request and lookup for one interface lifetime. The [Go adapter](linuxarp/port_linux.go) owns sockets and checks worker output before sending.
- `index(State)` constructs the owned index. Use `indexed_step` for payload and frame events, `indexed_lookup` for reads and `indexed_view` to inspect the reference state.
- `lookup(&State, Key, u64) -> Option<u64>` checks time and policy immediately. Use `inspect` for lease enforcement.

In the [4,096-row measurements](benchmark/scale/scale.md), median hit latency was 90 ns with the index, 942 ns with the vector and 50 ns with the Go map. The index used more memory than the vector and was slower for writes and concentrated collisions.

[Apache-2.0](LICENSE) · [Attribution](NOTICE) · [Engineering handoff](HANDOFF.md)
