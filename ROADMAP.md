# Roadmap to a complete ARP implementation

[Overview](README.md) · [HOP NOS Core boundary](DESIGN.md#hop-nos-core-boundary) · [Verification plan](PROOFS.md)

The [offline differential suite](DIFFERENTIAL.md) in v1.3.0 compares five histories. The [live receiver](LIVE.md) in v1.2.0 compares an ordered feed using the [Core SDK](SDK.md). [The integration roadmap](#integration-roadmap-through-v200) describes the remaining stages.

v1.0.0 stabilizes the [Ethernet/IPv4 library](API.md). See the [RFC matrix, interoperability evidence and resource limits](CONFORMANCE.md) and [independent verification report](VERIFICATION.md). See the [verification record](PROOFS.md) and [offline acceptance record](#offline-acceptance). Check [releases](https://github.com/glebvmx/rattler-arp/releases) for published versions.

The production target is the complete Ethernet/IPv4 ARP lifecycle, from a first unresolved next hop to recovery after a neighbor changes address or disappears. The general RFC 826 packet format is a separate compatibility goal. Each supported hardware and protocol pair needs explicit semantics.

## v0.1.0 — Payload, cache and policy

- Implement a pure Rattler transition and an exact 28-byte Ethernet/IPv4 codec for Request, Reply and Gratuitous ARP. Supply interface and VLAN outside the payload.
- Support dynamic TTL, static entries, segment isolation, conflict reporting and an optional strict allowlist that denies unknown and mismatched bindings.
- Deliver an independent Go oracle, deterministic replay, malformed and boundary vectors, differential fuzzing and paired measurements.
- Close [P01–P09](PROOFS.md#obligations) on the implementation. Require independent review, green CI, a verified source archive and a release digest.

## v0.2.0 — Ethernet II and single-tag 802.1Q

The [frame adapter](DESIGN.md#ethernet-ii-adapter) verifies the supplied VID, EtherType and link addresses, extracts the 28-byte message and generates padded output. The [AnTT record](PROOFS.md) and [end-to-end tests](simulator/README.md) document the boundary.

## v0.3.0 — Next-hop resolution

The [per-neighbor resolver](DESIGN.md#next-hop-resolution) coalesces misses, retains the newest packet ID, spaces retries, times out, revalidates expired bindings and reports delivery or discard. See [RFC 1122 §2.3.2](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.3.2), [P15–P18](PROOFS.md#obligations) and the [loss and delayed-reply traces](simulator/README.md#resolver).

## v0.4.0 milestone — IPv4 address conflict detection

The source release for this milestone is v0.4.1. Review of the unpublished v0.4.0 candidate found a timing gap between first probes after a link reset. The fix retains the actual first-probe time across candidates.

The [RFC 5227 profile](DESIGN.md#address-conflict-detection) adds explicit jitter, probing, announcements, ongoing detection, defense and relinquishment. [P19–P24](PROOFS.md#obligations) cover activation and conflict handling. [Peer traces](simulator/README.md#ipv4-address-conflict-detection) include simultaneous probes, defense intervals and link changes. Since v1.3.2 the default detector separates Probe replies from learning.

## v0.5.0 — General ARP profiles and Proxy ARP

[Explicit RFC 826 profiles](DESIGN.md#explicit-profiles) support variable address lengths. [Proxy ARP](DESIGN.md#proxy-arp) requires an enabled target rule and an eligible route. See [P25–P29](PROOFS.md#obligations) for size and authorization checks and the [peer exchanges](simulator/README.md#profiles-and-proxy-arp) for executable evidence.

## v0.6.0 — Dynamic ARP Inspection

The [port inspector](DESIGN.md#dynamic-arp-inspection) consumes complete versioned DHCP tables. It checks leases at receive and lookup, invalidates old cache data, and limits admissions on trusted and untrusted ingress. See [publisher authority](SECURITY.md#inspection-authority), [P30–P36](PROOFS.md#obligations) and the [recovery traces](simulator/README.md#dynamic-arp-inspection).

## v0.7.0 — Linux adapter

The [bounded AF_PACKET and Netlink adapter](DESIGN.md#linux-sessions) retires each generation on link or IPv4 changes. [P37–P40](PROOFS.md#obligations) cover the pure transition. [Linux peer tests](simulator/README.md#linux-sessions) compare neighbor mappings in disposable namespaces across restart, deletion and index reuse.

## v0.8.0 — Indexed cache

The optional [index](DESIGN.md#indexed-cache) bounds the two tables and preserves reference order. [P41–P45](PROOFS.md#obligations) establish lookup and trace equivalence and a logical row limit. The [peer tests](simulator/README.md#indexed-cache) exercise collisions and recovery. [Measurements](benchmark/scale/scale.md) compare latency, throughput and resident memory for three engines on identical workloads.

## v0.9.0–v1.0.0 — HOP NOS Core and stabilization

Review of the unpublished v0.9.0 candidate identified two gaps. The corrected v0.9.1 worker reports complete scoped policy rows and the comparison rejects unknown reference action codes before execution.

The standalone [shadow adapter](CORE.md) and [synthetic E2E](simulator/README.md#core-shadow-replay) exercise the contract locally. The [sanitized LAN reconstruction](CORE.md#lan-renewal-trace) preserves a Core unicast decision and records the kernel's actions. The [owner decision](#offline-acceptance) covers offline comparison only.

| Target | Behavior | Exit evidence |
| --- | --- | --- |
| v0.9.0 | Validate the HOP NOS Core adapter contract with its owner. Cover per-VRF state, interface lifetimes, next-hop resolution, control-plane updates, telemetry and restart. | Replay sanitized Core traces through a standalone adapter. Compare actions in shadow mode before permitting packet transmission. Define rollback to the existing neighbor owner. |
| v1.0.0 | Stabilize the [Ethernet/IPv4 API](API.md), including command admission and clock behavior. | [Profile matrix and limits](CONFORMANCE.md), [P53–P55](PROOFS.md#obligations), [peer and Linux replay](simulator/README.md#stable-ethernetipv4) and [independent review](VERIFICATION.md). Core integration acceptance is required before claiming live compatibility. |

### Offline acceptance

On 2026-12-30 the owner accepted the [version 1 contract](https://github.com/glebvmx/rattler-arp/blob/733605175bced572a04a401945d13a76aab869be/CORE.md) and the [sanitized LAN trace](simulator/core-linux.json) for the offline milestone. The decision closes the question left open in the contract document. The v0.9.1 files retain those exact bytes.

| File | SHA-256 |
| --- | --- |
| `CORE.md` | `f65ce2bdbac9c6971f7fb25919fe84f7e2d7b914157f24fc9b8abc6a98561e95` |
| `simulator/core-linux.json` | `9049936df2e3327f5959ddd547cacab842f7b5e58fa2d224afe8048b5c38f6dc` |

Linux supplied the reference frames on an isolated test network. The Core source informed the scenario. Live interoperability and transfer of neighbor ownership remain outside the decision. Shadow replay can stop by discarding its state while the current owner keeps serving traffic.

## Integration roadmap through v2.0.0

The SDK, live receiver and differential suite run in this repository. The Linux stand exercises the receiver and checks UDP delivery before and after resolution. The v1.3.0 offline work does not close the v1.2.0 Core acceptance gate. A Core producer, live Core acceptance and later stages remain outstanding. Each requires the preceding acceptance evidence. The Core owner controls its integration, interfaces and deployment. Version numbers here grant no authority to transmit frames or update neighbors.

| Milestone | Deliverable | Acceptance evidence |
| --- | --- | --- |
| v1.1.0 · [Core SDK](SDK.md) | Go API and persistent, pinned Rattler worker. Serialize events and check each proposal against the independent Go model. | Match the v1 captures and transfer real request and reply bytes between two ports. Verify stale inputs, cancellation, bounded messages, failure shutdown and recovery. |
| v1.2.0 · [Live shadow](LIVE.md) | Receive copies with VRF, VLAN, interface generation, policy revision and independent outcomes. The Core owner supplies the external producer. | The isolated Linux test checks ordered delivery, loss, resynchronization, the observed neighbor and service after disconnect. Core acceptance still requires the corresponding producer test with zero sends, neighbor writes or changes to the existing writer. |
| v1.3.0 · [Differential E2E](DIFFERENTIAL.md) | Offline replay is available. Compare both engines under the same traffic and timers. Retain approved sanitized examples. | Explain all differences in DHCP delivery and renewal, cold and warm lookups, losses, retries, late replies, VRF moves, interface reuse and policy replacement. Obtain owner acceptance of differences before active tests. |
| v1.3.1 · [Standards audit](CONFORMANCE.md) | Optional endpoint and profile admission, Linux DHCP fixtures, [source inventory](STANDARDS.md) and CI completeness test. | Before v1.4.0, identify the active profile and resolve its applicable failures. Verify Probe responses, full-cache behavior, Link-Local policy, DHCP delivery, router timeout and host obligations on the target. Retain the live Core acceptance requirement. |
| v1.3.2 · [Host decisions](HOST.md) | Default ACD fixes, queue and ICMP outcomes, lease checks and route policy. | Check the [matrix](CONFORMANCE.md) against the selected caller. Obtain authorized IEEE clause evidence for L03/L04. Validate clocks, physical links, routing snapshots, packet ownership and live comparison before activating a writer. |
| v1.4.0 · Active adapter | On an isolated integration target, connect proposals to Core packet queues, timers and neighbor updates through one authorized writer. Core keeps routing and egress authority. | Verify actual tagged and untagged deliveries, static policy, conflicts, ticket retirement, backpressure and suppression of stale output. Test emergency disable before widening scope. |
| v1.5.0 · Recovery and failover | Fence the old writer and reconcile buffers, ticket watermarks and request cooldowns. Restore approved policy with empty dynamic state. | Inject crashes, interface deletion, delayed events and restart with pending work. Verify that each ticket retires once and rollback restores the previous owner without concurrent writers. |
| v1.6.0 · Performance and scale | Agree on target limits with the Core owner and measure the complete path including IPC, validation and queues. | Record throughput, tail latency, CPU, memory, drops and recovery under churn, bursts, table pressure and sustained load against the existing implementation. Publish the supported envelope. |
| v2.0.0 · Native Core integration | Submit the versioned contract and integration evidence for separate Core acceptance. Stage rollout with per-scope enablement and rollback. | Require signed-off compatibility, the tested version pair, monitored canary results and a rehearsed rollback. Claim live support only for accepted configurations. |

## Evidence required at each milestone

For every release from v0.2.0 onward, run the prior end-to-end scenarios and add one for the new capability. Use real worker output as the next peer’s input. Exercise success, rejection and recovery. Retain replay inputs, expected actions, cache snapshots and the exact tested revision. Begin live network tests only in an authorized isolated integration environment.

Update the model, contracts and regression corpus together. List formal results, executable tests and integration observations separately. Retain failing seeds, exact input revisions, toolchain digests and release hashes. Extend the security analysis whenever an adapter, privilege or source of trust changes.

This repository owns the ARP library and offline adapter contract. Work inside HOP NOS Core follows its own review and deployment process.
