# Roadmap to a complete ARP implementation

[Overview](README.md) · [HOP NOS Core boundary](DESIGN.md#hop-nos-core-boundary) · [Verification plan](PROOFS.md)

The v0.9.1 candidate adds offline comparison to the v0.8.0 baseline. See the [verification record](PROOFS.md) and [open acceptance criteria](CORE.md#evidence-and-rollback). Check [releases](https://github.com/glebvmx/rattler-arp/releases) for published versions.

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

The [RFC 5227 profile](DESIGN.md#address-conflict-detection) adds explicit jitter, probing, announcements, ongoing detection, defense and relinquishment. [P19–P24](PROOFS.md#obligations) cover activation and conflict handling. [Peer traces](simulator/README.md#ipv4-address-conflict-detection) include simultaneous probes, defense intervals and link changes. Strict mode suppresses replies to zero-sender probes.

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

The standalone [shadow adapter](CORE.md) and [synthetic E2E](simulator/README.md#core-shadow-replay) exercise the candidate contract locally. The [sanitized LAN reconstruction](CORE.md#lan-renewal-trace) preserves a Core unicast decision and records the kernel's actions. Owner acceptance of the contract and trace scope remains open. No integration or transmission authority is implied.

| Target | Behavior | Exit evidence |
| --- | --- | --- |
| v0.9.0 | Validate the HOP NOS Core adapter contract with its owner. Cover per-VRF state, interface lifetimes, next-hop resolution, control-plane updates, telemetry and restart. | Replay sanitized Core traces through a standalone adapter. Compare actions in shadow mode before permitting packet transmission. Define rollback to the existing neighbor owner. |
| v1.0.0 | Stabilize the production Ethernet/IPv4 profile and its public API | Publish an RFC requirement matrix, supported profiles, interoperability results, resource limits and an independent verification report. Require Core integration acceptance before claiming compatibility. |

## Evidence required at each milestone

For every release from v0.2.0 onward, run the prior end-to-end scenarios and add one for the new capability. Use real worker output as the next peer’s input. Exercise success, rejection and recovery. Retain replay inputs, expected actions, cache snapshots and the exact tested revision. Begin live network tests only in an authorized isolated integration environment.

Update the model, contracts and regression corpus together. List formal results, executable tests and integration observations separately. Retain failing seeds, exact input revisions, toolchain digests and release hashes. Extend the security analysis whenever an adapter, privilege or source of trust changes.

This repository owns the ARP library and proposed adapter contract. Work inside HOP NOS Core follows its own review and deployment process.
