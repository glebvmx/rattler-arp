# Standalone Ethernet/IPv4 ARP roadmap through v2.0.0

[Overview](README.md) · [Current runtime](HOST.md#unified-runtime) · [Release criteria](#evidence-required-at-each-milestone) · [Published versions](https://github.com/glebvmx/rattler-arp/releases)

The v2.0.0 target is an independently deployable ARP engine. It must carry a packet from a cold miss through delivery or a bounded failure, survive address and link changes, and recover under a single writer. All release criteria belong to this repository. Rattler NOS or another consumer can evaluate a released interface separately. No external NOS producer, deployment or acceptance is on the critical path.

## Status and priorities

- **Released through v1.3.2.** The [stable API](API.md), local SDK, comparison tools and bounded Go host decisions are available. The [inventory](STANDARDS.md) covers 89 RFCs. The [68-row matrix](CONFORMANCE.md) records 51 PASS, 15 NOT_APPLICABLE, 2 UNVERIFIED and zero FAIL or PARTIAL. L03 and L04 still need authorized clause review of IEEE 802.3-2022 and 802.1Q-2022. Passing frame tests alone cannot close either row.
- **v1.4.0 scope.** The [unified runtime](HOST.md#unified-runtime) checks a persistent Rattler session against Go. The v1.3.2 baseline has 58 negative controls and 143 replay records. Five new runtime records bring the target to 148. The Linux harness still uses bounded replay. Production operation and crash recovery remain open.
- **P0** covers runtime composition, long-running Linux I/O and recovery. **P1** covers measured capacity, proof extensions and the two IEEE questions. **P2** covers additional media and compatibility profiles. Each hardware and protocol pair needs explicit semantics and independent tests.

See the [milestones and exit criteria](#integration-roadmap-through-v200) for remaining work.

## Released foundations

### v0.1.0 — Payload, cache and policy

- Implement a pure Rattler transition and an exact 28-byte Ethernet/IPv4 codec for Request, Reply and Gratuitous ARP. Supply interface and VLAN outside the payload.
- Support dynamic TTL, static entries, segment isolation, conflict reporting and an optional strict allowlist that denies unknown and mismatched bindings.
- Deliver an independent Go oracle, deterministic replay, malformed and boundary vectors, differential fuzzing and paired measurements.
- Close [P01–P09](PROOFS.md#obligations) on the implementation. Require independent review, green CI, a verified source archive and a release digest.

### v0.2.0 — Ethernet II and single-tag 802.1Q

The [frame adapter](DESIGN.md#ethernet-ii-adapter) verifies the supplied VID, EtherType and link addresses, extracts the 28-byte message and generates padded output. The [AnTT record](PROOFS.md) and [end-to-end tests](simulator/README.md) document the boundary.

### v0.3.0 — Next-hop resolution

The [per-neighbor resolver](DESIGN.md#next-hop-resolution) coalesces misses, retains the newest packet ID, spaces retries, times out, revalidates expired bindings and reports delivery or discard. See [RFC 1122 §2.3.2](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.3.2), [P15–P18](PROOFS.md#obligations) and the [loss and delayed-reply traces](simulator/README.md#resolver).

### v0.4.0 milestone — IPv4 address conflict detection

The source release for this milestone is v0.4.1. Review of the unpublished v0.4.0 candidate found a timing gap between first probes after a link reset. The fix retains the actual first-probe time across candidates.

The [RFC 5227 profile](DESIGN.md#address-conflict-detection) adds explicit jitter, probing, announcements, ongoing detection, defense and relinquishment. [P19–P24](PROOFS.md#obligations) cover activation and conflict handling. [Peer traces](simulator/README.md#ipv4-address-conflict-detection) include simultaneous probes, defense intervals and link changes. Since v1.3.2 the default detector separates Probe replies from learning.

### v0.5.0 — General ARP profiles and Proxy ARP

[Explicit RFC 826 profiles](DESIGN.md#explicit-profiles) support variable address lengths. [Proxy ARP](DESIGN.md#proxy-arp) requires an enabled target rule and an eligible route. See [P25–P29](PROOFS.md#obligations) for size and authorization checks and the [peer exchanges](simulator/README.md#profiles-and-proxy-arp) for executable evidence.

### v0.6.0 — Dynamic ARP Inspection

The [port inspector](DESIGN.md#dynamic-arp-inspection) consumes complete versioned DHCP tables. It checks leases at receive and lookup, invalidates old cache data, and limits admissions on trusted and untrusted ingress. See [publisher authority](SECURITY.md#inspection-authority), [P30–P36](PROOFS.md#obligations) and the [recovery traces](simulator/README.md#dynamic-arp-inspection).

### v0.7.0 — Linux adapter

The [bounded AF_PACKET and Netlink adapter](DESIGN.md#linux-sessions) retires each generation on link or IPv4 changes. [P37–P40](PROOFS.md#obligations) cover the pure transition. [Linux peer tests](simulator/README.md#linux-sessions) compare neighbor mappings in disposable namespaces across restart, deletion and index reuse.

### v0.8.0 — Indexed cache

The optional [index](DESIGN.md#indexed-cache) bounds the two tables and preserves reference order. [P41–P45](PROOFS.md#obligations) establish lookup and trace equivalence and a logical row limit. The [peer tests](simulator/README.md#indexed-cache) exercise collisions and recovery. [Measurements](benchmark/scale/scale.md) compare latency, throughput and resident memory for three engines on identical workloads.

### v0.9.1–v1.0.0 — Offline replay and API stabilization

The unpublished v0.9.0 candidate omitted scoped policy fields and allowed unknown reference actions. v0.9.1 corrected both. The [shadow adapter](CORE.md) covers separate VRFs, port generations, policy replacement and restart in [offline peer tests](simulator/README.md#core-shadow-replay). v1.0.0 stabilizes [command admission and time](API.md) with [P53–P55](PROOFS.md#obligations), [Linux replay](simulator/README.md#stable-ethernetipv4) and [independent review](VERIFICATION.md).

### Offline acceptance

On 2026-12-30 the owner accepted the [version 1 contract](https://github.com/glebvmx/rattler-arp/blob/733605175bced572a04a401945d13a76aab869be/CORE.md) and the [sanitized LAN trace](simulator/core-linux.json) for the offline milestone. The decision closes the question left open in the contract document. The v0.9.1 files retain those exact bytes.

| File | SHA-256 |
| --- | --- |
| `CORE.md` | `f65ce2bdbac9c6971f7fb25919fe84f7e2d7b914157f24fc9b8abc6a98561e95` |
| `simulator/core-linux.json` | `9049936df2e3327f5959ddd547cacab842f7b5e58fa2d224afe8048b5c38f6dc` |

Linux supplied the reference frames on an isolated test network. The Core source informed the scenario. Live interoperability and transfer of neighbor ownership remain outside the decision. Shadow replay can stop by discarding its state while the current owner keeps serving traffic.

### v1.1.0–v1.3.2 — SDK, comparison and host behavior

| Released | Evidence |
| --- | --- |
| [v1.1.0 SDK](SDK.md) | Pinned streaming worker, per-event verification, tagged and untagged peers, bounds, cancellation and shutdown tests. |
| [v1.2.0 observer](LIVE.md) | Ordered copies, loss and resynchronization. Linux retained the neighbor and served traffic after disconnect. |
| [v1.3.0 differential replay](DIFFERENTIAL.md) | Five offline histories cover renewal, lookup, loss, retry, timeout, VRF moves and policy replacement. |
| [v1.3.1 audit](STANDARDS.md) | Source inventory, optional endpoint, profile admission, Linux DHCP fixtures and matrix completeness checks. |
| [v1.3.2 host decisions](HOST.md) | Default Probe and Link-Local fixes, packet retention, ICMP suppression, lease checks and route policy. |

<a id="integration-roadmap-through-v200"></a>

## Milestones through v2.0.0

| Version | Deliverable | Required evidence |
| --- | --- | --- |
| **v1.4.0** | Unified ARP runtime. One persistent worker per link lifetime, shared cache, resolver, timers, packet queue, ACD and explicit proxy decisions or inspected DHCP ingress. Preserve v1 callers. | Compare actions, bytes, cache, detector, leases and slots to Go. Exchange tagged and untagged frames between workers. Exercise stale generations, lease expiry, backpressure, replacement, loss, timeout and fencing. Reproduce earlier replays. |
| **v1.5.0** | Long-running Linux adapter. Drive AF_PACKET and Netlink incrementally, add and remove ports without replaying history or stopping at 256 events. | In isolated namespaces run beyond the old limit, verify delivery and timer progress under load, link deletion, index reuse, VLAN isolation, loss of notifications, queue pressure and clean shutdown. |
| **v1.6.0** | Crash recovery and ownership. Fence the previous writer, restore validated policy, ticket watermarks and request cooldowns with empty dynamic state. | Inject abrupt exit, delayed events, address changes and restart with pending packets. Account for every ticket once, reject stale output and rehearse rollback without overlapping writers. |
| **v1.7.0** | Establish the supported performance envelope. Start at 4,096 rows on supported paths. Qualify 16K and 65K only after raising and validating the relevant bounds. | Compare vector and indexed workloads on the same inputs. Publish p50/p95/p99 latency, throughput, CPU, RSS, drops and recovery for bursts, TTL churn, MAC changes, collisions and overflow. Isolate IPC, oracle and queue costs. |
| **v1.8.0** | Extend formal coverage for queues, lease and address policy, generation isolation and failure outcomes. Resolve L03/L04 against authorized texts. | Add AnTT obligations and mutation controls, including no early ICMP or spurious DHCPDECLINE. Tie each claim to its implementation. Record edition, clause and tests for each IEEE row or keep it open. |
| **v1.9.0** | Freeze the v2 candidate API and support matrix. Document v1 migration, monitoring, privilege boundaries and rollback. | Run a 24-hour soak with churn, overload and fault injection. Publish resource trends, reconcile all tickets, rehearse upgrade and rollback, complete independent security and release review. |
| **v2.0.0** | Release the standalone engine for documented Linux configurations and measured limits. | Close preceding release criteria, resolve or explicitly exclude unsupported profiles, reproduce the candidate evidence on the release revision and verify the source archive, digests and operating guide. |

## Optional consumer evaluation

The planned [Rattler NOS adapter](DESIGN.md#planned-rattler-nos-adapter) has a separate acceptance path. Start with an independent reference for the same events. A separately authorized read-only producer can then feed the [receiver](LIVE.md) in an isolated guest. Require zero sends or neighbor writes from the observer and account for every difference. The existing owner keeps control until a separate review of compatibility, exclusive ownership and rollback. No external compatibility claim follows from the Linux tests or historical offline acceptance.

## Evidence required at each milestone

For every release from v0.2.0 onward, run the prior end-to-end scenarios and add one for the new capability. Use real worker output as the next peer’s input. Exercise success, rejection and recovery. Retain replay inputs, expected actions, cache snapshots and the exact tested revision. Begin live network tests only in an authorized isolated integration environment.

Update the model, contracts and regression corpus together. List formal results, executable tests and integration observations separately. Retain failing seeds, exact input revisions, toolchain digests and release hashes. Extend the security analysis whenever an adapter, privilege or source of trust changes.
