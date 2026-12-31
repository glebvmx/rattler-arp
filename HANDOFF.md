# Engineering handoff

[Overview](README.md) · [Design](DESIGN.md) · [Evidence](PROOFS.md) · [Roadmap](ROADMAP.md) · [Security](SECURITY.md)

## Current baseline

The v1.3.2 tree contains the [host package](HOST.md), the [standards audit](CONFORMANCE.md), [endpoint profile](API.md#optional-endpoint-and-profile-admission), [differential replay](DIFFERENTIAL.md), the [live receiver](LIVE.md), the [local Core SDK](SDK.md), the Rattler library, AnTT model and proofs, binary replay worker, Go oracle, simulator and paired measurement driver. The first [documentation PR](https://github.com/glebvmx/rattler-arp/pull/1) recorded the plan. See [GitHub releases](https://github.com/glebvmx/rattler-arp/releases) for publication state.

Check all 143 records, including one host proxy record, seven endpoint records, five differential records, two live records, four SDK records and 124 existing records in the [stand procedure](ci/README.md). The [Rattler NOS acceptance gates](ROADMAP.md#integration-roadmap-through-v200) require a separately authorized producer and owner review of every difference before active tests. Keep the SDK proposal-only.

Read the [v1 public API](API.md), [requirement matrix](CONFORMANCE.md) and [independent review](VERIFICATION.md). Run the [Ethernet sample trace](simulator/sample-ethernet.json) with and without `-ipv4`. Verify the [stand evidence](ci/README.md) for the exact revision under review. Keep the compiler, original outputs, input digests and execution records together. Use the retained verification path for an existing candidate. The [proof matrix](PROOFS.md) identifies what AnTT checks and where executable tests take over.

## Decisions to preserve

- The Ethernet/IPv4 payload boundary is exactly 28 bytes. Keep opaque profiles separate. Ethernet events carry a full frame without FCS and require a matching ingress VLAN. The host supplies interface, VLAN, local identity, policy and monotonically advancing event time.
- A strict binding must match interface, VLAN, IP and MAC. Only the control plane may configure static entries. Each routing instance owns its state.
- The v1 envelope guard rejects invalid command shapes without advancing time. After admission the clock can advance on a rejected receive, while the cache remains unchanged. Global Tick is the only cross-segment sweep.
- The independent Go oracle uses a map. Keep the reference vector and opt-in [indexed state](DESIGN.md#indexed-cache) equivalent. Verify complete transcripts and row order under pressure. Review [write and collision costs](benchmark/scale/scale.md) before choosing the index.
- Keep one [resolver slot](DESIGN.md#next-hop-resolution) per key. Serialize admission, receive and polling. Releasing a packet must preserve the rate limiter and ticket counter. Verify all three resolver peer scenarios and retain the input and result traces.
- Use the [conflict detector](DESIGN.md#address-conflict-detection) before enabling a local address. The adapter must service timers and transmit successful actions. It owns cache invalidation on link changes. Preserve the stored conflict count across candidates.
- Keep [proxy decisions](DESIGN.md#proxy-arp) separate from local replies. Source route eligibility and exact permissions from trusted configuration. Verify the proxy denial and recovery traces on both tagged and untagged ingress.
- Pair each [inspector](DESIGN.md#dynamic-arp-inspection) with its own cache for a single VRF, interface lifetime and VLAN. Keep the version and budget across failed updates. A newer invalid snapshot revokes the previous leases. Replay all five inspection exchanges before changing the adapter.
- Keep the [bounded Linux adapter](DESIGN.md#linux-sessions) in isolated namespaces. Retire its sockets and cache on link and IPv4 changes or loss of Netlink evidence. Test reused interface indices and restart on both VLAN paths.
- Rattler NOS is the planned consumer. Confirm interface generation, VRF lifecycle, exclusive ownership and rollback before any live test. Run the [shadow adapter](CORE.md) only with approved offline data. For the earlier HOP NOS Core work, the owner [accepted](ROADMAP.md#offline-acceptance) the offline contract and [sanitized reconstruction](CORE.md#lan-renewal-trace). Keep live operations under the existing owner.

## Pinned references

| Reference | Role |
| --- | --- |
| [Rattler 625e6aa](https://github.com/glebvmx/rattler/tree/625e6aad8840fc38b11b022cb30f152ca87b94c8) | Compiler, AnTT, language guide and control A pins |
| [rattle-acl-engine d849e5d](https://github.com/glebvmx/rattle-acl-engine/tree/d849e5dac28306a9665951694602e60fd195db6e) | Representation contracts, loop invariants, negative controls and Go integration |
| [rattle-rnd c7f364c](https://github.com/glebvmx/rattle-rnd/tree/c7f364cad6d2a035d8598826878709864da002af) | Stand verification, commit-specific evidence and source packaging |
