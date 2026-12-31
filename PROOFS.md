# Verification record

[Design](DESIGN.md) · [Toolchain digests](ci/stand/compiler.sha256) · [Result digests](ci/stand/proofs.sha256) · [CI procedure](ci/README.md)

The [Rattler source revision](https://github.com/glebvmx/rattler-arp/commit/de7fbb8e204c9bdd4ba08ca49137b237c6846c60) passed the normal Bazel proof targets on Linux x86-64 with control A. The library uses `#![total]`. Its representation clauses relate concrete packets, state, events and actions to the [AnTT model](specs/Lib.antt). The [step contract](src/lib.rt#L460-L466) fixes the entire returned state and action.

The stand compared the toolchain copy selected by Bazel with the pinned executable, checked the library contracts, typing and theorem artifacts, and compared the worker byte for byte with its verdict. No project axioms or proof exemptions are enabled. The worker verdict has no nonempty axiom list. An incremental development check is insufficient for this record.

## Unified runtime

The [v1.4.0 worker inputs](https://github.com/glebvmx/rattler-arp/commit/500dccecf2351ba9e47e66191f6e557b964bc288) add a private host stream. Library contracts, typing and theorem digests are unchanged from v1.3.2. The [worker and verdict](ci/stand/proofs.sha256) share a new digest. The 58 negative controls continue to cover the underlying library. [Runtime tests](host/runtime_test.go) and the independent Go comparison cover composition, scheduling and packet retirement. These are executable checks. AnTT does not prove the host event loop.

## Host coverage

The [v1.3.2 inputs](https://github.com/glebvmx/rattler-arp/commit/68fc2004711739bfc9d3ae7702e3503b8ee5f391) unify the ACD transitions and encoders. The [ACD proofs](proofs/Acd.antt) now reason about the common receive result. P58 covers the active observation branch. The [Go host functions](HOST.md) have executable tests and no AnTT claim.

## Optional endpoint

The [v1.3.1 inputs](https://github.com/glebvmx/rattler-arp/commit/49a22f24b22b7afa8f434822b43a210286408637) add endpoint and admission contracts, new worker modes and new [digests](ci/stand/proofs.sha256). The [endpoint tests](simulator/endpoint_test.go) additionally check cache pressure, broadcast destination, THA and legacy behavior. The Go and Linux tests supply executable evidence for the [matrix](CONFORMANCE.md). No theorem certifies an RFC as a whole.

## Live shadow receiver

The [v1.3.0 differential suite](DIFFERENTIAL.md) adds executable checks of comparisons and UDP delivery. The formal inputs and verified worker are unchanged. No theorem covers the capture producer or HOP interoperability.

The [v1.2.0 observer](LIVE.md) reuses the v1.1.0 worker and all six result digests. The [Linux exchange](linuxarp/core_linux_test.go) and [stream tests](cmd/arp-shadow/live_test.go) exercise ordering, reference comparison, recovery and disconnect. These are executable observations. AnTT does not verify JSON decoding, the Go receiver, producer authenticity, packet isolation or live HOP compatibility.

## Core streaming runtime

The [v1.1.0 worker](https://github.com/glebvmx/rattler-arp/commit/e093b27f5085279738178143e823738a416e5f1f) adds a framed driver. It calls the same `core_step` and `core_cancel` transitions as batch replay. The library, AnTT inputs and three library result digests are unchanged from v1.0.0. P46–P52 cover the modeled Core transitions. The process lifetime, framing, sequence checks, Go integration, scheduling, cancellation and resource limits are tested separately. The SDK checks every addressed port snapshot against the Go oracle. See the [SDK tests](core/sdk_test.go) and [failure tests](core/runtime_test.go).

## Obligations

Each row below is checked under the assumptions stated here. The final column lists an **executable negative control**. Changing the implementation invalidated a compiler-generated proof obligation. These controls test the code-to-model connection, separately from each theorem's proof.

| ID | Checked claim and location | Rejected mutation |
| --- | --- | --- |
| P01 | [roundtrip](proofs/Codec.antt) gives both encoding success and decoding to the same packet for opcodes 1/2, 48-bit MACs and 32-bit IPv4 values. | Swap two sender MAC octets. |
| P02 | [Total codec functions](src/lib.rt#L41-L92) discharge bounds and arithmetic obligations. Private reads have length preconditions proved by their callers. | Read byte 28 of a 28-byte input. |
| P03 | [deterministic](proofs/Cache.antt#L8-L11) establishes uniqueness for two results satisfying the transition equation on equal inputs. The total function supplies a result. | Return the wrong next clock. |
| P04 | [initial and replay_preserves](proofs/Cache.antt#L259-L273) preserve at most one physical entry per key, including expired entries. [count](proofs/Cache.antt#L18-L31) counts all matches. | Append the same row twice. |
| P05 | [Statics](proofs/Cache.antt#L131-L139) and `static_rx` preserve the stored row, including metadata, on every network receive. Administrative replacement and removal are separate events. | Invert static protection in commit. |
| P06 | [rejected](proofs/Cache.antt#L172-L180) preserves the complete cache on rejection or conflict. The event clock may advance. | Clear the cache on an invalid key. |
| P07 | [step_preserves](proofs/Cache.antt#L249-L256) preserves policy and consistent rows. [trusted_hit and strict_receive](proofs/Cache.antt#L276-L298) constrain hits and reject untrusted senders or report conflict. | Bypass strict policy. |
| P08 | [expired_miss](proofs/Cache.antt#L13-L16) excludes a found dynamic row at or beyond TTL even before a sweep. | Make the deadline inclusive. |
| P09 | [segment](proofs/Cache.antt#L142-L169) and `isolated` preserve the ordered projection on every other interface/VLAN. Global Tick is exempt. | Compare interfaces alone. |
| P10 | [payload_length, untagged and tagged](proofs/Ethernet.antt) fix the accepted slice to exactly 28 bytes at offsets 14 or 18. The total [frame parser](src/lib.rt#L497) must prove its reads are in bounds. | Drop the last byte from the tagged slice. |
| P11 | [tagged](proofs/Ethernet.antt) requires the configured VID to equal the low 12 TCI bits, VID below 4095, outer 0x8100 and inner 0x0806. Untagged input instead requires 0x0806 at offset 12. | Read only 11 VID bits. |
| P12 | [decoded_frame and sender](proofs/Ethernet.antt) connect successful decoding to the envelope checks, including source equality with SHA and the destination policy. | Reverse the source MAC comparison. |
| P13 | [egress_size](proofs/Ethernet.antt) gives 60 bytes for every successful encode. The [encoder contract](src/lib.rt#L550) specifies the output bytes, including zero padding. | Shorten tagged padding by one byte. |
| P14 | [normalized and rejected_frame](proofs/Ethernet.antt) preserve the ingress key and require a rejected envelope on event 7 to yield rejection and an unchanged cache. The [adapter contract](src/lib.rt#L523) reduces the transition to the existing step. | Translate a received frame into an announcement. |
| P15 | [capacity, bounded and progress](proofs/Resolver.antt) bound each slot's pending list by one and preserve the three-attempt ceiling from initialization. A valid due poll that leaves work pending increases the attempt count. | Set the count to four after sending. |
| P16 | [conservation, at_most_once and drained](proofs/Resolver.antt) count both replacement and completion. For each positive ticket, reports plus final occupancy equal initial occupancy plus admissions over any finite trace. There is at most one report. A ticket accepted from an empty slot has exactly one report by the time the slot drains. | Retire the new ticket in place of the displaced ticket. |
| P17 | [isolated and hit](proofs/Resolver.antt) require rejection with the original slot for a different key and a matching permitted lookup for any delivery. | Compare only the link, ignoring the destination IP. |
| P18 | [spaced, rearmed and cooldown](proofs/Resolver.antt) require at least 1,000 ms since a previous transmission, record each new transmission and preserve the limiter on every other action. | Permit a send after 999 ms. |
| P19 | [no_early_use, witnessed and step_law](proofs/Acd.antt) require three credited probe actions followed by the first announcement before a replay from phase 0 reaches a usable phase. | Enable the address in phase 4. |
| P20 | [Law and activation_witness](proofs/Acd.antt) relate progress to elapsed waits. First use requires phase 4, a due poll, the full two seconds after the last probe and an announcement for the candidate. | Reduce that wait to 1,999 ms. |
| P21 | [simultaneous and no_zero_learning](proofs/Acd.antt) require loss on observing a competing probe during tentative use and unchanged cache for a structurally parsed zero sender in event 7. | Send a competing probe down the ordinary receive path instead of relinquishing. |
| P22 | [relinquish](proofs/Acd.antt) checks that the conflict handler disables an address defended less than 10,000 ms ago. | Permit another defense after 9,999 ms. |
| P23 | [rate_limit](proofs/Acd.antt) checks rejection by the start handler with at least ten conflicts and less than 60,000 ms elapsed. | Shorten the guard by one millisecond. |
| P24 | [probe_spacing](proofs/Acd.antt) requires the time of the first probe to survive reset and rejects a new attempt less than 60,000 ms later when the conflict count is at least ten. | Update the rate timer on the second probe instead of the first. |
| P25 | [bounded and ethernet_width](proofs/Profiles.antt) give `8 + 2*(H + P)`, 12–1,028 bytes for valid octet widths and exactly 28 for the Ethernet/IPv4 pair. | Add one to the payload size. |
| P26 | [unsupported_profile and exact](proofs/Profiles.antt) show that unsupported profiles fail and successful decodes match the selected header, exact size and all four field widths. [Decoder](src/lib.rt#L907) slice bounds are checked. | Compare hardware length to protocol length. |
| P27 | [encoded_size](proofs/Profiles.antt) proves the exact length of a successful encoding. The [encoder contract](src/lib.rt#L925) also fixes field order. | Copy SHA into the THA field. |
| P28 | [matching, malformed and reply_content](proofs/Profiles.antt) connect action 6 to an incoming Request, enabled exact target key and VRF, distinct nonzero egress, prefix 1–32 and asserted unicast. Decode failure gives rejection. | Invert the VRF check. |
| P29 | [preserves_cache, permitted, trusted and fixed_sender](proofs/Profiles.antt) show unchanged cache on every proxy step and sender authorization for replies, including agreement with a fixed sender row returned by lookup. | Invert the sender policy check. |
| P30 | [no_rollback, advances and owner_only](proofs/Inspection.antt) check version ordering, complete replacement and unchanged budget on an update. Inspected events preserve the version, table, trust flag and limit. | Permit a repeated version. |
| P31 | [quarantine, table_bound, increasing and no_repeat](proofs/Inspection.antt) check rejection with an empty table on invalid newer input, at most 256 rows, link and time conditions on a found row, and exclusion of the first key from the ordered tail. | Admit duplicate adjacent IPs. |
| P32 | [zero_ttl and invalidate](proofs/Inspection.antt) show that the cache after a newer update contains exactly the original static rows in order. | Sweep with TTL 1 instead of zero. |
| P33 | [lease_key, missing and lease_match](proofs/Inspection.antt) require an exact key, positive version, matching MAC and future deadline on untrusted admission. | Include the lease deadline. |
| P34 | [frame_gate, sender_checked and deny](proofs/Inspection.antt) require a scoped local identity and sender gate for a non-rejected receive. A gate denial preserves cache and rejects. | Admit a reflected sender in place of a remote one. |
| P35 | [charged, exhausted, metered and budget](proofs/Inspection.antt) connect a scoped receive to its quota charge, give cache preservation on exhaustion and bound successful charges in an aligned second. | Change the window divisor from 1,000 to 999. |
| P36 | [inspected_hit](proofs/Inspection.antt) requires link scope and current sender authorization for inspected lookup hits. | Invert the lease decision on a hit. |
| P37 | [fresh and no_rebind](proofs/Session.antt) give an empty cache and trusted table for a higher generation. A repeated or older bind is inert. | Admit a repeated generation. |
| P38 | [fenced and closed](proofs/Session.antt) retire the current session, clear both tables and prevent time rollback. Inactive sessions reject data. | Retain trusted rows on retirement. |
| P39 | [stale and data_scope](proofs/Session.antt) reject all inputs from older generations, including a fence for a previous generation. A current fence still closes the session if its timestamp regresses. Successful data operations require an active, matching generation and link. | Let older generations through the scope check. |
| P40 | [endpoint](proofs/Session.antt) requires the exact bound endpoint for a non-rejected frame receive or request. | Invert the local MAC comparison. |
| P41 | [first_match](proofs/Indexed.antt#L27) preserves the first matching row, including duplicates and collisions. | Read the wrong inner list. |
| P42 | [read_equal](proofs/Indexed.antt#L43) gives the reference lookup result for every key and time, including strict checks. | Invert the trusted MAC comparison. |
| P43 | [replay](proofs/Indexed.antt#L85) preserves all actions and the final state including row order across any finite event list. | Reset the clock on a read. |
| P44 | [admitted_replay](proofs/Indexed.antt#L127) preserves cache length ≤ capacity ≤ 4,096 and trusted length ≤ 4,096 after construction succeeds. | Reject capacity 4,096. |
| P45 | [bank_size](proofs/Indexed.antt#L156) and [storage](proofs/Indexed.antt#L160) give one index row per original row and at most 16,384 logical rows at successful construction. | Copy one outer list twice and omit another. |
| P46 | [wrong_vrf and wrong_link](proofs/Core.antt#L8) leave the selected state, endpoint, slot and clock unchanged on a scope mismatch. | Invert the VRF check. |
| P47 | [old_generation, old_revision and exact_data](proofs/Core.antt#L21) reject old stamps and require the active stamp for accepted data events. A delayed fence here carries an old generation or revision. A late clock reading alone falls under P49. | Admit earlier revisions. |
| P48 | [no_replay and replaced_policy](proofs/Core.antt#L36) reject replayed updates. A newer in-scope configuration clears the cache, requests a drain and installs only the new policy if valid. | Admit a repeated revision. |
| P49 | [fence and closed](proofs/Core.antt#L54) retire the endpoint and clear both tables on a current fence without regressing time. An inactive port rejects every non-bind. | Leave the endpoint active. |
| P50 | [cancel](proofs/Core.antt#L68) clears one pending slot, reports the ticket once and preserves the high-water mark and retry eligibility. | Forget that a request was sent. |
| P51 | [target](proofs/Core.antt#L76) ties an accepted resolution to the selected slot, local MAC and IPv4 and the existing resolver result. | Invert the local IPv4 check. |
| P52 | [bound_receive](proofs/Core.antt#L83) requires the bound local key and MAC for a non-rejected frame delivery. | Invert the local MAC comparison. |
| P53 | [ipv4_rx](proofs/Cache.antt#L330) shows that an admitted receive has a valid key and MAC, at least 60 bytes, at most 1,518 bytes and at most 1,514 when untagged. | Lower the receive bound to 59. |
| P54 | [ipv4_closed and ipv4_bad](proofs/Cache.antt#L336) return the unchanged state and action 3 for kinds 4–6, kinds above 9 and every invalid envelope. | Admit raw receive kind 6 in the envelope predicate. |
| P55 | [ipv4_admitted, ipv4_preserves and ipv4_trace](proofs/Cache.antt#L346) give full equality with the Ethernet transition on admission and lift its cache properties to the public entry point. | Call the payload transition directly after admission. |
| P56 | [reserved](proofs/Endpoint.antt) excludes hardware 65535 and protocol values below 1536 from admitted profiles. | Exclude 65534 instead of 65535. |
| P57 | [denied](proofs/Endpoint.antt) leaves the prior action unchanged on a sender policy denial. The fallback contract also fixes the rejection guard. | Apply the fallback to a miss instead of rejection. |
| P58 | [probe](proofs/Endpoint.antt) gives action 6 for a foreign broadcast Probe at the usable observation branch with strict suppression disabled. The separate [Link-Local contract](src/lib.rt) fixes the address interval. | Exclude the first address of 169.254/16 from the interval. |

For [v1](API.md), the code contracts connect the length check, envelope and entire transition to the [model](specs/Lib.antt#L758). P53 gives necessary length and address conditions. Frame contents still need validation. P55 applies `Preserves` to the **adapted** event. A receive becomes payload event 6, so static protection applies. Rejection or conflict keeps the cache unchanged. Induction over finite event lists preserves unique keys and policy consistency from a well-formed initial state. That induction assumes the supplied state and trace. It says nothing about the provenance of an administrative command, host authorization or resource usage.

The [core_step contract](src/lib.rt#L1507) concerns one host-selected state, endpoint and slot. The caller supplies validated policy rows and trustworthy configuration events. P50 covers a single call to [core_cancel](src/lib.rt#L1444). Dispatch across ports, iteration over all slots, serialized delivery, capture validity, telemetry, shadow I/O and behavior of any external system are outside these proofs. The host must preserve rate limits across changes of port or process.

The [indexed transition](src/lib.rt#L1372) refines a dispatcher using `ethernet_step` for kinds 7–9 and `step` otherwise. The induction starts with indexes derived from the canonical tables. Every prefix ends in exactly the indexes of the resulting bounded state. The row count excludes spare capacity and temporary allocations. The proofs do not establish CPU time, memory in bytes, balanced distribution or resistance to resource exhaustion.

The [session contract](src/lib.rt#L1209) concerns pure transitions on explicit generations. The owner supplies a trustworthy lifetime and must retire old handles. No theorem covers Netlink delivery, socket selection, host padding, VLAN offload metadata, the Go wrapper or exclusion of a concurrent kernel change.

P34 checks the local identity and sender of a received frame. Publisher authority is an external assumption. The adapter must restrict publication to an [authorized writer](SECURITY.md#inspection-authority).

The [inspection contracts](src/lib.rt#L1004) model `publish` and `inspect` separately. The quota induction starts with usage at most the configured limit, threads the returned inspector through a finite sequence of charges and assumes all timestamps in that sequence share an aligned second. It says nothing about a sliding window or aggregate CPU. Publication and ingress require one serialized, dedicated state per port and VLAN in each VRF. The proofs assume trustworthy port identity, DHCP publisher, monotone time and configuration. They cannot establish those inputs from network data.

The [proxy contract](src/lib.rt#L988) takes route metadata as input. P28 verifies the supplied decision. It cannot establish reachability, freshness, physical interface identity or absence of directed broadcasts. P01 remains the round-trip theorem for the 28-byte codec. For variable widths we prove size, header and field boundaries. The general round trip is tested.

The [ACD transition](src/lib.rt#L834) has a contract for the entire result. Its trace proof counts actions returned from polls and clears progress on loss or reset. The step law preserves the candidate while the phase stays nonzero. It ties progress to the previous wait, transmission and new timer origin. The concrete trace with zero jitter is still tentative at 3,999 ms and usable at 4,000 ms. P22 and P23 are local handler theorems. P24 composes the timer, link reset and start handlers. Successful frame transmission, event ordering at the adapter, quality of randomness, timely polls and the host's decision to bind an address remain assumptions.

The [resolver contract](src/lib.rt#L669) covers one persistent slot. The trace proof permits arbitrary cache snapshots between calls. Initialize with only the neighbor key set, use one slot per key and carry it forward. A ticket counts as admitted only for a valid, non-regressing submission above the high-water mark. Conservation permits a packet to remain pending at the end of a finite trace. Timely polling, the global slot budget and actual buffer release or transmission are host obligations.

[Preserves](proofs/Cache.antt#L172-L180) collects P04–P07 and P09 for one step. The induction over event lists carries uniqueness and consistency. The [learning witness](proofs/Cache.antt#L300) exhibits a strict reply, a hit just before expiry, a miss exactly at expiry and rejection when the allowlist is empty. The model expects the caller to validate trusted configuration and initialize an empty cache. A caller constructing malformed state directly cannot assume the invariant.

## Tested separately

At [test revision 702d446](https://github.com/glebvmx/rattler-arp/commit/702d446df5d9f0e4b84dff23a20b7f655fa71378), the v1 suite compared 20,000 events with the Go oracle, exercised six two-way peer scenarios and replayed five actions from an isolated Linux reference. Separate 30-second fuzz sessions completed 1,224,230 executions of `FuzzIPv4Step` and 5,762 of `FuzzIPv4Worker` with no failure. See the [independent review, controls and evidence](VERIFICATION.md).

The [shadow comparison suite](simulator/core_test.go) checked 20,480 events with the Go oracle, including overlapping port identities in different VRFs. [Five synthetic peer cases](simulator/core_peers_test.go) used worker frames, checked retirement and replayed input prefixes through recovery. The [CLI test](cmd/arp-shadow/main_test.go) detected six deliberate differences in the reference decisions. In a separate AnTT trial, treating a delivery in the current generation as necessarily stale left an unsolved goal.

Two 30-second [fuzz runs](https://github.com/glebvmx/rattler-arp/commit/f26b503f276e68a2f9a1f5665ec2e69e6c9d3852) completed without a mismatch. FuzzCoreWorker ran 41,532 inputs and FuzzCoreStep ran 1,523,490. These checks used synthetic inputs.

The [LAN renewal trace](CORE.md#lan-renewal-trace) reproduced six events on isolated Linux. The shadow worker agreed with Go and both reference frames matched the kernel. Flipping a padding byte in the expected reply produced exactly one difference at event 6. The test accepts a queued retransmission only if it matches the original Linux request byte for byte. The replay covers the first request and the reply. This test checks a reconstruction. [Owner acceptance](ROADMAP.md#offline-acceptance) applies only to offline comparison.

The [indexed differential tests](simulator/indexed_test.go) compared 20,000 events with the Go oracle and checked byte-for-byte transcript equality against the original worker mode. Tests also sampled a full 4,096-row trusted list and rejected over-limit headers. Four [peer exchanges](simulator/indexed_peers_test.go) covered policy, collisions, table pressure, a MAC change and recovery at exact expiry. In a separate trial, tightening the storage bound to 16,383 left a proof obligation unsolved.

A 30-second run of [FuzzIndexedWorker](https://github.com/glebvmx/rattler-arp/commit/7faadbd4bf004d93915e80f85a037de837cf8480) completed 12,825 executions without a mismatch. The [cache measurements](benchmark/scale/README.md) report observed latency, throughput and RSS under specific workloads.

The [Linux session suite](simulator/session_test.go) checks 20,000 transitions on untagged Ethernet and VLANs 0, 100 and 4094, including the complete cache, session identity, time, action and worker bytes. It covers stale and future input, invalid rebinds, time regression, malformed data and generation exhaustion. A separate trial changed the stale-event theorem to include the current generation. AnTT rejected it at a current fence.

The [Linux peer suite](linuxarp/peers_linux_test.go) uses two disposable network namespaces and a veth pair. On the stand, an untagged endpoint and a VLAN 100 endpoint each exchanged requests and replies with the Linux IPv4 stack. An endpoint configured for VLAN 101 rejected the request and the peer stayed `INCOMPLETE`. After recovery the worker returned the kernel peer's MAC and `ip neigh` reported the worker MAC. New ports started cold after restart, IPv4 addition and deletion, and link deletion followed by recreation at index 777. The [socket tests](linuxarp/socket_linux_test.go) cover short or stacked captures and VLAN metadata. The [notification tests](linuxarp/netlink_linux_test.go) include synthetic loss and malformed input.

Four single-worker fuzz runs with a 30-second budget each completed without a finding on the [session code](https://github.com/glebvmx/rattler-arp/commit/02dcf0c2fae1170fa254ef6fe204087fa34194a5). `FuzzSessionStep` ran 1,585,537 executions, `FuzzSessionWorker` ran 64,543, `FuzzCapture` ran 1,351,635 and `FuzzNotices` ran 1,317,438. Only the session worker target invokes the Rattler executable.

The [inspection suite](simulator/inspection_test.go) compares the full returned lease table, version, budget, clock, action, frame and cache against Go. It covers all four combinations of port trust and strict policy with 5,000 events each. Boundaries include 256 versus 257 leases, maximum version and expiry exactly at the maximum clock. [Five exchanges](simulator/inspection_peers_test.go) exercise lease expiry before cache TTL, replacement and withdrawal, trusted ingress with strict and static policy, malformed input, exhaustion and recovery at the next second. The lease publisher is a fixture. No live DHCP or forwarding integration was exercised.

The [profile suite](simulator/profile_test.go) checks variable-width fields and re-encoded bytes independently over 1,561 records. It covers all 256 octet widths for each length, all shorter prefixes of a maximum-size input, a 65,535-byte record, equal-total-length swaps and wrong profiles. An intentionally false 1,027-byte upper bound was rejected in a separate development check for H = P = 255. The opaque peer fixture constructs the reply in Go using the accepted request. The [proxy suite](simulator/proxy_test.go) compares 5,000 events per policy, exercises route and sender rejection, and passes real worker frames through two tagged and untagged exchanges. The proxy worker starts with an empty cache. Nonempty static and dynamic snapshots are exercised separately in [Go](oracle/proxy_test.go).

The [ACD peer tests](simulator/acd_peers_test.go) exchange actual worker frames. Seven scenarios cover simultaneous probes, defensive announcements at 9,999 and 10,000 ms, a wrong VID followed by a valid probe, link reset and a new address, zero-sender replies, jitter and the rate limit. With 1,000 ms of initial jitter on one candidate and zero on another, a link reset must prevent a second first probe at 59,000 ms and permit it at 60,000 ms. The [ACD comparison](simulator/acd_test.go) checks 6,000 events per policy against an independent Go detector. It compares the entire detector, clock, cache, action and emitted frame on each step.

In the unpublished v0.4.0 candidate, Begin started a 60-second window. A delayed first probe followed by link reset and zero jitter on another address could reduce the actual interval to 59 seconds. The [regression](simulator/acd_peers_test.go) failed on that candidate at event 24. The fix records the first transmission time and preserves it on reset. The [Go test](oracle/acd_test.go) also covers a poll delayed by 120 seconds.

On [the corrected revision](https://github.com/glebvmx/rattler-arp/commit/30a5bbd6590109ffeb9389cf12b8289dfaf640bd), the first probes in that scenario occur at 66,019 ms and 126,019 ms. The detector rejected attempts at 125,019 and 126,018 ms. Single-worker fuzz runs with 30-second budgets completed without reported failures, with 1,299,348 executions of `FuzzACD` and 34,231 of `FuzzACDWorker`.

At [pre-fix test revision 9c7c06a](https://github.com/glebvmx/rattler-arp/commit/9c7c06a990376895c7c165c43b56761122a94a7a), 30-second single-worker runs completed without a reported failure. Go `FuzzACD` ran 1,040,787 executions and differential `FuzzACDWorker` ran 32,957. These observations apply to the sampled traces.

The [resolver peer tests](simulator/resolver_peers_test.go) drop the first request, delay a reply, reject a substituted VLAN and an unlisted sender, revalidate at TTL, replace a pending packet, exercise a MAC change and deliver a reply after timeout. The [resolver comparison](simulator/resolver_test.go) checks 10,000 seeded events in addition to invalid slot keys, including near the maximum timestamp. Each event compares the returned slot, retired IDs, clock, action, frame bytes and cache to the independent Go implementation.

At [test revision 1792d4d](https://github.com/glebvmx/rattler-arp/commit/1792d4d69acb6681a177970885ad8f4721090cf1), 30-second single-worker fuzz runs completed without a reported failure. Go `FuzzResolve` ran 1,217,296 executions and differential `FuzzResolverWorker` ran 52,071. The counts describe sampled executions.

The [two-peer test](simulator/peers_test.go) feeds real worker output into the next worker. Both endpoints use strict mode. It checks a complete request, reply, lookup, exact expiry and rejection of a substituted VLAN. Each receiver continues the same trace with a correct frame, learns the binding and returns a hit. The worker uses a batch protocol, so the client replays its deterministic first request and compares its bytes before processing the reply. These are software endpoints. There is no NIC or live network in this test.

The [Ethernet vectors](simulator/ethernet_test.go) use literal headers and payloads. They exercise VID 0 and 4094, untagged traffic, padding, nonzero PCP and DEI, length limits, malformed headers, conflicting senders and policy rejection. The Go property tests cover frame round trips. A universal Ethernet round-trip theorem is outside the claims above.

The executable harness compared two seeded replays of 100,000 events each (seeds 1 and 826), half strict and half permissive. It checked the clock, actions, transmitted bytes and every cache entry after each step. Cache comparison is by key, with duplicate rejection. All eight action categories occurred under both policies. The [codec suite](simulator/codec_test.go) compared 2,312 records, including malformed lengths, swapped bytes, extreme fields, requests, replies and announcements. The [fixed wire examples](oracle/packet_test.go) are project-authored from the [RFC 826 format](https://www.rfc-editor.org/rfc/rfc826.html).

The [v0.2.0 test suite](https://github.com/glebvmx/rattler-arp/commit/f646ee2fcef59957dc1ba1a6badbe08a674f9791) ran three fuzz targets with a 30-second budget each and one worker. All completed without a reported failure.

| Target | Executions |
| --- | ---: |
| Go FuzzFrame | 1,369,199 |
| Differential FuzzEthernet | 25,576 |
| Differential FuzzWorker | 34,934 |

The following five 30-second Go fuzz runs are historical results from the [v0.1.0 test suite](https://github.com/glebvmx/rattler-arp/commit/e2e20044b7aafe8f6beafec63433945dac3f360a). They found no discrepancy in the sampled inputs. Counts are observations, not coverage guarantees. Worker fuzzing includes the process boundary.

| Target | Executions |
| --- | ---: |
| Go FuzzDecode | 2,154,607 |
| Go FuzzEncode | 2,042,698 |
| Go FuzzStep | 1,746,455 |
| Differential FuzzCodecWorker | 101,582 |
| Differential FuzzWorker | 43,073 |

[Measurements](benchmark/README.md) describe v0.1.0 payload and cache performance. Live interoperability evidence is limited to the isolated Linux peers above. It does not cover physical NICs, production or HOP NOS Core.

## Reproduce the checks

Use a reviewed, clean checkout on Linux x86-64 with AVX2, Bash, GCC, Git, Go 1.27.5 and Bazel 9.3.1. Read the [Rattler build requirements](https://github.com/glebvmx/rattler/blob/625e6aad8840fc38b11b022cb30f152ca87b94c8/BUILD.md) and [control A recovery procedure](https://github.com/glebvmx/rattler/blob/625e6aad8840fc38b11b022cb30f152ca87b94c8/RECOVERY.md#restore-control-a). Supply the retained executables in the pinned source tree and a populated Bazel repository cache. Provide [the isolated Linux test environment](simulator/README.md#linux-sessions) with iproute2, util-linux, veth and VLAN support. These external inputs are not bundled. Full stand verification depends on access to them.

```sh
export RATTLE_ROOT=/absolute/path/to/rattler/rattle
export BAZEL_ROOT=/absolute/path/to/private-output
export BAZEL_CACHE=/absolute/path/to/offline-repository-cache
export LOG_DIR=/absolute/path/to/new-evidence-directory
export EXPECTED_SHA="$(git rev-parse HEAD)"
FRESH_CHECK=1 bash ci/stand/check.sh
```

Both modes require a clean Git checkout and an explicit full `EXPECTED_SHA`. The stand retains `peers.jsonl`, `resolver.jsonl`, `acd.jsonl`, `endpoint.jsonl`, `profile.jsonl`, `proxy.jsonl`, `inspection.jsonl`, `indexed.jsonl`, `core.jsonl`, `shadow.json`, `linux.jsonl`, `core-linux.jsonl`, `shadow-linux.json`, `ipv4.jsonl`, `sdk.jsonl`, `live.jsonl`, `live-linux.jsonl`, `differential.jsonl`, `differential.log`, `live.log` and `ipv4.log` with peer inputs, results and any cache snapshots, plus a `verified` receipt on success. A fresh run is for independent verification. For a retained result, omit `FRESH_CHECK` and provide a new log directory. The regular [check script](ci/stand/check.sh) requires up-to-date outputs and verifies the digests. The [negative suite](ci/stand/negative.sh) edits isolated copies and checks the failing function and obligation. A timeout or missing tool cannot satisfy it.

Run [differential fuzzing](simulator/README.md) separately. For each Go-only target, run `go test ./oracle -run '^$' -fuzz '^FuzzDecode$' -fuzztime 30s -parallel 1` with its exact name. Stand evidence is scoped to the reviewed commit. Hosted CI checks Go and reads the owner's matching status. It does not independently reconstruct control A.

## Trusted base

Review [Rattler's threat model](https://github.com/glebvmx/rattler/blob/625e6aad8840fc38b11b022cb30f152ca87b94c8/rattle/docs/THREAT_MODEL.md). Trust assumptions include specification adequacy, source-to-MIR lowering, contract interpretation, AnTT's kernel, elaboration and caches, compiler bootstrap, standard library contracts, build driver and machine models. Resource exhaustion remains possible. The worker has no functional I/O theorem. The proofs do not establish the correctness of Go, the simulator protocol, host-provided metadata, network delivery, sender authentication or conformance to every ARP extension.
