# Verification record

[Design](DESIGN.md) · [Toolchain digests](ci/stand/compiler.sha256) · [Result digests](ci/stand/proofs.sha256) · [CI procedure](ci/README.md)

The [Rattler source revision](https://github.com/glebvmx/rattler-arp/commit/089f3122ddf5bb21b3a8497fb4b14304f23ceb75) passed the normal Bazel proof targets on Linux x86-64 with control A. The library uses `#![total]`. Its representation clauses relate concrete packets, state, events and actions to the [AnTT model](specs/Lib.antt). The [step contract](src/lib.rt#L460-L466) fixes the entire returned state and action.

The stand compared the toolchain copy selected by Bazel with the pinned executable, checked the library contracts, typing and theorem artifacts, and compared the worker byte for byte with its verdict. No project axioms or proof exemptions are enabled. The worker verdict has no nonempty axiom list. An incremental development check is insufficient for this record.

## Obligations

Each row below is checked under the assumptions stated here. The final column lists an **executable negative control**. Changing the implementation invalidated a compiler-generated proof obligation. These controls test the code-to-model connection, separately from each theorem's proof.

| ID | Checked claim and location | Rejected mutation |
| --- | --- | --- |
| P01 | [roundtrip](proofs/Codec.antt) gives both encoding success and decoding to the same packet for opcodes 1/2, 48-bit MACs and 32-bit IPv4 values. | Swap two sender MAC octets. |
| P02 | [Total codec functions](src/lib.rt#L41-L92) discharge bounds and arithmetic obligations. Private reads have length preconditions proved by their callers. | Read byte 28 of a 28-byte input. |
| P03 | [deterministic](proofs/Cache.antt#L7-L10) establishes uniqueness for two results satisfying the transition equation on equal inputs. The total function supplies a result. | Return the wrong next clock. |
| P04 | [initial and replay_preserves](proofs/Cache.antt#L258-L272) preserve at most one physical entry per key, including expired entries. [count](proofs/Cache.antt#L17-L30) counts all matches. | Append the same row twice. |
| P05 | [Statics](proofs/Cache.antt#L130-L138) and `static_rx` preserve the stored row, including metadata, on every network receive. Administrative replacement and removal are separate events. | Invert static protection in commit. |
| P06 | [rejected](proofs/Cache.antt#L171-L179) preserves the complete cache on rejection or conflict. The event clock may advance. | Clear the cache on an invalid key. |
| P07 | [step_preserves](proofs/Cache.antt#L248-L255) preserves policy and consistent rows. [trusted_hit and strict_receive](proofs/Cache.antt#L275-L297) constrain hits and reject untrusted senders or report conflict. | Bypass strict policy. |
| P08 | [expired_miss](proofs/Cache.antt#L12-L15) excludes a found dynamic row at or beyond TTL even before a sweep. | Make the deadline inclusive. |
| P09 | [segment](proofs/Cache.antt#L141-L168) and `isolated` preserve the ordered projection on every other interface/VLAN. Global Tick is exempt. | Compare interfaces alone. |
| P10 | [payload_length, untagged and tagged](proofs/Ethernet.antt) fix the accepted slice to exactly 28 bytes at offsets 14 or 18. The total [frame parser](src/lib.rt#L497) must prove its reads are in bounds. | Drop the last byte from the tagged slice. |
| P11 | [tagged](proofs/Ethernet.antt) requires the configured VID to equal the low 12 TCI bits, VID below 4095, outer 0x8100 and inner 0x0806. Untagged input instead requires 0x0806 at offset 12. | Read only 11 VID bits. |
| P12 | [decoded_frame and sender](proofs/Ethernet.antt) connect successful decoding to the envelope checks, including source equality with SHA and the destination policy. | Reverse the source MAC comparison. |
| P13 | [egress_size](proofs/Ethernet.antt) gives 60 bytes for every successful encode. The [encoder contract](src/lib.rt#L550) specifies the output bytes, including zero padding. | Shorten tagged padding by one byte. |
| P14 | [normalized and rejected_frame](proofs/Ethernet.antt) preserve the ingress key and require a rejected envelope on event 7 to yield rejection and an unchanged cache. The [adapter contract](src/lib.rt#L523) reduces the transition to the existing step. | Translate a received frame into an announcement. |
| P15 | [capacity, bounded and progress](proofs/Resolver.antt) bound each slot's pending list by one and preserve the three-attempt ceiling from initialization. A valid due poll that leaves work pending increases the attempt count. | Set the count to four after sending. |
| P16 | [conservation, at_most_once and drained](proofs/Resolver.antt) count both replacement and completion. For each positive ticket, reports plus final occupancy equal initial occupancy plus admissions over any finite trace. There is at most one report. A ticket accepted from an empty slot has exactly one report by the time the slot drains. | Retire the new ticket in place of the displaced ticket. |
| P17 | [isolated and hit](proofs/Resolver.antt) require rejection with the original slot for a different key and a matching permitted lookup for any delivery. | Compare only the link, ignoring the destination IP. |
| P18 | [spaced, rearmed and cooldown](proofs/Resolver.antt) require at least 1,000 ms since a previous transmission, record each new transmission and preserve the limiter on every other action. | Permit a send after 999 ms. |

The [resolver contract](src/lib.rt#L669) covers one persistent slot. The trace proof permits arbitrary cache snapshots between calls. Initialize with only the neighbor key set, use one slot per key and carry it forward. A ticket counts as admitted only for a valid, non-regressing submission above the high-water mark. Conservation permits a packet to remain pending at the end of a finite trace. Timely polling, the global slot budget and actual buffer release or transmission are host obligations.

[Preserves](proofs/Cache.antt#L171-L179) collects P04–P07 and P09 for one step. The induction over event lists carries uniqueness and consistency. The [learning witness](proofs/Cache.antt#L299) exhibits a strict reply, a hit just before expiry, a miss exactly at expiry and rejection when the allowlist is empty. The model expects the caller to validate trusted configuration and initialize an empty cache. A caller constructing malformed state directly cannot assume the invariant.

## Tested separately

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

[Measurements](benchmark/README.md) describe v0.1.0 payload and cache performance. No Linux neighbor interoperability, live packet transmission or HOP NOS Core integration was tested.

## Reproduce the checks

Use a reviewed, clean checkout on Linux x86-64 with AVX2, Bash, GCC, Git, Go 1.27.5 and Bazel 9.3.1. Read the [Rattler build requirements](https://github.com/glebvmx/rattler/blob/625e6aad8840fc38b11b022cb30f152ca87b94c8/BUILD.md) and [control A recovery procedure](https://github.com/glebvmx/rattler/blob/625e6aad8840fc38b11b022cb30f152ca87b94c8/RECOVERY.md#restore-control-a). Supply the retained executables in the pinned source tree and a populated Bazel repository cache. These external inputs are not bundled. Full stand verification depends on access to them.

```sh
export RATTLE_ROOT=/absolute/path/to/rattler/rattle
export BAZEL_ROOT=/absolute/path/to/private-output
export BAZEL_CACHE=/absolute/path/to/offline-repository-cache
export LOG_DIR=/absolute/path/to/new-evidence-directory
export EXPECTED_SHA="$(git rev-parse HEAD)"
FRESH_CHECK=1 bash ci/stand/check.sh
```

Both modes require a clean Git checkout and an explicit full `EXPECTED_SHA`. The stand retains `peers.jsonl` and `resolver.jsonl` with each peer input, expected action and cache snapshot, plus a `verified` receipt on success. A fresh run is for independent verification. For a retained result, omit `FRESH_CHECK` and provide a new log directory. The regular [check script](ci/stand/check.sh) requires up-to-date outputs and verifies the digests. The [negative suite](ci/stand/negative.sh) edits isolated copies and checks the failing function and obligation. A timeout or missing tool cannot satisfy it.

Run [differential fuzzing](simulator/README.md) separately. For each Go-only target, run `go test ./oracle -run '^$' -fuzz '^FuzzDecode$' -fuzztime 30s -parallel 1` with its exact name. Stand evidence is scoped to the reviewed commit. Hosted CI checks Go and reads the owner's matching status. It does not independently reconstruct control A.

## Trusted base

Review [Rattler's threat model](https://github.com/glebvmx/rattler/blob/625e6aad8840fc38b11b022cb30f152ca87b94c8/rattle/docs/THREAT_MODEL.md). Trust assumptions include specification adequacy, source-to-MIR lowering, contract interpretation, AnTT's kernel, elaboration and caches, compiler bootstrap, standard library contracts, build driver and machine models. Resource exhaustion remains possible. The worker has no functional I/O theorem. The proofs do not establish the correctness of Go, the simulator protocol, host-provided metadata, network delivery, sender authentication or conformance to every ARP extension.
