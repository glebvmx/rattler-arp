# Verification plan and evidence boundary

[Design](DESIGN.md) · [Handoff](HANDOFF.md)

**No implementation-level proof has been accepted for this revision.** All rows below are open. A design, a successful test, an isolated model check and a checked implementation contract are different forms of evidence.

## Obligations

| ID | Required statement | Negative control |
| --- | --- | --- |
| P01 | For every structurally valid typed packet, encoding succeeds and decoding those exact bytes returns the original packet. | Swap octets of one address or the opcode. |
| P02 | The codec is total on its stated domain. Every buffer access and arithmetic conversion is in bounds, including malformed inputs. | Read the final byte on a short slice. |
| P03 | Every valid state and explicit event has one result, including the complete next state and ordered actions. | Leave the action unconstrained in the proposed transition relation. |
| P04 | Initialization is unique by key. Every transition preserves at most one physical row per key, including expired rows. | Append without removing an old entry. |
| P05 | Every receive preserves each static entry and its metadata. | Let learning replace a pinned MAC. |
| P06 | Every rejected receive leaves the complete cache equal to its input, including timestamps and order. | Purge expired entries before rejection. |
| P07 | Starting with consistent configuration, strict-mode transitions preserve the trusted table and admit only exact scoped bindings. | Accept an unknown IP or a mismatched MAC. |
| P08 | A lookup at or after a dynamic deadline cannot return that row, even without a sweep. | Change the live test from `<` to `<=`. |
| P09 | A scoped event preserves the projection of every other interface/VLAN. Global Tick is explicitly outside that premise. | Drop VLAN from equality or reclaim an unrelated segment. |

Define admissible initial states and prove preservation under one step, then lift the invariants to event sequences. Include witnesses for successful learning, replacement, rejection and expiry. An implementation that rejects all packets must fail the functional specification.

## Evidence needed to close a row

1. Name the AnTT definition and theorem, assumptions and source revision. Relate concrete Rattler values to the mathematical model. A transition contract must constrain all state fields and outputs.
2. Check total Rattler contracts with the pinned toolchain and the normal Bazel proof targets. Check the actual selected compiler. Retain hashes for contracts, theorem and typing outputs, and verify the executable against its verdict.
3. Audit axiom reports and reject proof holes, unchecked targets, assumed results and unexpected axioms. A development check alone cannot close a row.
4. Pair each positive case with a mutation or false statement. Require the expected proof failure. Syntax errors, timeouts, missing dependencies and crashes are inconclusive.
5. Link the reviewed commit, artifact hashes and stand evidence. Re-evaluate any relevant input change before carrying a result forward.

## Executable tests and measurements

Derive byte examples from the [RFC 826 field layout](https://www.rfc-editor.org/rfc/rfc826.html) and label project-authored vectors accordingly. Include lengths 0–27, 28, 29 and larger, invalid header values, asymmetric addresses, conflicting senders, VLAN 0 versus untagged, clock regression, TTL zero, the exact deadline, full tables and maximum timestamps.

The differential target is at least 100,000 reproducibly seeded events split across both policies. Compare errors, packet bytes, actions and every cache entry after each event. Reject duplicate keys before map comparison. Archive minimized failures. Report Go-only fuzzing and cross-language fuzzing separately.

Measure encode, decode and lookup on the same inputs in both languages. Use 1, 16, 64, 256 and 1,024 entries with hit, miss, expired and strict-hit cases. Exclude process startup and IPC. Publish raw paired trials, tool versions, workload hashes and observed spread. Do not infer throughput under production traffic.

## Trusted base

Review [Rattler's threat model](https://github.com/glebvmx/rattler/blob/625e6aad8840fc38b11b022cb30f152ca87b94c8/rattle/docs/THREAT_MODEL.md) and [verification guidance](https://github.com/glebvmx/rattler/blob/625e6aad8840fc38b11b022cb30f152ca87b94c8/VERIFICATION.md). Trust assumptions include specification quality, source-to-MIR lowering, contract interpretation, the AnTT kernel, elaboration and caches, toolchain bootstrap, build driver and the Linux/x86 model. Resource exhaustion remains possible. Go, the process protocol, Ethernet metadata and HOP NOS Core require separate validation.
