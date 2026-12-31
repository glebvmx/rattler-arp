# Independent verification report for the v1 profile

[API](API.md) · [RFC applicability](CONFORMANCE.md) · [Formal record](PROOFS.md) · [Stand procedure](ci/README.md)

The review and hashes below describe v1.0.0. For v1.1.0 use the [streaming record](PROOFS.md#core-streaming-runtime), [current pins](ci/stand/proofs.sha256) and [SDK procedure](ci/README.md). The earlier worker digest does not identify the streaming executable.

## Independent source review

A second, read-only reviewer (Codex Duo with OpenAI) inspected the [implementation diff](https://github.com/glebvmx/rattler-arp/compare/f00cf0a32f7324e5e030bff1f61a915fbd56cf78...702d446df5d9f0e4b84dff23a20b7f655fa71378) from v0.9.1 through `702d446df5d9f0e4b84dff23a20b7f655fa71378`. The Rattler and AnTT inputs are in [de7fbb8](https://github.com/glebvmx/rattler-arp/commit/de7fbb8e204c9bdd4ba08ca49137b237c6846c60). The reviewer checked admission, time, proof scope, oracle independence, transcript validation, transfer of worker frames between peers and packaging controls. The reviewer read Git sources and did not execute the tests. This is an independent code review within the project, with no external laboratory or security certification.

The reviewer found no blocking defect in the v1 transition. The review identified a gap in the evidence for P55. Changing the signal on envelope rejection leaves the admitted path intact. That change cannot test the claimed link to the Ethernet transition. The [updated controls](ci/stand/negative.sh) address the following points.

| Control | Disposition |
| --- | --- |
| P55 | Bypass Ethernet normalization **after admission** by calling the payload transition. Require a failed return obligation in `ipv4_step`. |
| P54 | Admit kind 6 after key and MAC checks while preserving the correct kind 7 branch. Require failure in `ipv4_envelope`. |
| P06 | Limit the invalid-key mutation to `apply`. A second key check in the new guard would otherwise cause an unrelated compilation error. |

The Go oracle uses a separate map and Go packet operations. It shares its own lower-level `Step` with the other Go profiles. The tests supplement generated frames with independent fixed byte vectors and an isolated Linux capture. Each worker event reports the clock, action, frame bytes and all cache rows. The comparison rejects duplicates, wrong fields, missing data, trailing data or an unsuccessful process exit. Cache order is immaterial in the Go comparison. The wire response does not repeat trusted rows, strict mode, capacity or TTL in this mode.

A second review of [the candidate](https://github.com/glebvmx/rattler-arp/commit/36c962b67d9626b889377ba84b0c83643f8168b3) covered all 32 changed files, including the corrected controls. The reviewer found no blocking implementation defect and requested traceable measurements and an explicit archive comparison. The [response rule](CONFORMANCE.md#requirement-matrix) now separates envelope validation from permission to reply. The [release procedure](ci/README.md#archive-comparison) compares source bytes and every replay record.

## Executable verification

The following evidence comes from a separate Linux x86-64 stand with the [pinned toolchain](ci/stand/compiler.sha256). The proof boundary and assumptions are in [PROOFS.md](PROOFS.md). The checks below test implementations and controls. They do not prove properties about Linux, Go or the application embedding the library.


### Implementation checks on 2026-12-30 UTC

| Check | Observed result |
| --- | --- |
| Normal Bazel targets | `//:proofs` and `//wire:worker` succeeded. The worker matched its verdict byte for byte. There were no nonempty project axiom files. |
| AnTT controls | The corrected P06, P54 and P55 mutations and the P53 length mutation each failed at the intended obligation. Extending the raw command rejection theorem to include valid receives also failed in `ipv4_closed`. |
| Go and worker | Formatting, vet and the worker-enabled Go suite passed. The [differential test](simulator/ipv4_test.go) compared 10,000 events per policy with the Go oracle. |
| [Peer replay](simulator/ipv4_peers_test.go) | Six exchanges covered untagged, VID 0 and a tagged link under both policies. The three phases produced 18 records, including recovery after invalid commands. |
| Linux reference | A nineteenth record reproduced five actions from the [accepted offline fixture](simulator/core-linux.json). No HOP process, device or service was involved. |
| Transcript and CLI | Corruptions, truncation and trailing data were detected. The sample returned `[1 1 1 1 0 1 1 0]`. Omitting the trace in IPv4 mode failed. |
| Fuzzing | With 30 seconds per target, `FuzzIPv4Step` completed 1,224,230 executions and `FuzzIPv4Worker` completed 5,762. Neither reported a failure. Counts depend on the machine and corpus. |

### Measurement provenance

The table identifies inputs by their matching Git files. The initial runs used a stand working directory. They were separate from the clean, commit-specific PR and merge checks. Hashes identify retained logs on the stand. The raw logs are private and can include machine paths. Reproducing the assertions does not require identical timestamps, timings or log hashes.

| Inputs | Retained log or manifest | SHA-256 |
| --- | --- | --- |
| [Library and proofs](https://github.com/glebvmx/rattler-arp/tree/de7fbb8e204c9bdd4ba08ca49137b237c6846c60) | `library` | `ce9a6db779e52bf9d87019d4eaafcf12eedb16e0a5f210dd800284aecc9f33ff` |
| [Worker and proofs](https://github.com/glebvmx/rattler-arp/tree/de7fbb8e204c9bdd4ba08ca49137b237c6846c60/wire) | `full` | `68cc92cde5f392837de42f67c43f7c2d01d6319ce0b4c59b13a5a4f49e12b604` |
| [False theorem experiment](https://github.com/glebvmx/rattler-arp/blob/de7fbb8e204c9bdd4ba08ca49137b237c6846c60/proofs/Cache.antt#L336) with upper bound changed from 6 to 7 | `bad-rx` | `31cda868381c9ad8d1b1c3f277b0372e364e9fcab339ccfeebe983af77257a94` |
| [Selected controls](https://github.com/glebvmx/rattler-arp/blob/36c962b67d9626b889377ba84b0c83643f8168b3/ci/stand/negative.sh) | Output of `sha256sum controls2/P{06,53,54,55}.log` | `891526d091ef1ce81e356cb4e4348f6bcaaa4f86bf99b7e1f4985518b055565f` |
| [Go suite and worker replay](https://github.com/glebvmx/rattler-arp/tree/702d446df5d9f0e4b84dff23a20b7f655fa71378/simulator) | `dev-tests` | `eb1ef49e5c7eb70c441b50bb63fed73f99cf2e2d08faf42d2ed06522bf44c585` |
| [Diagnostic command](https://github.com/glebvmx/rattler-arp/tree/702d446df5d9f0e4b84dff23a20b7f655fa71378/cmd/arp-sim) | `ipv4.log` | `b0c718022cdc00b30338ffad5e4f3550e4717cd1a5dab5b4a9aedb5118b85932` |
| [Go fuzz target](https://github.com/glebvmx/rattler-arp/tree/702d446df5d9f0e4b84dff23a20b7f655fa71378/oracle) | `FuzzIPv4Step` | `2d4aba4dd112a629dbcf2cc99f7f03b84a023e83384f7a7d4acb475b397a06c1` |
| [Worker fuzz target](https://github.com/glebvmx/rattler-arp/tree/702d446df5d9f0e4b84dff23a20b7f655fa71378/simulator) | `FuzzIPv4Worker` | `2276aa8eeb4e89b4cfd0ed0451178769ef0b04d53d5e3d87769805384ba439ed` |

### Reproduction and release checks

| Item | SHA-256 |
| --- | --- |
| [Proof manifest](ci/stand/proofs.sha256) | `d96e60f5453c362a03e5b02bc5ac1c1e229a68e5911552a932daa665989c3b88` |
| Worker and verdict | `7df484d15443810f7be382bec8400e8603a6b0798651aa694c167e9b6ed92fb6` |
| 19 IPv4 JSON lines in test order, each terminated by LF | `727ed6616822ae420483a1826e235cb50c9d9ee7ad887df898de9d1825e3f94f` |

Follow the [stand procedure](ci/README.md) with the retained outputs. The [stand check](ci/stand/check.sh) binds the receipt to one Git commit and the manifest digest. The v1.0.0 release gates required all 55 negative controls, the worker suite, isolated Linux tests and 124 replay records across all profiles. The 19 new records supplement the 105 from v0.9.1. Compare those records byte for byte across candidate, merge and source archive.

[PR candidate 36c962b](https://github.com/glebvmx/rattler-arp/commit/36c962b67d9626b889377ba84b0c83643f8168b3) passed [CI](https://github.com/glebvmx/rattler-arp/actions/runs/52844191551) and its stand check on 2026-12-30 UTC. All 55 mutations failed at the expected obligations. The 105 earlier records matched v0.9.1 byte for byte. The [combined digest](ci/README.md#archive-comparison) for the 124 records and three CLI outputs was `136ecc716f7ff0b7ab4a8042badb773ddb798898fe934cca9e4def1f8c2fafe8`.

The review and implementation measurements above precede the final PR commit. Consult the [CI history](https://github.com/glebvmx/rattler-arp/actions) and [release record](https://github.com/glebvmx/rattler-arp/releases) for the reviewed head, merge, checks and source archive digest. A successful replay demonstrates agreement for those inputs only. ARP provides no authentication, and this report makes no claim of live HOP compatibility.
