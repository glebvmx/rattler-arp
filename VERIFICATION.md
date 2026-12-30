# Independent verification report for the v1 profile

[API](API.md) · [RFC applicability](CONFORMANCE.md) · [Formal record](PROOFS.md) · [Stand procedure](ci/README.md)

## Independent source review

A second, read-only reviewer (Codex Duo with OpenAI) inspected the [implementation diff](https://github.com/glebvmx/rattler-arp/compare/f00cf0a32f7324e5e030bff1f61a915fbd56cf78...702d446df5d9f0e4b84dff23a20b7f655fa71378) from v0.9.1 through `702d446df5d9f0e4b84dff23a20b7f655fa71378`. The Rattler and AnTT inputs are in [de7fbb8](https://github.com/glebvmx/rattler-arp/commit/de7fbb8e204c9bdd4ba08ca49137b237c6846c60). The reviewer checked admission, time, proof scope, oracle independence, transcript validation, transfer of worker frames between peers and packaging controls. The reviewer read Git sources and did not execute the tests. This is an independent code review within the project, with no external laboratory or security certification.

The reviewer found no blocking defect in the v1 transition. The review identified a gap in the evidence for P55. Changing the signal on envelope rejection leaves the admitted path intact. That change cannot test the claimed link to the Ethernet transition. The [updated controls](ci/stand/negative.sh) address the following points.

| Control | Disposition |
| --- | --- |
| P55 | Bypass Ethernet normalization **after admission** by calling the payload transition. Require a failed return obligation in `ipv4_step`. |
| P54 | Admit kind 6 after key and MAC checks while preserving the correct kind 7 branch. Require failure in `ipv4_envelope`. |
| P06 | Limit the invalid-key mutation to `apply`. A second key check in the new guard would otherwise cause an unrelated compilation error. |

The Go oracle uses a separate map and Go packet operations. It shares its own lower-level `Step` with the other Go profiles. The tests supplement generated frames with independent fixed byte vectors and an isolated Linux capture. Each worker event reports the clock, action, frame bytes and all cache rows. The comparison rejects duplicates, wrong fields, missing data, trailing data or an unsuccessful process exit. Cache order is immaterial in the Go comparison. The wire response does not repeat trusted rows, strict mode, capacity or TTL in this mode.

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

### Reproduction and release checks

| Item | SHA-256 |
| --- | --- |
| [Proof manifest](ci/stand/proofs.sha256) | `d96e60f5453c362a03e5b02bc5ac1c1e229a68e5911552a932daa665989c3b88` |
| Worker and verdict | `7df484d15443810f7be382bec8400e8603a6b0798651aa694c167e9b6ed92fb6` |
| 19 IPv4 JSON lines in test order, each terminated by LF | `727ed6616822ae420483a1826e235cb50c9d9ee7ad887df898de9d1825e3f94f` |

Follow the [stand procedure](ci/README.md) with the retained outputs. The [stand check](ci/stand/check.sh) binds the receipt to one Git commit and the manifest digest. The release gates require all 55 negative controls, the worker suite, isolated Linux tests and 124 replay records across all profiles. The 19 new records supplement the 105 from v0.9.1. Compare those records byte for byte across candidate, merge and source archive.

The review and implementation measurements above precede the final PR commit. Consult the [CI history](https://github.com/glebvmx/rattler-arp/actions) and [release record](https://github.com/glebvmx/rattler-arp/releases) for the reviewed head, merge, checks and source archive digest. A successful replay demonstrates agreement for those inputs only. ARP provides no authentication, and this report makes no claim of live HOP compatibility.
