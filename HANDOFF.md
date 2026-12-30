# Engineering handoff

[Project overview](README.md) · [Milestones](ROADMAP.md) · [Design](DESIGN.md) · [Verification obligations](PROOFS.md) · [Trust model](SECURITY.md)

## Pause point

**30 December 2026.** The current change publishes documentation only. Implementation work is paused. There is no versioned library, runnable worker, CI workflow, proof certificate or release in this tree. No change to HOP NOS Core is part of this work.

The public baseline is the initial [main commit](https://github.com/glebvmx/rattler-arp/commit/9df9703db43502f1b6a53b2f177070dc9e9e14d1). A separate development draft was retained locally. It is outside this review and is not a build input for the documentation.

## Decisions to preserve

- Keep the Rattler core deterministic and total. Supply time, ingress metadata and administrative changes explicitly. Use Go for the independent oracle, simulator and tooling. Introduce no Python dependency.
- The initial codec consumes exactly 28 bytes. The adapter supplies interface and VLAN. Full Ethernet frames, active resolution and conflict defense have distinct [roadmap milestones](ROADMAP.md).
- Strict mode denies unknown and mismatched bindings. A rejected receive may advance the monotonic clock but cannot mutate the cache. Static rows survive network events.
- HOP NOS Core is the intended consumer. Confirm interface lifetime, VRF identity, single-writer ownership and rollback before enabling any live integration. See the [proposed boundary](DESIGN.md#hop-nos-core-boundary).

## References for resumption

| Pinned reference | What to inspect |
| --- | --- |
| [Rattler 625e6aa](https://github.com/glebvmx/rattler/tree/625e6aad8840fc38b11b022cb30f152ca87b94c8) | Language guide, AnTT skills, [control A hashes](https://github.com/glebvmx/rattler/blob/625e6aad8840fc38b11b022cb30f152ca87b94c8/ci/stand/compiler.sha256) and [recovery procedure](https://github.com/glebvmx/rattler/blob/625e6aad8840fc38b11b022cb30f152ca87b94c8/RECOVERY.md#restore-control-a) |
| [rattle-acl-engine d849e5d](https://github.com/glebvmx/rattle-acl-engine/tree/d849e5dac28306a9665951694602e60fd195db6e) | Representation contracts, loop invariants, negative controls and Go integration |
| [rattle-rnd c7f364c](https://github.com/glebvmx/rattle-rnd/tree/c7f364cad6d2a035d8598826878709864da002af) | Isolated stand verification, commit-specific evidence and source packaging |

The intended environment uses Linux x86-64, retained control A, Bazel 9.3.1 and Go 1.27.5. The public compiler source alone does not supply the retained executables. Verify both binaries before running them. Keep private toolchain files and credentials outside this repository.

## Evidence at the pause

| Activity | Disposition |
| --- | --- |
| Isolated AnTT model experiments | Preliminary only. Some codec and cache lemmas checked in a development harness. The harness does not establish correspondence to the implementation. |
| Go reference tests and short fuzz runs | Development observations only, with no reviewed code revision in this PR. |
| Bazel verification | Interrupted while checking a toolchain dependency. There is no successful ARP build or executable verdict. |
| End-to-end comparison, negative controls, performance and Core integration | Outstanding. |
| Independent implementation review, release CI, merge and publication | Outstanding. |

## First work after resumption

1. Confirm the actual documentation PR state and current base SHA. Recover the draft into an isolated implementation branch. Inventory differences before applying any changes.
2. Review the payload contract and example trace with the proof obligations. Verify the complete specification and concrete contracts with the pinned compiler. Resolve diagnostics without weakening claims.
3. Establish initial-state validity and inductive preservation, including scoped reclamation and trust checks. Verify the negative controls. Record evidence per [P01–P09](PROOFS.md#obligations).
4. Run the executable against the independent oracle. Retain exact failing seeds, branch coverage and benchmark inputs. Repeat the Go-only checks on the final revision.
5. Open a separate implementation PR. Require independent review and CI for the exact head, then verify the merged tree and post-merge checks. Check the package registry, releases and outstanding jobs before reserving v0.1.0. Package once and verify original bytes by digest.

Keep each result tied to its actual revision. A documentation review cannot authorize a claim about a later implementation.
