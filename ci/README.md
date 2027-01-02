# CI and source releases

[CI](../.github/workflows/ci.yml) checks the pull request head for PRs targeting
`main` and the event commit for pushes and manual runs on `main`. The checks
require the project documents, clean Go formatting, `go vet ./...` and
`go test -count=1 ./...` with Go 1.27.5.

The workflow and its status reader accept only `glebvmx/arp` with
repository ID `1518105020`. The reader refuses redirects. Historical
statuses remain under their original context. New candidates require
a fresh attestation in the context below. Keep the published archive
names unchanged.

Before merging, verify that the reviewed head includes the current `main`.
If the base has advanced, update the branch and repeat review and checks on
the new head. Require an unchanged base and an exact head at merge time.

## Stand evidence

Run the [proof checks](../PROOFS.md) and end-to-end tests with `ARP_WORKER`
on the stand for the exact candidate commit. Keep the stand logs and the
manifest used for the run. Set `EXPECTED_SHA` to the reviewed commit. Retain
`runtime.jsonl`, `peers.jsonl`, `resolver.jsonl`, `acd.jsonl`, `endpoint.jsonl`, `profile.jsonl`, `proxy.jsonl`,
`inspection.jsonl`, `indexed.jsonl`, `core.jsonl`, `shadow.json`, `linux.log`, `linux.jsonl`, `core-linux.jsonl`, `shadow-linux.json`, `ipv4.jsonl`, `sdk.jsonl`, `live.jsonl`, `live-linux.jsonl`, `differential.jsonl`, `differential.log`, `live.log`, `ipv4.log` and the `verified` receipt alongside
`tests.log`. After a passing run, the owner records a successful commit
status through the approved direct-user channel. Use
context `arp/stand` and description
`proofs=<digest>`, where the digest is the lowercase SHA-256 of the manifest
bytes at that commit. From a clean checkout, compute the description with

```sh
printf 'proofs=%s\n' "$(sha256sum ci/stand/proofs.sha256 | cut -d ' ' -f 1)"
```

The stand requires [isolated Linux peers](../simulator/README.md#linux-sessions) for untagged and VLAN 100 traffic. The [LAN renewal test](../CORE.md#lan-renewal-trace) must independently recreate the checked-in capture and pass CLI replay. Missing namespace support, missing peer observations and skipped tests fail the check.

For the [stable profile](../API.md) retain all 19 replay records. The 18 synthetic records cover six peer cases and the last scenario compares five Ethernet actions against the normalized Linux exchange. Require exact regeneration of the LAN fixture. Check the expected action histogram for the v1 CLI example. A missing record or an unexpected success of a negative control fails the stand check.

For the [SDK](../SDK.md) retain four records with every input and snapshot. The synthetic and Linux captures must match the v1 batch worker. The untagged and tagged exchanges pass real frames between endpoints. Require the lifetime, maximum-size and failure-path tests. Compare the 124 pre-existing records and three CLI outputs with v1.0.0 separately.

For the [live observer](../LIVE.md), retain the synthetic reports and the isolated Linux reports as two additional records. Compare the eight CLI lines with the synthetic reports. Exercise loss, late delivery, a cold restart and disconnect while Linux owns the neighbor. Compare the prior 128 records and three original CLI outputs with v1.1.0.

A separate job checks the latest status for this context and commit. It
requires user `glebvmx` (40228716) and rejects bot or app attribution. The API
may omit app metadata, so verify direct owner authorization before posting.
A missing or pending result is checked immediately and every 30 seconds for
up to 45 minutes. Other failures stop the job. After correcting the evidence,
rerun the failed job. Set `stand_once` on a manual check for a single lookup.

Only the pinned, standalone [reader](status/main.go) receives the read-only
token for the lookup. Its build runs outside the checkout with modules, workspaces
and cgo disabled. Review reader and workflow changes together. When the reader
changes, update its SHA-256 pin in the workflow after formatting and review.

For [differential replay](../DIFFERENTIAL.md), retain five input histories, decisions, reports and snapshot sequences. Require the failure tests, early, broadcast, cold and warm UDP delivery, and a clean CLI comparison of the regenerated Linux capture. Compare all earlier 130 records and four CLI outputs with v1.2.0.

For the [standards audit](../CONFORMANCE.md), retain seven endpoint records, all 58 controls and the [host tests](../HOST.md). Compare the 142 prior records and five CLI outputs to v1.3.1. The active-strict ACD response must now equal the permissive reply. The host adds one proxy record. Only the worker pin changes in differential reports. Within v1.3.2 compare all records and CLI outputs without substitutions.

For the [unified runtime](../HOST.md#unified-runtime) retain five runtime records with the configuration, commands, deterministic test jitter, verified actions, queues and snapshots of each endpoint. Require the host and SDK race checks. Compare all 143 v1.3.2 records and CLI outputs, substituting only the worker digest in differential output. Within v1.4.0 compare all 148 records and CLI outputs byte for byte.

## One source archive for v1.4.0

Before publishing v1.4.0, verify the contract and trace against the [owner-approved digests](../ROADMAP.md#offline-acceptance). Synthetic traces and the Linux reconstruction cannot establish live Core compatibility.

1. Verify the final `main` SHA and the stand result for that SHA. Check the
   package registry, releases, tags, CI history and outstanding jobs. Reuse
   any existing pinned archive. Record the version, source and changed inputs.
2. Through the approved direct-user channel, `glebvmx` creates exactly one
   release draft with `tag_name=v1.4.0`, `draft=true` and `target_commitish`
   set to the full 40-character commit SHA. Leave its assets empty and the
   Git tag absent. Record the numeric release ID.
3. As `glebvmx`, dispatch `ci.yml` **once** on `main` with `package=true`,
   `draft_id` set to that decimal ID, and optionally `stand_once=true`.
   Automatic runs and retries skip packaging. Any previous dispatch named
   `Package v1.4.0 draft <ID>` blocks packaging this version, even for another
   draft ID or a cancelled or failed run. Preserve the run and reservation.
4. Before archiving, the pinned reader checks the current run, dispatch
   history, draft and tag under the version's concurrency lock. It uses
   `actions: read` and `contents: write` because [listing drafts requires push access](https://docs.github.com/en/rest/releases/releases#list-releases). The pinned reader only performs GET requests. If the draft is inaccessible or
   history is incomplete, packaging stops. The filtered history lookup
   also stops at the 1,000-result API limit. Reconcile any interruption with
   the run and reservation before taking further action.
5. Record the exact source SHA, workflow run, artifact URL and the SHA-256
   printed for `rattler-arp-1.4.0.tar.gz`. The package job also exposes the
   digest, filename and commit in the `Source archive SHA-256` check annotation.
   Download the single `rattler-arp-v1.4.0` artifact and verify the inner
   tarball against that pin.
   The Actions download wrapper has its own digest. Retention is 90 days.
   Follow the [archive comparison procedure](#archive-comparison) before publication.
6. Through the approved owner channel, tag the verified commit, publish the
   original verified tarball and checksum via the reserved draft, and verify
   the published names, sizes, uploader, digests and target commit through the owner API. Compare both server digests with the retained files. If authorized to download the public assets, compare their bytes too. CI does not create
   statuses, tags or releases. Recover lost artifacts by their recorded pin.
   Never rebuild this version.

## Archive comparison

Use a fresh private directory on the stand. Check the ZIP digest from the first packaging run, require exactly the named tarball and verify its SHA-256 against the job annotation. Use `git get-tar-commit-id` on the decompressed stream and require the verified merge SHA. Before extracting, require only regular files and directories under the version prefix, with no absolute paths, traversal or duplicate files. Compare the sorted file list after removing the prefix with `git ls-tree -r --name-only` at the merge. Compare the bytes and executable bit of every file with that clean checkout.

Use `check.sh` on Git checkouts only. For the extracted tree, reuse the pinned worker from the verified checkout. Run the Go suite, isolated Linux tests and CLI replays with the same environment and test selections as [the stand](stand/check.sh). Fail on skips. Extract the same evidence lines in test order and preserve their terminating newlines. Check the tracked bytes again after testing.

Compare the following files with `cmp` from PR to merge and from merge to archive. For this release require exactly 148 JSON lines in total, even where the general stand script only requires a minimum.

* `runtime.jsonl`, `peers.jsonl`, `resolver.jsonl`, `acd.jsonl`, `endpoint.jsonl`, `profile.jsonl`, `proxy.jsonl`, `inspection.jsonl`
* `indexed.jsonl`, `core.jsonl`, `linux.jsonl`, `core-linux.jsonl`, `ipv4.jsonl`, `sdk.jsonl`, `live.jsonl`, `live-linux.jsonl`, `differential.jsonl`
* Separately compare `shadow.json`, `shadow-linux.json`, `ipv4.log`, `live.log` and `differential.log`.

For a portable digest, run `LC_ALL=C bash -c 'sha256sum *.jsonl shadow.json shadow-linux.json ipv4.log live.log differential.log | sha256sum'` inside each evidence directory. This digest complements the commit-specific stand receipt. It covers the replay outputs only.
