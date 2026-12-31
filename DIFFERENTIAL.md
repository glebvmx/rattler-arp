# Differential ARP replay

[Capture format](CORE.md#capture-format-version-1) · [SDK](SDK.md) · [Live stream](LIVE.md) · [Standalone roadmap](ROADMAP.md#integration-roadmap-through-v200)

Compare a complete offline event history against the pinned Rattler worker. Record the reference owner's decisions independently before replay. Both sides must use the same delivered packets, port order, time values and timer firings. Preserve stale metadata. A dropped packet is absent from the receive history. A lost observation makes that history unsuitable for comparison.

## Run a comparison

Set `ARP_WORKER` to the verified Linux x86-64 executable described in the [SDK guide](SDK.md#start-a-session). The source archive omits the worker. From the source root run

```sh
go run ./cmd/arp-shadow -diff < simulator/core-linux.json
```

Expect `Compared` equal to 6, an empty `Differences` array and capture SHA-256 `9049936df2e3327f5959ddd547cacab842f7b5e58fa2d224afe8048b5c38f6dc`. The digest includes the final newline. Any change to whitespace also changes the digest.

The Go entry point is [simulator.CompareDifferential](simulator/differential.go). It reads one version 1 capture through EOF, with at most 16 MiB and 4,096 events. Declare only ports present in the trace. Begin each port with a bind from a cold boundary. Even a rejected bind is compared. For a warm lookup, include the preceding learning history. A complete match means agreement on the recorded outcomes. It cannot establish that the source is authentic or that omitted events never occurred.

The SDK compares each worker snapshot to the independent Go transition. The differential report compares each resulting decision with the recorded reference. It counts events once, even if multiple fields disagree. Use a built command to distinguish exit codes.

| Exit | Meaning |
| --- | --- |
| 0 | All recorded decisions match. |
| 1 | Comparison completed with differences. Review every entry. |
| 2 | Invalid capture, execution failure or output error. Discard any partial output. |

Each difference gives the one-based event number, zero-based port index, input kind, expected and proposed action codes, and all changed fields. Comparison covers MAC, every frame byte including padding, replaced and completed tickets and the ordered cancellation vector. Follow the event index back to the restricted capture. Keep input and worker digests, producer and candidate revisions, the original report and an explanation for each discrepancy. Never suppress differences based on a previous run.

## Stand cases

The [suite](cmd/arp-shadow/differential_test.go) compares the same events and reference outcomes in batch, SDK and live modes. The approved [Linux reconstruction](simulator/core-linux.json) supplies fixed frame bytes. The other four histories use synthetic schedules and explicit expected decisions. The worker never generates its own reference.

| Case | Expected behavior |
| --- | --- |
| renewal | A cold lookup misses. A request, response and poll complete ticket 1. A reverse request produces a reply. |
| retry | A replacement at 999 ms retires ticket 1. The retry at 1,000 ms reaches the peer. Its actual reply completes ticket 2 on poll. The learned entry expires exactly at TTL. |
| timeout | Three requests without a response complete the ticket with a miss. A late reply warms the cache without completing the old ticket again. |
| move | Fencing cancels work before a VRF move. A rebind on the reused interface rejects the old generation and a reused ticket. |
| policy | A replacement drains pending work. Revoked and stale replies fail. A new trusted snapshot permits learning until withdrawal. |

The [Linux test](linuxarp/differential_linux_test.go) checks four delivery paths on an isolated VLAN. Since v1.3.1 it sends 300-byte DHCP BOOTREPLY fixtures from UDP 67 to 68. A DHCPOFFER goes directly to chaddr and yiaddr before configuration. With the broadcast flag set it goes to both broadcast destinations. Neither needs ARP. A DHCPACK to ciaddr waits for cold resolution, then a second ACK uses the warm neighbor. The capture checks VLAN, destinations, UDP ports and complete payload. Only a byte-identical retry of the original request before cold delivery is allowed. The capture cannot attribute that duplicate. The accepted [ARP trace](CORE.md#lan-renewal-trace) remains the same. These fixtures do not run a DHCP service, lease lifecycle or external network operating system.

The failure test alters one frame padding byte and five other reference fields. It requires precisely two differing events. The [stand](ci/README.md) retains the five histories and snapshots privately. The renewal input uses the original file including its LF. For each synthetic input use the compact Go JSON encoding of the Capture field without a trailing LF.

## Scope of the evidence

A consumer evaluating compatibility supplies an authorized producer, the tested revision pair and approved sanitized observations including actual DHCP delivery choices. Confirm the existing writer remains the sole owner, repeat the matrix, and obtain a disposition for every difference before any active test. These offline reports authorize no transmission, deployment or change of ownership.
