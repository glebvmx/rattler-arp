# ARP differential simulator

From the repository root, point `ARP_WORKER` at the compiled Rattler worker.
Use an absolute path so the Go fuzz test can find it from its package directory.

```sh
export ARP_WORKER=/absolute/path/to/arp-worker
go run ./cmd/arp-sim -worker "$ARP_WORKER" -seed 1 -steps 100000
go run ./cmd/arp-sim -trace simulator/sample.json
go run ./cmd/arp-sim -trace simulator/sample-ethernet.json
go test ./simulator -count=1 -v
go test ./simulator -run '^$' -fuzz '^FuzzWorker$' -fuzztime 30s -parallel 1
go test ./simulator -run '^$' -fuzz '^FuzzCodecWorker$' -fuzztime 30s -parallel 1
go test ./simulator -run '^$' -fuzz '^FuzzEthernet$' -fuzztime 30s -parallel 1
```

The generated run splits its event budget evenly between permissive and strict
policies. An odd extra event goes to permissive mode. Both traces start with the
same boundary cases and use the same seed for subsequent events. The default
budget is 100,000 events. Each trace starts a fresh worker and has a 60-second
deadline. The simulator compares the clock, action, payload and full cache
against `oracle.Step` after every event. Cache order is immaterial. A mismatch
reports the policy and one-based event number. Repeat the same invocation to
reproduce it. Each successful trace prints action counts in this order

```text
OK  Hit  Miss  Reject  Conflict  SendRequest  SendReply  SendAnnounce
```

With `ARP_WORKER` unset, the Ethernet tests check `oracle.Step` against
independent frame bytes and expected cache snapshots. Set `ARP_WORKER` to
replay the same traces against Rattler as well. Worker-only tests skip when
the variable is unset. An empty or unusable path fails the tests. Use
`-count=1` to rerun against a newly compiled executable at the same path.

`TestWorkerBoundaries` requires all eight actions under each policy. It covers
stale time, static bindings, trust mismatches, gratuitous updates, sender
validation and expiration. A full cache must preserve expired bindings on
other interfaces and VLANs when reclaiming space.

`TestCodecDifferential` and `FuzzCodecWorker` run the worker with `--codec`.
Each record contains a little-endian uint32 length and up to 65,535 payload
bytes. The worker returns a one-byte acceptance flag. On success it also
returns the decoded opcode, SHA, SPA, THA and TPA as little-endian integers
of widths 1, 8, 4, 8 and 4 bytes, followed by the 28 encoded network bytes.
The test compares all fields and the re-encoded bytes independently.

## Stable Ethernet/IPv4

```sh
go run ./cmd/arp-sim -ipv4 -trace simulator/sample-ethernet.json
go test ./simulator -count=1 -run '^TestIPv4' -v
go test ./simulator -run '^$' -fuzz '^FuzzIPv4Worker$' -fuzztime 30s -parallel 1
```

The `-ipv4` flag requires `-trace`. It selects [RunIPv4](ipv4.go) and the worker's `--ipv4` mode. [IPv4Step](../oracle/ipv4.go) independently decides admission before applying the Go transition. The reader verifies the whole cache, action and time for every event and returns the worker's actions only after checking EOF and process exit. The sample intentionally contains an extra byte on event 9. The stable profile rejects this announcement while the lower-level mode below ignores the byte.

[TestIPv4Peers](ipv4_peers_test.go) uses actual worker frames as peer inputs. It retains requests, admission and recovery phases for each combination of VID 0, VID 4094 or untagged traffic and permissive or strict policy. The three records per case include the replay inputs, Go action and cache snapshots, and actual worker actions. Recovery replays the earlier requester prefix. TestIPv4LinuxTrace projects the [independent LAN exchange](../CORE.md#lan-renewal-trace) onto five v1 actions. It omits the bind and uses Request and Lookup in place of submit and poll. The stand verifies all 19 records in `ipv4.jsonl` and checks the CLI histogram in `ipv4.log`.

## Ethernet II

The [Ethernet example](sample-ethernet.json) sends a request on VLAN 100,
answers a trusted peer's request and announces the local address. It checks
the peer binding before and after TTL expiration. The incoming frame sets
PCP and DEI and uses nonzero padding. Outgoing frames are exactly 60 bytes
with zero PCP, DEI and padding. Frame bytes exclude the FCS.

Use the local `key` and `mac` for all three Ethernet events.

| Kind | Event | Input `data` |
| --- | --- | --- |
| 7 | FrameReceive | A complete Ethernet II frame carrying ARP |
| 8 | FrameRequest | Four target IPv4 bytes in network order |
| 9 | FrameAnnounce | Ignored |

FrameReceive accepts 60–1514 bytes untagged or 60–1518 with one 802.1Q
tag (TPID 0x8100). The VID must match the local VLAN. VLAN 0 is a priority
tag and 65535 denotes an untagged interface. The destination must be local
or broadcast and the source must be a nonzero unicast address matching
ARP SHA. A unicast reply must target the local MAC in THA. Broadcast
replies require equal sender and target IPv4 addresses or a Link-Local sender IP and local THA.

`TestEthernetWorkerOutput` checks that replay compares even the last byte of
frame padding. `FuzzEthernet` varies the input, policy and VLAN and checks
that changing only incoming padding leaves the result unchanged.

With `ARP_WORKER` set, `TestEthernetPeers` passes the worker's actual request
and reply bytes between two strict peers, untagged and on VLAN 100. The batch
worker reads to EOF, so the client replays its request before receiving the
reply. Both peers check the binding just before and at TTL expiration.
Changing the VID in either direction must leave the receiver's cache empty.
Both traces then deliver an intact frame and verify successful learning.
Verbose test output contains machine-readable peer records. In each stand
record, `Trace` is the replay input and `Expected` holds the post-event clock,
action and cache rows for each step.

## Resolver

With `ARP_WORKER` set, run `go test ./simulator -count=1 -run '^TestResolver' -v`.
These tests use the worker's `--resolve` mode. One fixed remote key follows
the trusted bindings. Event 10 uses this key, the local MAC and 12 bytes of
big-endian data containing the local IPv4 address and a uint64 ticket.
Increasing tickets submit requests. Ticket zero polls the slot. Deliver
incoming Ethernet frames as event 7 and poll explicitly for completion.
Resolver timestamps are in milliseconds. Each ordinary report is prefixed
with the returned key, high ticket, pending byte, attempt byte, sent byte,
last send time, replaced ticket and completed ticket. The clock and ticket
fields in this prefix are little-endian uint64 values. This binary test mode
is separate from the JSON CLI. Run `FuzzResolverWorker` with one worker for
differential fuzzing of the resolver protocol.

`TestResolverDifferential` checks 10,000 seeded events across both policies
plus invalid slot keys. `TestResolverPeers` exchanges actual worker frames,
drops a request, checks the 999/1000 ms retry boundary and delays replies.
It covers strict admission, a changed VID, timeout, late delivery, TTL,
ticket replacement and a changed MAC. Each `resolver-evidence` JSON record
contains the remote key and input trace. Its `Actual` array contains the
worker's clock, slot, action, replaced and completed tickets and cache rows
after each event, checked against the Go oracle.

## IPv4 address conflict detection

Set `ARP_WORKER` to the compiled worker, then run the ACD checks.

```sh
go test ./simulator -count=1 -run '^TestACD' -v
go test ./simulator -run '^$' -fuzz '^FuzzACDWorker$' -fuzztime 30s -parallel 1
```

The optional `--endpoint` mode uses the same records with the [endpoint policy](../API.md#optional-endpoint-and-profile-admission). See [paired tests](endpoint_test.go).

In `--acd` mode the local key and MAC follow the trusted bindings. Every
event uses the same interface, VLAN and MAC. Begin (11) selects a candidate
IPv4 address. Begin and Poll (12) take two big-endian bytes of jitter from
0 through 1000 ms. Each due poll advances one phase. The first announcement
makes the address usable. Receive (7) takes an Ethernet frame. Link reset
(14) takes empty data and preserves the cache and conflict rate limit.

`TestACDPeers` passes actual worker probes, replies and announcements between
peers. It checks simultaneous probes, VID correction, link changes, strict
admission, zero-address handling, jitter and the exact defense and rate-limit
boundaries. Each `acd-evidence` JSON line contains the initial detector,
input trace and the worker's detector state, clock, action and cache after
each event. `TestACDDifferential` compares 12,000 seeded events against
`oracle.ACDStep` under both policies, including malformed input and times
near the uint64 limit.

## Profiles and Proxy ARP

```sh
go test ./simulator -count=1 -run '^Test(Profile|Proxy)' -v
go test ./oracle -run '^$' -fuzz '^FuzzProfile$' -fuzztime 30s -parallel 1
go test ./simulator -run '^$' -fuzz '^FuzzProfileWorker$' -fuzztime 30s -parallel 1
go test ./simulator -run '^$' -fuzz '^FuzzProxyWorker$' -fuzztime 30s -parallel 1
```

The fixtures use dedicated binary modes. Keep the ordinary JSON trace format for the original event set. All worker metadata uses little-endian numbers. Network payloads retain their wire order.

- `--admissible` uses the profile records below with the optional admission guard before decoding.
- `--profile` reads repeated hardware and protocol IDs (u16 each), widths (u8 each), byte count (u32) and raw payload. A zero byte means rejection. On success it returns 1, the opcode byte, four u16-length-prefixed fields and the re-encoded payload. `TestProfilePeers` passes actual output through a wrong-profile rejection and recovery. The Go fixture supplies reply semantics for the opaque addresses. Five `profile-evidence` records capture input, decision and output. This mode has no cache.
- `--proxy` inserts a VRF (u32), enabled flag, rule VRF (u32), target key, egress (u32), prefix length and unicast flag before each event. Flags and prefix length use one byte each. Only receive event 7 can produce a reply. `TestProxyPeers` replays three requests for 198.51.100.42, first with the rule disabled, then with a different VRF and finally with a matching rule. The client consumes the returned frame and checks the gateway MAC immediately before expiry and a miss at expiry. Seven `proxy-evidence` records retain both exchanges and the host route test including routes, actions and cache snapshots.

## Dynamic ARP Inspection

```sh
go test ./simulator -count=1 -run '^TestInspection' -v
go test ./oracle -run '^$' -fuzz '^FuzzInspect$' -fuzztime 30s -parallel 1
go test ./simulator -run '^$' -fuzz '^FuzzInspectionWorker$' -fuzztime 30s -parallel 1
```

The private `--inspect` mode appends a local key, MAC (u64), trusted flag (u8) and frame limit (u16) to the ordinary configuration. It starts with an empty table, version zero and unused budget. The fixture encodes an administrative publication as record 15 with time and otherwise zero event fields, followed by version (u64), count (u16) and rows of key, MAC and exclusive deadline (u64). The worker allows one extra row beyond 256 for a negative test. Record 15 calls the privileged publisher directly. It cannot be sent as a frame.

For each event, the worker prefixes its ordinary report with window (u64), usage (u16), version, lease count and ordered rows. The Go model stores leases in a map and checks every returned row. `TestInspectionDifferential` compares 20,000 events using PCG seeds 826 and 2131. `TestInspectionBoundaries` checks maximum sizes, version exhaustion and the final millisecond.

`TestInspectionPeers` records three transcripts for each of five scenarios. The client emits requests. The inspected port processes those exact frames along with local control events and recovers from rejection. The client replays its original requests, consumes the actual reply and checks a hit just before expiry and a miss at expiry. The 15 `inspection-evidence` records retain configuration, input events, publications, worker actions, cache and inspection state. See the [five scenarios](inspection_peers_test.go).

## Linux sessions

The [session driver](session.go) accepts generation-tagged events. Worker mode `--linux` keeps the common trace header and prepends a little-endian 64-bit generation to each event. Before the standard action and cache report it emits generation (8 bytes), active (1), local key (10) and MAC (8). The driver checks the complete transcript and EOF against the [Go model](../oracle/session.go). Only the final worker action can reach the socket. Replaying an old request never sends it again.

The [live test](../linuxarp/peers_linux_test.go) requires Linux user and network namespaces, veth, 802.1Q, iproute2, util-linux, Bash with UDP support and the verified worker. Use a dedicated test host with no external connectivity in the test namespaces. From the project root run

```sh
export ARP_WORKER="$PWD/bazel-bin/wire/worker"
export ARP_ORIG_NS="$(readlink /proc/self/ns/net)"
unshare --user --map-root-user --net -- go test -count=1 -tags arpe2e -run '^TestLinux(Peers|Core)$' -v ./linuxarp
```

The outer test namespace owns the worker socket. A second namespace owns Linux IPv4 on the peer end. The test first selects the wrong VLAN so Linux cannot resolve the endpoint. Then it restores the correct mapping, resolves in both directions and checks the worker cache against the peer's `ip neigh` result. It also reopens the port, adds and removes an IPv4 address and recreates the pair at the same index. Each new port starts with a miss. The stand retains one JSON record per path, including worker events, actions, expected cache snapshots and Linux observations. A separate port reaches the replay limit and checks that a copied handle also expires. Replay inputs use explicit ticks. Kernel neighbor state labels can vary with scheduling.

For deterministic differential coverage without sockets run `go test -count=1 -run '^TestSession' ./simulator` with `ARP_WORKER` set. Fuzz `FuzzSessionWorker` against the same retained binary, `FuzzSessionStep` in the oracle and `FuzzCapture` and `FuzzNotices` in the adapter.

## Indexed cache

The [indexed replay](indexed_test.go) feeds the same binary trace to the worker with `--indexed` and with no arguments. It checks each event against the independent Go map and requires identical worker transcripts including row order. The indexed mode accepts the ordinary payload and Ethernet events. Run the following with `ARP_WORKER` set.

```sh
go test -count=1 -v ./simulator -run '^TestIndexed'
go test ./simulator -run '^$' -fuzz '^FuzzIndexedWorker$' -fuzztime 30s -parallel 1
```

In the [peer exchange](indexed_peers_test.go), hosts 1, 17 and 33 share an index list. A static row and a live dynamic row fill the receiver. A second sender retries at expiry. A MAC change extends the first sender’s lease only under permissive learning. The requester consumes the actual retry reply and checks both learned and static mappings through expiry. Untagged and VLAN 100 exchanges each run with and without strict learning. The stand retains three records per case in `indexed.jsonl`.

## Core shadow replay

Use the [version 1 comparison format](../CORE.md) with the retained worker. Run from the repository root.

```sh
go run ./cmd/arp-shadow < simulator/sample-core.json
go test -count=1 -v ./simulator -run '^TestCore'
go test ./simulator -run '^$' -fuzz '^FuzzCoreWorker$' -fuzztime 30s -parallel 1
```

[RunCore](core.go) checks `--core` output against the independent Go model. The [peer suite](core_peers_test.go) runs strict and permissive exchanges on untagged links and VLAN 100, with simultaneous mappings in another VRF, on a second interface and on VLAN 0. It drops requests, delivers the actual retry, fills the cache, replaces policy, cancels two tickets, fences and rebinds the port. It compares a stale delivery with a replay of the same bytes under the current stamp. The fifth scenario moves an endpoint between VRFs on VLAN 4094 with a reply in flight.

The stand retains 23 records in `core.jsonl`. Each record includes the input prefix and worker snapshots verified against Go. These records contain synthetic test expectations. The [CLI](../cmd/arp-shadow/main.go) separately requires reference decisions in the capture. The stand retains its sample output in `shadow.json`.

The [LAN renewal reconstruction](../CORE.md#lan-renewal-trace) additionally records one complete capture in `core-linux.jsonl`. The stand compares it to [the fixture](core-linux.json), then runs the CLI and keeps `shadow-linux.json`. To replay it offline, run `go run ./cmd/arp-shadow < simulator/core-linux.json` from the repository root with the same worker.

## JSON input

Use `-trace FILE` or `-trace -` for stdin. The [sample](sample.json) requests
192.0.2.2, receives its trusted reply, looks up the entry, advances the clock
to expiration and repeats the lookup.

- Supply `ttl`, `capacity`, `strict` and `events`. An optional `trusted` array
  contains distinct `key` and `mac` bindings. The initial cache is empty.
- A key contains numeric `interface`, `vlan` and `ip` fields. VLAN 65535 means
  untagged. IP and MAC values are unsigned integers with the first network
  octet most significant. All times use the same logical unit.
- Event kinds 0 through 6 mean Tick, Lookup, ConfigureStatic, RemoveStatic,
  Request, Announce and Receive. For the last three events use local `key`
  and `mac`. Request takes four target IP octets in network order. Receive
  takes the raw ARP payload. Use a byte array or base64 string for `data`.
  Omitted event fields default to zero or empty.
- Use 1–100,000 events, up to 4096 cache entries and 4096 trusted keys, at
  most 65,535 bytes per payload and at most 16 MiB of JSON.
