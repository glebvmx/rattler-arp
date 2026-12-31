# v1.0.0 design

[Overview](README.md) · [Verification](PROOFS.md) · [Security](SECURITY.md) · [Roadmap](ROADMAP.md)

The [library](src/lib.rt) implements the [AnTT model](specs/Lib.antt) as a deterministic transition over explicit state. The [stable API](API.md) defines the v1 profile. Optional execution modes retain the distinct contracts described below.

## Data flow

```text
adapter     ->  event + monotonic time  ->  Rattler step  ->  next state + actions
                   |                              |
                   +----> independent Go oracle --+----> compare after every event
```

| Operation | Input | Result |
| --- | --- | --- |
| `ipv4_step` | State and canonical control or Ethernet event | Next state and one action, with an unchanged clock on envelope errors |
| `encode` | Typed packet | 28 bytes or a structural error |
| `decode` | Byte slice | Typed packet or a structural error |
| `decode_profile`, `encode_profile` | Selected profile and raw payload or four addresses with opcode | Exact decoded fields or unpadded bytes, or a structural error |
| `proxy_step` | State, VRF, one permission and Ethernet event | Next state and a reply or rejection |
| `publish` | State, inspector, time, version and complete lease table | Next state, inspector and update result |
| `inspect` | State, inspector and event | Next state, inspector and admission result or reply |
| `core_step`, `core_cancel` | Port state, selected slot, stamped event and policy, or one slot for cancellation | Proposed result and drain flag, or cleared slot and cancelled ID |
| `session_step` | State, session, generation and event | Next state, session and action for one Linux endpoint |
| `index` | Bounded state | Owned indexed state or failure |
| `indexed_lookup`, `indexed_view` | Borrowed indexed state, plus key and time for lookup | Live MAC or miss, or a read-only state view |
| `indexed_step` | Indexed state and event | Next indexed state and one action |
| `lookup` | State, key, time | Live MAC or miss |
| `step` | State and event | Next state and one action |
| `acd_step` | State, one local address detector and event | Next state, detector and action |
| `resolve` | State, one neighbor slot and event 10 | Next state, updated slot, action and retired packet IDs |

The core owns no socket, clock, random generator, filesystem handle or global table. The simulator replays a trace through a separate executable linked to the same Rattler library. A Go model computes expectations independently. I/O framing and host behavior need their own tests.

## Packet boundary

Use the Ethernet/IPv4 specialization of [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html). Multibyte fields use network byte order. The caller removes the Ethernet header, tag and padding. The decoder requires exactly 28 bytes before reading fields.

| Offset | Width | Field | Accepted representation |
| --- | ---: | --- | --- |
| 0 | 2 | HTYPE | 1, Ethernet |
| 2 | 2 | PTYPE | 0x0800, IPv4 |
| 4 | 1 | HLEN | 6 |
| 5 | 1 | PLEN | 4 |
| 6 | 2 | OPER | 1 request, 2 reply |
| 8 | 6 | SHA | Sender MAC |
| 14 | 4 | SPA | Sender IPv4 |
| 18 | 6 | THA | Target MAC |
| 24 | 4 | TPA | Target IPv4 |

Gratuitous messages use ordinary opcodes with equal nonzero SPA and TPA. Generate announcements as requests with a zero THA. Accept either opcode for a refresh subject to policy. The adapter decides how to address the Ethernet frame. The [conflict detector](#address-conflict-detection) provides a separate receive path for tentative and active addresses.

The decoder preserves all address octets. Learning imposes additional checks. Require nonzero individual sender and local MACs, and nonzero IPv4 sender and target values below 224.0.0.0. This initial address filter does not establish subnet ownership or routability. A zero-SPA probe can decode, but cannot populate the cache in the ordinary learning path.

## Explicit profiles

The separate [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html) codec takes a host-selected `Profile`. Its two type identifiers are nonzero 16-bit values and both widths are nonzero octets. Hardware type 1 requires six hardware octets. Protocol 0x0800 requires four protocol octets. Other identifiers have opaque address bytes and require explicit configuration. The library does not infer a profile from untrusted lengths or maintain a registry of supported networks.

Let H and P be the selected hardware and protocol widths. The fixed header contains the types, widths and a 16-bit Request or Reply opcode in network order. Starting at byte 8, SHA, SPA, THA and TPA consume H, P, H and P bytes respectively. `profile_length` widens before adding and returns `8 + 2*(H + P)` or `None` for invalid configuration. `decode_profile` requires the entire header to match and the length to be exact before copying any address. `encode_profile` checks all four vectors. Only the original 28-byte specialization enters the Ethernet, cache, detector, resolver and proxy transitions.

## Ethernet II adapter

The host strips preamble, SFD and FCS before supplying bytes. It validates the FCS and handles checksum generation on transmit. The adapter never infers FCS presence from length. Captures without required padding are rejected. Restore hardware-stripped VLAN headers before using this API. The trusted host supplies the interface and the expected VLAN independently of the packet.

| Ingress profile | Bytes without FCS | Required header | ARP byte range |
| --- | --- | --- | --- |
| Untagged | 60–1514 | EtherType 0x0806 and expected VLAN 65535 | [14, 42) |
| Single tag | 60–1518 | TPID 0x8100, VID 0–4094 equal to expected VLAN, inner type 0x0806 | [18, 46) |

Ingress ignores PCP and DEI. VID 0 is a priority tag. Reserved VID 4095, service tags and stacked tags fail. Padding after the 28-byte message is opaque. Source MAC must be a nonzero individual address equal to ARP SHA. A destination must be local or broadcast. For a unicast reply require the local MAC in THA. For a broadcast reply require equal SPA and TPA or a Link-Local SPA and local THA. The payload rules still apply, including rejection of a zero sender IP for learning.

The lower-level `ethernet_step` accepts the events below with the local key and MAC. [V1](API.md#canonical-events) first checks canonical fields, including an empty payload on event 9.

| Kind | Event | Data | Core event |
| --- | --- | --- | --- |
| 7 | FrameReceive | Complete frame | Receive with extracted payload or the empty rejection sentinel |
| 8 | FrameRequest | Four network-order target IP octets | Request |
| 9 | FrameAnnounce | Ignored | Announce |

The adapter preserves time, key and MAC. Rejected frames go through the same clock and rejection rules as invalid ARP payloads. Pass any returned packet to `encode_frame` with the same configured VLAN. It broadcasts requests and Link-Local replies, unicasts other replies to THA and generates a 60-byte buffer with zero PCP, DEI and padding. It never echoes untrusted trailing bytes. The worker returns the encoded frame for events 7–9. Existing payload events retain their original wire format.

## State and transition rules

A cache key is `(ifindex, VLAN, IPv4)` within one routing instance. Interface IDs are positive. Preserve the distinction between untagged traffic and priority-tagged VLAN 0. The replay representation reserves 65535 for untagged, accepts tagged IDs 0–4094 and rejects other values.

State contains the last event time, configured dynamic TTL, capacity, cache entries, strict-mode flag and a trusted table. The host must reject duplicate trusted keys and start with an empty cache. The Go trace reader checks these constraints. Raw Rattler structs and the local binary worker assume validated configuration. Each entry contains its MAC, learning time and static flag.

| Event | Intended effect |
| --- | --- |
| Receive | Decode and validate, apply the learning rules below, return a reply when appropriate. |
| Lookup | Return a hit or miss without sweeping the cache. |
| Request / Announce | Construct an outgoing request or gratuitous request for the adapter. |
| Tick | Remove expired dynamic entries across the routing instance. |
| ConfigureStatic / RemoveStatic | Update an authorized static entry or remove a matching static entry. Only the control plane may submit these events. |

Time is monotonic in milliseconds. A regressing event leaves state unchanged. After envelope admission the event otherwise advances the clock, including on rejection. The v1 entry point rejects an invalid envelope before applying this clock rule. A rejected packet cannot change cache contents, timestamps or ordering. A dynamic entry is usable when `learned_at <= now` and `now - learned_at < TTL`. Check the first condition before subtraction. TTL zero disables dynamic learning. Static bindings do not expire.

### Receive decision

1. Reject malformed messages and invalid address inputs. Ignore an echo of the local binding. Report a foreign MAC claiming the local IP as a conflict without learning it.
2. In strict mode require an exact sender IP/MAC binding for this interface and VLAN. Reject absent and mismatched pairs. Apply the same constraint to configured static entries and lookup results.
3. For a foreign target, permit refresh only of an existing live sender entry. A message addressed to a local IP can create an entry. A differing static binding produces a conflict. A matching one retains its original metadata.
4. Replace dynamic entries by key. On insertion at capacity, reclaim expired dynamic entries only in the same interface/VLAN. Commit reclamation only if the new entry fits. Otherwise reject the write and leave the cache unchanged.
5. For an accepted request to a local IP, return a reply with the local address as sender and the request sender as target. Other accepted receives do not generate replies.

### Example acceptance trace

Assume TTL 30 ms and a trusted sender on interface 1, VLAN 10. At time 100 a valid local-target request creates a binding. At 110 a different MAC claiming that IP is rejected. Lookup on VLAN 20 misses. The VLAN 10 binding still hits at 129 and misses at 130 without a Tick. This trace exercises policy, isolation and the exact deadline.

## Indexed cache

Use [index](src/lib.rt#L1322) for read-heavy payload and Ethernet workloads. It takes ownership of a reference state and rejects a capacity above 4,096, a cache longer than its capacity or more than 4,096 trusted bindings. The caller still validates configuration and key uniqueness. No caller supplies index contents. `indexed_view` borrows the canonical state with its original row order.

Each table has 16 ordered lists. Two stable partitions select the list by `(ip / 4 % 4 + vlan % 4) % 4` then `(ip % 4 + iface % 4) % 4`, using integer division. The first exact match on all three key fields wins. `indexed_lookup` checks time, liveness and strict policy. A query through `indexed_step` also advances the clock unless time regresses. Every other event uses the existing transition, dispatching kinds 7–9 to `ethernet_step` and the rest to `step`. It rebuilds the cache index even on rejection. None of these transitions changes the trusted table. Recreate the state for a policy change. Resolver, inspection, ACD, proxy and Linux session APIs still take the reference state.

A read scans at most one list per table, up to 4,096 cache rows and 4,096 trusted rows in the worst case. Index construction visits each source row twice. A non-query pays the reference transition cost plus two passes over the resulting cache. The two canonical tables and two indexes retain at most 16,384 logical rows together. This count excludes vector capacity, temporary partitions, allocations in the transition, input buffers and caller-held snapshots. Bound simultaneous instances and events outside the library. See [P41–P45](PROOFS.md#obligations) and the [measurements](benchmark/scale/scale.md).

## Next-hop resolution

Use `resolve` for active resolution. Initialize one `Slot` with the **remote** cache key and all other fields zero. Keep it across misses, successful lookups and timeouts. The host owns packet buffers, limits the number of slots and serializes calls within a VRF. Each slot retains at most one packet ID. With a host limit of N slots this permits up to N waiting packets. Reject new destinations at that limit. A slot is independent of cache eviction.

1. Submit event 10 with the remote key, local MAC and 12 data bytes. Encode the local IPv4 address followed by a 64-bit ticket, both big-endian. Positive tickets increase strictly per key. Zero polls the current slot. A regressing timestamp, wrong key, invalid identity, self-target, bad size or repeated ticket rejects the call. Except for a possible clock advance this leaves the caller's state unchanged.
2. On submission the newest ticket takes the place of any pending one. Discard the buffer named by a nonzero `replaced`. A cache hit at the supplied time returns action 1, the current MAC and `completed`. Deliver that buffer. Both retirement fields can be nonzero in one result. Action 3 leaves ownership of the rejected input with the caller.
3. On a miss, including exact TTL expiry, request a fresh binding. Action 5 contains an ARP Request for the slot key. Pass it to `encode_frame` on the same VLAN. Enforce 1,000 ms from the last send, including after a hit or ticket replacement. An early poll yields action 0. One late poll sends at most one request. Continue polling while pending.
4. Deliver incoming frames through `ethernet_step` with the **local** identity. Poll after processing the frame. Only a live permitted cache hit can supply a MAC. A hit at the timeout poll wins. No receive event can itself deliver a queued packet.
5. After three unanswered transmissions and one more interval, polling returns action 2 and `completed`. Discard that packet. A new submission due at this point replaces the old ticket and starts another cycle. A miss at the largest representable time ends immediately. All other replacements retain the current retry budget. Late replies can refresh the cache but cannot revive retired tickets.

This policy follows [RFC 1122 §2.3.2](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.3.2) on stale entries, request limiting and retaining the newest unresolved packet. The three-attempt limit is a local choice. Timers require explicit polls. Keeping the same slot and a monotone clock is essential. Direct Request and Announce events are low-level packet constructors outside this limiter.

## Address conflict detection

The [RFC 5227](https://www.rfc-editor.org/rfc/rfc5227.html) profile supports one local MAC and one candidate at a time per interface and VLAN. Initialize `Acd` with the link key and MAC, all other fields zero. The initial IP may be zero. `acd_step(s, q, &e)` returns `(state, (detector, action))`. Keep both returned values. Only the host opens interfaces, supplies random samples, transmits frames and enables addresses.

| Event | Input and effect |
| --- | --- |
| Begin (11) | Select a valid local IP while idle. Supply a uniform random delay J in 0–1,000 ms as two big-endian bytes. Start phase 1. |
| Poll (12) | Supply another two-byte sample in the same range. A due poll emits one packet. A poll before the deadline has no effect beyond advancing time. |
| FrameReceive (7) | Supply the local identity and the complete received frame. Observe claims before normal admission. Process each frame once. |
| Link reset (14) | Supply the current key and an empty payload. Disable use, clear progress and preserve the conflict rate limit. The host must retire stale cache entries and pending traffic on a link change. |

All four events require a valid IP, the configured MAC and the same interface and VLAN. Only Begin can change IP. Invalid events return 3. Timestamps never move backwards. A due timer compares elapsed time with the stored wait, without adding a deadline to a potentially large timestamp.

| Phase before a due poll | Transmission | Phase after | Next wait |
| --- | --- | --- | --- |
| 1, 2 | Probe (5), SPA zero, TPA candidate | 2, 3 | 1,000 + fresh J ms |
| 3 | Third probe (5) | 4 | 2,000 ms |
| 4 | First announcement (7), SPA and TPA candidate | 5 | 2,000 ms |
| 5 | Second announcement (7) | 6 | None |

Only phases 5 and 6 are usable. Transmit the first announcement before enabling the address. A poll in phase 6 is idle. Reset and restart after failed probe or announcement delivery. Keep the address disabled if progress is blocked. All waits are relative to the actual transition time. The caller must poll on time to meet the RFC timing ranges and process already-received conflicts before a simultaneous timer.

During phases 1–4 a claim with SPA equal to the candidate or a foreign broadcast probe for it causes action 4 and a return to idle (phase 0). Ignore reflected probes from the configured MAC. Once usable, a claim from a different MAC triggers a defensive announcement (9). A second claim less than 10,000 ms later causes loss (4). Exactly 10,000 ms permits defense again. This implements the choice in §2.4(b). On loss stop using the address and notify the configuring agent. Defense does not move the regular announcement timer.

The conflict count saturates at ten. From the tenth conflict, delay Begin until 60,000 ms after the most recent conflict, accepted Begin or first probe transmission. Recording the actual first probe prevents a shorter interval when the next candidate has less jitter or the previous poll ran late. Retain the detector across candidate changes. A new link generation needs host coordination for identity and rate limits.

Observation accepts structurally valid local or broadcast frames with the matching VLAN and source MAC, even if the ARP reply target would fail ordinary admission. It can report a conflict under either policy. Only ordinary nonzero traffic in phases 5 and 6 can reach the existing Ethernet learning path. The internal dispatch code 8 stays inside the core. A probe with SPA zero never updates the cache. An active address answers a valid foreign Probe under both policies with TPA zero and the probing MAC in THA. Nonzero senders require policy admission. A permitted Request can elicit an ACD reply even if capacity or TTL prevents learning. Direct cache operations keep their original behavior.

## Proxy ARP

The optional `proxy_step(s, vrf, rule, event)` implements a configurable subset of [RFC 1027 §2](https://www.rfc-editor.org/rfc/rfc1027.html#section-2). The historical subnet gateway also recommends rejecting requests across IP networks. Enforce that restriction in the adapter when using that profile. The core has no subnet masks. The synthetic proxy test deliberately authorizes a target in another documentation network to exercise an explicit administrative exception. A trusted adapter selects one exact permission and supplies a current forwarding decision. The default is disabled. Neither an ordinary cache hit nor a route by itself grants permission.

1. Use a state belonging to this VRF. Reject a regressing clock. Otherwise advance time, including on rejection. Require event 7, a valid local key, a valid Ethernet envelope and an ARP Request. Ignore request THA.
2. Reject a reflected local MAC, zero or invalid sender and target IPs, equal sender and target IPs, and either IP equal to the supplied local address. The strict allowlist and any static sender row must agree with the sender.
3. Require an enabled rule matching the VRF and the entire target key (ingress interface, VLAN and TPA). A unicast route must have prefix length 1–32 and a nonzero physical egress different from ingress. The route length never broadens the permission. The host excludes aliases, directed broadcasts, off-policy networks and any other non-forwardable destination.
4. Return action 6 with the ingress MAC as SHA, the requested IP as SPA and the requester's addresses as THA and TPA. Send the reply on ingress. Every denial returns action 3. The cache remains unchanged in both cases.

The adapter must serialize route withdrawal, link lifetime, ACD and local delivery. Evaluate conflicts first. A local response, defense or unusable local address precludes a proxy response. Keep local delivery and proxy transmission mutually exclusive. There is no route lookup or forwarding implementation in this library.

## Dynamic ARP Inspection

This optional Ethernet/IPv4 profile protects the local endpoint. Give each VRF, ingress interface generation and VLAN its own `State` and `Inspector`. The interface identifies the ingress port. The host must map the physical port correctly and supply one valid local key and MAC. Initialize the cache, leases, clock, version, window and usage empty or zero. Configure the port's trust flag and frame limit out of band. Keep the pair together and carry both results forward on every call.

### Lease updates

Only the [authorized publisher](SECURITY.md#inspection-authority) calls `publish(s, q, now, version, rows)`. Time and expiry are absolute monotonic milliseconds. The adapter converts the original DHCP lease deadline once. A delayed snapshot does not extend the lease. See [RFC 2131 §4.4](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.4).

Supply up to 256 rows in strictly increasing IPv4 order. Each row must belong to this link and contain a valid, nonlocal IP and unicast MAC, both different from the local addresses, with `now < until`. The size bound limits a linear validation or search to 256 rows. Expired rows can remain in storage until the next snapshot.

| Input on a configured port | Result |
| --- | --- |
| Regressing time | Reject without any change |
| Repeated or lower version | Reject, keep snapshot and cache, advance time |
| Higher version with a valid table | Install all rows, advance version, discard dynamic cache, return 0 |
| Higher version with an empty table | Revoke every lease, advance version, discard dynamic cache, return 0 |
| Higher version with any invalid row, duplicate, order error or excess size | Revoke every lease, consume that version, discard dynamic cache, return 3 |

All updates preserve static cache rows and the admission counter. Invalid publications are control operations. A rejected packet leaves cache rows unchanged. A valid renewal also requires relearning dynamic rows. Version zero is reserved for initialization. Before unsigned 64-bit version exhaustion, stop admission and create a fenced generation with a new authority stream.

### Inspected traffic

Use `inspect(s, q, event)` for the following operations. A regressing timestamp rejects without change. Otherwise time advances even on rejection. Require valid keys on the configured interface and VLAN.

- Event 7 must carry the configured local identity. Charge one admission before frame decoding. A window is `floor(now / 1000)`. Start a new counter on the first scoped receive in a new window. At the configured unsigned 16-bit limit return rejection without parsing. Zero disables receive. A burst straddling a boundary can consume two windows.
- Require an accepted Ethernet frame and reject a reflected local sender MAC. On an untrusted port require a positive version and an unexpired lease matching the sender's interface, VLAN, IPv4 and MAC. A trusted port skips this lease test only. The ordinary Ethernet receive policy still applies, including strict bindings and static conflicts.
- Event 1 starts with ordinary lookup. On an untrusted port, every hit, including a static one, also requires a live lease. A dynamic hit ends at the earlier of lease expiry and cache TTL. On a trusted port, DHCP deadlines have no effect on lookup. The ordinary cache TTL still applies to dynamic entries. Expired rows can remain in storage without providing a hit.
- Events 2 and 3 are privileged static administration. They do not grant DHCP authorization. Other event kinds reject. The local replay protocol uses record 15 to invoke the separate publisher API.

This profile does not automatically wrap the raw payload, proxy, resolver or conflict detector APIs. Never route inspected traffic or lease-dependent lookups through those other paths. The host owns a separate, explicitly ordered integration if it needs to combine features. The library does not implement a DHCP server, snooper or switching fabric.

## Linux sessions

[Open](linuxarp/port_linux.go) subscribes to [link and IPv4 notifications](https://man7.org/linux/man-pages/man7/rtnetlink.7.html) before checking the parent interface index, flags and MAC. The owner supplies an exclusive IPv4 address, VLAN, worker path, increasing generation and explicit millisecond timestamps. Only one owner may operate a port. The adapter polls one packet at a time.

| Event | Session transition |
| --- | --- |
| Bind (16) | A higher generation retires the previous cache and trusted rows. A valid, timely identity with an empty payload activates the new session. Invalid replacement consumes its generation and stays inactive. |
| Fence (17) | A matching generation clears all rows and deactivates the session, even with a late timestamp. The clock never goes backwards. |
| Lookup (1) | Require an active generation and matching interface and VLAN. Apply normal lookup at the supplied time. |
| Receive (7), request (8) | Require the same generation, exact local key and MAC. Apply `ethernet_step`. |
| Anything else | Reject without advancing the clock or changing the cache. |

The [AF_PACKET socket](https://man7.org/linux/man-pages/man7/packet.7.html) opens with protocol zero and starts reception on bind. The adapter considers host and broadcast traffic. It checks capture and ancillary lengths and restores one stripped 802.1Q tag from explicit TCI and TPID metadata. Linux veth can deliver ARP without Ethernet padding. After a complete Ethernet header and 28 ARP bytes arrive without truncation, the adapter supplies any missing zero padding up to 60 bytes. The core still requires 60. Receive and request send only a verified last action on the bound socket.

Each Go port starts from empty state with TTL 30,000 ms, capacity 64, strict mode off and no administrative or inspection operations. It replays at most 256 inputs including bind, plus a final fence. The batch worker reads to EOF, so each call costs work proportional to the retained history for this fixed capacity. The [independent oracle](oracle/session.go) checks each transition before the caller can observe a result. See [lifetime limits](SECURITY.md#linux-adapter) before use.

## Unified host runtime

[host.Open](host/runtime.go) binds a worker to one VRF, interface, VLAN and generation. A call stages an independent Go transition and a packet ownership change. The [verifier](host/stream.go) checks the worker report before committing either. [Host operation](HOST.md#unified-runtime) describes profile selection, timer scheduling and draining.

<a id="hop-nos-core-boundary"></a>

## Historical offline boundary

The [live receiver](LIVE.md) consumes an ordered feed of copies over local pipes. It compares a result only after the SDK validates its snapshot. Discontinuities invalidate the entire observation epoch. Linux supplies the stand reference.

The [v1.1.0 SDK](SDK.md) offers an incremental local session alongside batch comparison. Both use the same Rattler transitions, port layout and Go snapshot checks. The SDK starts a pinned child once, serializes each event and discards the session on a failed exchange. The host still owns every effect and recovery decision.

The [standalone adapter](CORE.md) implements the [accepted offline format](ROADMAP.md#offline-acceptance), version 1. The [worker](wire/src/main.rt) keeps separate cache, policy and resolver slots for each VRF, interface and VLAN tuple. [core_step](src/lib.rt#L1507) checks captured scope and lifetime before delegating to the existing payload, Ethernet or resolution transitions. When a control invalidates state, the worker applies [core_cancel](src/lib.rt#L1444) to every slot. A [separate Go model](oracle/core.go) verifies the complete report. An external reference checks actions and retirements independently.

The [LAN renewal replay](CORE.md#lan-renewal-trace) checks a source-derived path against the isolated Linux IPv4 stack. Multi-port and lifecycle cases use synthetic captures. No Core API or deployment has been verified.

## Planned Rattler NOS adapter

Rattler NOS is a potential consumer of the released API. Its evaluation follows the [separate consumer plan](ROADMAP.md#optional-consumer-evaluation). The following requirements apply to any such adapter.

- **Ownership.** The caller supplies a stable routing-instance identity, interface generation, ingress VLAN and local IPv4/MAC configuration. Keep a separate state per VRF. Reset scoped state before reusing an interface ID or moving it between VRFs.
- **Ordering.** Give each state a single writer. Serialize network events, control-plane configuration and timers. Treat interface deletion, trust changes and local address changes as control-plane events. Never derive administrative privileges from packet contents.
- **Forwarding.** The caller retains routing, next-hop selection, packet ownership and transmission. The adapter translates outputs to neighbor updates, sends and conflict notifications. Before enabling resolution, agree on the slot budget, timer delivery and cancellation of buffers when a generation ends.
- **Recovery.** Start with empty dynamic state after restart. Reapply a validated configuration snapshot. Reject stale results from a superseded interface generation or configuration revision.
- **Acceptance.** Compare replayed traces first. Shadow mode must suppress transmissions and neighbor writes. Change the active owner only after compatibility and rollback tests. Keep the existing owner available for rollback.

These precautions apply to optional consumers. The [roadmap](ROADMAP.md) defines independent release criteria.
