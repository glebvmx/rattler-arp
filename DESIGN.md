# v0.2.0 design

[Overview](README.md) · [Verification](PROOFS.md) · [Security](SECURITY.md) · [Roadmap](ROADMAP.md)

The [library](src/lib.rt) implements the [AnTT model](specs/Lib.antt) as a deterministic transition over explicit state. The interface is experimental.

## Data flow

```text
adapter     ->  event + monotonic time  ->  Rattler step  ->  next state + actions
                   |                              |
                   +----> independent Go oracle --+----> compare after every event
```

| Operation | Input | Result |
| --- | --- | --- |
| `encode` | Typed packet | 28 bytes or a structural error |
| `decode` | Byte slice | Typed packet or a structural error |
| `lookup` | State, key, time | Live MAC or miss |
| `step` | State and event | Next state and one action |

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

Gratuitous messages use ordinary opcodes with equal nonzero SPA and TPA. Generate announcements as requests with a zero THA. Accept either opcode for a refresh subject to policy. The adapter decides how to address the Ethernet frame. Full conflict detection and defense are deferred to [RFC 5227 work](ROADMAP.md).

The decoder preserves all address octets. Learning imposes additional checks. Require nonzero individual sender and local MACs, and nonzero IPv4 sender and target values below 224.0.0.0. This initial address filter does not establish subnet ownership or routability. A zero-SPA probe can decode, but cannot populate the cache in v0.2.0.

## Ethernet II adapter

The host strips preamble, SFD and FCS before supplying bytes. It validates the FCS and handles checksum generation on transmit. The adapter never infers FCS presence from length. Captures without required padding are rejected. Restore hardware-stripped VLAN headers before using this API. The trusted host supplies the interface and the expected VLAN independently of the packet.

| Ingress profile | Bytes without FCS | Required header | ARP byte range |
| --- | --- | --- | --- |
| Untagged | 60–1514 | EtherType 0x0806 and expected VLAN 65535 | [14, 42) |
| Single tag | 60–1518 | TPID 0x8100, VID 0–4094 equal to expected VLAN, inner type 0x0806 | [18, 46) |

Ingress ignores PCP and DEI. VID 0 is a priority tag. Reserved VID 4095, service tags and stacked tags fail. Padding after the 28-byte message is opaque. Source MAC must be a nonzero individual address equal to ARP SHA. A destination must be local or broadcast. For a unicast reply require the local MAC in THA. For a broadcast reply require equal SPA and TPA. The payload rules still apply, including rejection of a zero sender IP for learning.

Use `ethernet_step` with the local key and MAC for these events.

| Kind | Event | Data | Core event |
| --- | --- | --- | --- |
| 7 | FrameReceive | Complete frame | Receive with extracted payload or the empty rejection sentinel |
| 8 | FrameRequest | Four network-order target IP octets | Request |
| 9 | FrameAnnounce | Ignored | Announce |

The adapter preserves time, key and MAC. Rejected frames go through the same clock and rejection rules as invalid ARP payloads. Pass any returned packet to `encode_frame` with the same configured VLAN. It broadcasts requests, unicasts replies to THA and generates a 60-byte buffer with zero PCP, DEI and padding. It never echoes untrusted trailing bytes. The worker returns the encoded frame for events 7–9. Existing payload events retain their original wire format.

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

Time is monotonic in milliseconds. A regressing event leaves state unchanged. Otherwise the event advances the clock, including on rejection. A rejected packet cannot change cache contents, timestamps or ordering. A dynamic entry is usable when `learned_at <= now` and `now - learned_at < TTL`. Check the first condition before subtraction. TTL zero disables dynamic learning. Static bindings do not expire.

### Receive decision

1. Reject malformed messages and invalid address inputs. Ignore an echo of the local binding. Report a foreign MAC claiming the local IP as a conflict without learning it.
2. In strict mode require an exact sender IP/MAC binding for this interface and VLAN. Reject absent and mismatched pairs. Apply the same constraint to configured static entries and lookup results.
3. For a foreign target, permit refresh only of an existing live sender entry. A message addressed to a local IP can create an entry. A differing static binding produces a conflict. A matching one retains its original metadata.
4. Replace dynamic entries by key. On insertion at capacity, reclaim expired dynamic entries only in the same interface/VLAN. Commit reclamation only if the new entry fits. Otherwise reject the write and leave the cache unchanged.
5. For an accepted request to a local IP, return a reply with the local address as sender and the request sender as target. Other accepted receives do not generate replies.

### Example acceptance trace

Assume TTL 30 ms and a trusted sender on interface 1, VLAN 10. At time 100 a valid local-target request creates a binding. At 110 a different MAC claiming that IP is rejected. Lookup on VLAN 20 misses. The VLAN 10 binding still hits at 129 and misses at 130 without a Tick. This trace exercises policy, isolation and the exact deadline.

## HOP NOS Core boundary

This is a proposed integration contract. No Core API or deployment has been verified.

- **Ownership.** Core should supply a stable routing-instance identity, interface generation, ingress VLAN and local IPv4/MAC configuration. Keep a separate state per VRF. Reset scoped state before reusing an interface ID or moving it between VRFs.
- **Ordering.** Give each state a single writer. Serialize network events, control-plane configuration and timers. Treat interface deletion, trust changes and local address changes as control-plane events. Never derive administrative privileges from packet contents.
- **Forwarding.** Core retains routing, next-hop selection, packet ownership and transmission. The adapter translates outputs to neighbor updates, sends and conflict notifications. A miss is explicit. Pending-packet ownership and retries must be agreed before active resolution.
- **Recovery.** Start with empty dynamic state after restart. Reapply a validated configuration snapshot. Reject stale results from a superseded interface generation or configuration revision.
- **Acceptance.** Compare replayed traces first. Shadow mode must suppress transmissions and neighbor writes. Change the active owner only after compatibility and rollback tests. Keep the existing owner available for rollback.

The [roadmap](ROADMAP.md) tracks these integration gates separately from the payload release.
