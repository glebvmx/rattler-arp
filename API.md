# Stable Ethernet/IPv4 API

[Profile and conformance](CONFORMANCE.md) · [Implementation](src/lib.rt#L1558) · [Proofs](PROOFS.md) · [Trust boundary](SECURITY.md)

Use `@rattler_arp//:arp` (crate `arp`) as a deterministic library. Version 1 fixes the Rattler signatures below, the named fields of their public records, the numeric event and action meanings, and the packet and time rules on this page. Changing those contracts incompatibly requires a new major version. This is a source contract for the [pinned Rattler toolchain](PROOFS.md#reproduce-the-checks). It makes no promise about a native ABI or a serialized memory layout.

```rust
pub fn ipv4_step(s: State, e: &Event) -> (State, Action)
pub fn lookup(s: &State, k: Key, now: u64) -> Option<u64>
pub fn decode(b: &[u8]) -> Option<Packet>
pub fn encode(p: Packet) -> Option<[u8; 28]>
pub fn frame_payload(b: &[u8], local: u64, vlan: u16) -> Vec<u8>
pub fn encode_frame(p: Packet, vlan: u16) -> Option<Vec<u8>>
```

## Ownership and initialization

Give each VRF a separate state. Serialize a single writer. Start with `now = 0`, a configured TTL in milliseconds, a capacity, a strict flag, an empty cache and an immutable trusted table. Use the new state from **every** call, even on rejection. The host must fence the old writer and discard stale inputs, state and queued sends before reusing a link identity or replacing configuration. An interface number can recur after deletion.

| Record | Fields | Meaning |
| --- | --- | --- |
| [Key](src/lib.rt#L94) | `iface: u32, vlan: u16, ip: u32` | Interface > 0, VID 0–4094 or 65535 for untagged, IPv4 in network significance order |
| [Entry](src/lib.rt#L112) | `key: Key, mac: u64, at: u64, fixed: bool` | Binding with its installation time. Fixed rows do not expire. |
| [State](src/lib.rt#L132) | `now: u64, ttl: u64, capacity: u32, strict: bool, cache: Vec<Entry>, trusted: Vec<Entry>` | Per-instance clock, configuration and owned tables |
| [Event](src/lib.rt#L156) | `kind: u8, now: u64, key: Key, mac: u64, payload: Vec<u8>` | Host-created command with explicit monotonic time |
| [Action](src/lib.rt#L178) | `kind: u8, mac: u64, packet: Option<Packet>` | One decision. The adapter owns its effects. |
| [Packet](src/lib.rt#L13) | `op: u8, sha: u64, spa: u32, tha: u64, tpa: u32` | ARP opcode and sender and target addresses |

Validate configuration before constructing the records. Reject duplicate trusted keys. Use valid keys and individual nonzero 48-bit MACs, with `at = 0` and `fixed = true` for trusted entries. For example 192.0.2.1 is `0xc0000201` and 02:00:00:00:00:01 is `0x020000000001`. The IPv4 filter accepts integers from 1 through `0xdfffffff`. Apply local subnet, broadcast, source and address-ownership rules separately. A trusted row authorizes a pair. It does not populate the cache or authenticate a sender.

## Canonical events

All fields are explicit. Empty means a zero-length vector. Supply a valid key except for Tick. Local and binding MACs must be individual nonzero 48-bit addresses. Only the adapter chooses a kind. A network peer can supply only bytes of event 7.

| Kind | Event | Key | MAC | Payload |
| ---: | --- | --- | --- | --- |
| 0 | Tick | All fields zero | 0 | Empty |
| 1 | Lookup | Neighbor | 0 | Empty |
| 2 | Install or replace static | Neighbor | Binding | Empty |
| 3 | Remove static | Neighbor | 0 | Empty |
| 7 | Receive | Local endpoint | Local | Entire Ethernet II frame, no FCS |
| 8 | Construct request | Local endpoint | Local | Four target IPv4 octets, big-endian |
| 9 | Construct announcement | Local endpoint | Local | Empty |

[Envelope validation](src/lib.rt#L1541) checks the fields above and the receive length before advancing the clock. An invalid envelope returns 3 with **all** state unchanged. This includes raw payload commands 4–6, all extension commands, nonzero unused fields and invalid link identities. A regressing time also returns 3 without advancing time. Equal timestamps are allowed.

After admission, the clock advances to the supplied time even if frame decoding, target validation, cache admission or policy fails. Neither rejection nor conflict changes cache bytes. Tick sweeps all expired dynamic entries within this state. A lookup never refreshes a row. The read-only `lookup` function takes explicit time and returns `None` on a stale time, invalid key, expired row, miss or policy denial.

## Actions

| Kind | Meaning | Host responsibility |
| ---: | --- | --- |
| 0 | Applied or no output | Retain state |
| 1 | Hit | Use `mac` in this scope at this time |
| 2 | Miss | Resolve through the rate-limited path if needed |
| 3 | Rejected | Discard the input |
| 4 | Local IP claim or static neighbor mismatch | Inspect the sender IP. Apply address defense only to a local claim. |
| 5 | Request | Encode and transmit only if authorized |
| 6 | Reply | Encode for the ingress link |
| 7 | Announcement | Encode a gratuitous request |

Only a hit carries a MAC in the action. Only 5–7 carry a packet. Call `encode_frame` with the event VLAN and check the option before sending. The packet constructors do not enforce a request budget. For unresolved traffic use [one persistent resolver slot](DESIGN.md#next-hop-resolution) per neighbor or an equivalent host limiter. Deliver each incoming frame to exactly one receive path. In particular, do not bypass inspection or a tentative address detector by also calling `ipv4_step`.

### Frame and cache boundaries

The payload codec requires exactly 28 bytes. It checks the header and representable widths independently of learning policy. `frame_payload` returns 28 bytes on success and an empty vector on failure. Ingress requires 60–1514 bytes untagged or 60–1518 bytes with one 0x8100 tag, including padding. Restore stripped tags using trusted metadata. Validate FCS outside the library. See [frame validation](DESIGN.md#ethernet-ii-adapter) for link and address checks. Egress is 60 bytes with zero padding and no FCS.

Dynamic entries are live at age strictly below TTL. TTL zero disables dynamic installation. Capacity zero prevents new entries. At capacity an insertion may reclaim expired dynamic entries on the same link. It never evicts a live neighbor to make room. Strict mode checks the exact scoped IP/MAC pair on learning, static installation and hits. A foreign target can refresh only an existing live sender. A matching static row keeps its original metadata. The host explicitly removes or replaces static rows.

## Migration and replay

The lower-level `step` and `ethernet_step` retain their existing behavior. Migrate frame callers to `ipv4_step` by clearing unused fields, setting the all-zero Tick key and routing payload-only operations to the codec. In the [existing Ethernet sample](simulator/sample-ethernet.json) event 3 supplies a stray byte with an announcement. V1 rejects it. The next lookup still hits and the last lookup misses.

```sh
export ARP_WORKER="$PWD/bazel-bin/wire/worker"
go run ./cmd/arp-sim -ipv4 -trace simulator/sample-ethernet.json
```

The diagnostic command counts matching worker and oracle actions in code order, including expected rejections. A successful comparison of this sample yields `[1 1 1 1 0 1 1 0]`. The Go [oracle](oracle/ipv4.go), [simulator](simulator/ipv4.go), worker protocol, optional extensions and OS adapters have separate test coverage. They are outside the stable Rattler interface. The simulator uses trusted replay files and makes no authorization decisions for a live host.

## Optional endpoint and profile admission

Since v1.3.2, `acd_step` and `endpoint_step` share one transition. The v1.3.1 opt-in behavior now applies to the original ACD entry point. Review strict Probe exposure before upgrading. Keep the same state, link identity, [detector lifecycle](DESIGN.md#address-conflict-detection), events 7/11/12/14 and timer rules. Both `encode_frame` and `encode_endpoint` use Ethernet broadcast for Link-Local SPA while retaining ARP THA. The receive path also accepts a broadcast Link-Local Reply addressed to the local hardware address. The host remains responsible for address selection and routing limits.

An active endpoint answers a well-formed foreign broadcast Probe for its address without learning 0.0.0.0, including under strict learning. It can answer a permitted Request when TTL or capacity prevents installation. A reply does not guarantee a cache hit. Sender authorization, fixed bindings and conflicts still govern nonzero senders. Keep inspection policy separate and enforce ingress limits before using this profile.

For the variable-width codec, call `profile_admissible(f)` before encoding or decoding when selecting the EtherType profile. This guard adds hardware 65535 and protocol numbers below 0x0600 to structural exclusions. It cannot determine whether the operator has permission to use experimental or unassigned identifiers. Validate the actual assignment and medium at configuration time. The structural profile codec retains its behavior. [Differences and tests](CONFORMANCE.md#changes-since-v131) · [Host package](HOST.md)
