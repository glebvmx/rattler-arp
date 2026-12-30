# Ethernet/IPv4 profile and evidence

[Public API](API.md) · [Design](DESIGN.md) · [Proofs and executable results](PROOFS.md) · [Independent review](VERIFICATION.md)

Version 1 stabilizes a deterministic Ethernet/IPv4 library. It requires a host that owns the interfaces, configuration, timer service, address lifecycle and packet queues. The table separates the stable profile, optional features and host requirements. Each proof ID references the narrower [checked obligation](PROOFS.md#obligations). A test or an RFC citation does not extend that obligation.

## Requirement matrix

| Source and requirement | Implementation and limits | Evidence |
| --- | --- | --- |
| [RFC 826, packet format](https://www.rfc-editor.org/rfc/rfc826.html) | ARP hardware type 1 (Ethernet), IPv4 type 0x0800, lengths 6 and 4, opcodes 1 and 2, network order. The 28-byte codec preserves all address bits. Malformed headers and lengths fail. | P01–P02, [codec vectors and mutations](simulator/codec_test.go) |
| [RFC 826, general address widths](https://www.rfc-editor.org/rfc/rfc826.html) | Optional profile codec requires explicit hardware and protocol identifiers and widths. It copies opaque addresses. Other pairs have no cache or routing semantics here. | P25–P27, [profile peers](simulator/profile_test.go) |
| [RFC 826, packet generation](https://www.rfc-editor.org/rfc/rfc826.html) | Host selects the next hop and outgoing link. Request broadcasts the local identity and target IPv4 with zero target hardware address. Received Ethernet bytes use a separate event. | P10–P14, P53–P55, [peer vectors](simulator/ipv4_peers_test.go) |
| [RFC 826, sender merge](https://www.rfc-editor.org/rfc/rfc826.html) | A known live dynamic sender can refresh even for a foreign target. A new sender needs a local target. This profile adds opcode, address, link, capacity, static and policy checks before writing. | P04–P09, [Ethernet policy tests](simulator/ethernet_test.go) |
| [RFC 826, response](https://www.rfc-editor.org/rfc/rfc826.html) | A canonical envelope alone cannot trigger a reply. A request for the local IP must pass frame, address, conflict, policy and cache checks. A matching static binding suffices. Failed installation, including capacity exhaustion, suppresses the response. The host sends the reply to the sender on the ingress link. A reply never elicits another reply. | P10–P14, [Linux capture](linuxarp/core_linux_test.go) and [v1 replay](simulator/ipv4_peers_test.go#L163) |
| [RFC 1122 §2.3.2.1, stale data](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.3.2.1) | Configurable TTL, immediate expiry at lookup, explicit sweep. Static entries require administrative removal. | P08, [deadline traces](simulator/ipv4_peers_test.go) |
| [RFC 1122 §2.3.2.1, request limiting](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.3.2.1) | Use the optional resolver or enforce equivalent limits in the host. The resolver spaces attempts by at least one second per persistent slot. Direct event 8 only constructs a packet. | P15–P18, [loss and retry](simulator/resolver_peers_test.go) |
| [RFC 1122 §2.3.2.2, pending traffic](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.3.2.2) | The resolver tracks the newest ticket. The host retains the packet, polls after learning, handles both retirement IDs and delivers or discards the buffer. | P15–P18, [differential replay](simulator/resolver_test.go) |
| [RFC 5227 §§2.1–2.3, probing and announcing](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1) | Optional detector consumes explicit jitter and polls. It waits after three probes and proposes two announcements. The host supplies randomness, timely execution and successful transmission before address use. The ordinary learner rejects zero SPA. | P19–P24, [timing and conflicts](simulator/acd_peers_test.go) |
| [RFC 5227 §§2.4–2.5, ongoing conflicts](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.4) | The detector can defend once and relinquish on another conflict inside ten seconds. The host disables the address and informs its owner. Strict policy suppresses answers to zero-SPA probes. | P19–P24, [detector tests](oracle/acd_test.go) |
| [RFC 1027 §2, proxy policy](https://www.rfc-editor.org/rfc/rfc1027.html#section-2) | Optional proxy requires a specific rule and eligible egress. The host verifies the physical topology, masks, broadcasts and network restrictions. No route discovery or packet forwarding is provided. | P28–P29, [proxy exchanges](simulator/proxy_test.go) |

## Link and integration limits

| Profile | Supported | Outside the claim |
| --- | --- | --- |
| Stable link | Ethernet II, EtherType 0x0806, untagged or a single 0x8100 tag. VID 0 retains a priority tag. PCP and DEI are ignored on input and zero on output. | Stacked and service tags, LLC/SNAP, FCS handling, jumbo frames and NIC offload behavior |
| Policy | Per-link strict pairs, static and dynamic rows. Optional inspection uses versioned leases, trust classification and an admission budget. | Sender authentication, DHCP snooping acquisition or identification of the true physical sender |
| Linux | A bounded AF_PACKET and Netlink test adapter. The [Linux exchanges](linuxarp/peers_linux_test.go) exercise untagged and VLAN 100 traffic, wrong tagging, address changes and index reuse. | Persistent OS service, kernel neighbor replacement, real switches and physical interfaces |
| HOP NOS Core | [Accepted offline comparison](ROADMAP.md#offline-acceptance) of proposals against references. Linux supplied the two reference frames in the [LAN reconstruction](CORE.md#lan-renewal-trace). | Live integration, compatibility certification, write ownership, deployment or failover in HOP |

## Resource limits

| Boundary | Limits and costs |
| --- | --- |
| Stable API | A payload is 28 bytes. Receive lengths are 60–1514 or 60–1518 bytes without FCS. Output frames are 60 bytes. The caller bounds allocation before passing a vector. One event returns one action. |
| State | The host sets a 32-bit row capacity and supplies the trusted vector. Use at most 4,096 rows per table for the replay-tested profile. Raw vector lookup and replacement can scan a whole table. Time and TTL are unsigned 64-bit milliseconds. Fence and reinitialize before clock wrap. |
| Optional index | 16 ordered buckets, maximum 4,096 entries in each table. Rows also exist in the canonical representation. Adversarial collisions can still require a full scan. See [measurements](benchmark/scale/scale.md) for a particular machine and workload. |
| Optional state machines | One persistent resolver slot per neighbor, three attempts per cycle, one pending ticket. Retain a detector per link and local MAC across candidates and while active. An inspector accepts at most 256 lease rows. |
| Go replay | Up to 100,000 events, 65,535 bytes per event and 16 MiB aggregate payload. The JSON reader limits the whole document to 16 MiB. The batch worker limits its binary input to 20 MiB. The Go runner has a 60-second process deadline. Cache reports scale with rows times events. |
| Linux and shadow tools | The Linux test session uses 64 cache slots, a 30-second TTL and a 256-event history budget including bind, plus a final fence. The [shadow contract](CORE.md#capture-format-version-1) permits 32 ports, 16 peers per port, 64 cache and 64 trusted rows per port, 4,096 events and 2,048 data bytes per event. |

Bounds on logical items do not certify stack, heap, resident memory, throughput or deadlines. Restrict input, output and lifetime at the integration boundary. Read the [threat model](SECURITY.md) before using a real interface.
