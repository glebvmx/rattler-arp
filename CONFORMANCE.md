# Ethernet/IPv4 profile and evidence

[Public API](API.md) · [Design](DESIGN.md) · [Proofs and executable results](PROOFS.md) · [Independent review](VERIFICATION.md)

Version 1 stabilizes a deterministic Ethernet/IPv4 library. It requires a host that owns the interfaces, configuration, timer service, address lifecycle and packet queues. The table separates the stable profile, optional features and host requirements. Each proof ID references the narrower [checked obligation](PROOFS.md#obligations). A test or an RFC citation does not extend that obligation.

## Requirement matrix

[Source inventory and errata](STANDARDS.md) · [Library](src/lib.rt) · [AnTT claims](PROOFS.md#obligations) · [Replay tests](simulator) · [Linux fixture](linuxarp/differential_linux_test.go)

Read each verdict within its named profile. PASS means executable evidence for that bounded requirement. PARTIAL needs additional host behavior. FAIL records an observed legacy deviation. NOT_APPLICABLE gives an exclusion and UNVERIFIED lacks source evidence. The proof column points to a related, often narrower invariant. A dash means no corresponding theorem, implementation or test. DHCP rows cover only fixed Linux server reply fixtures. ARP, ETH and IP denote the IANA ARP, IEEE number and special IPv4 tables respectively.

| ID | source_review | Requirement and scope | implementation | proof | test | Status |
| --- | --- | --- | --- | --- | --- | --- |
| W01 | [RFC 826 Packet format](https://www.rfc-editor.org/rfc/rfc826.html) | Read hardware 1 and IPv4 0x0800 in network order. | header | P02 | TestCodecDifferential | PASS |
| W02 | [RFC 826 Packet format](https://www.rfc-editor.org/rfc/rfc826.html) | Require widths 6 and 4 and 28 bytes for the payload codec. | decode | P02 | TestCodecDifferential | PASS |
| W03 | [RFC 826 Packet format](https://www.rfc-editor.org/rfc/rfc826.html) | Round-trip all four address fields for Request and Reply. | encode | P01 | TestCodecDifferential | PASS |
| W04 | [RFC 826 Packet reception](https://www.rfc-editor.org/rfc/rfc826.html) | Reject unsupported operations before cache admission. | operation | P06 | TestEthernetRejected | PASS |
| W05 | [RFC 826 Packet generation](https://www.rfc-editor.org/rfc/rfc826.html) | Emit a broadcast Request with zero THA for a host-selected target. | request | P13 | TestIPv4Peers | PASS |
| W06 | [RFC 826 Packet reception](https://www.rfc-editor.org/rfc/rfc826.html) | Refresh a live permitted sender even for a foreign target. | receive | P05 | TestEthernetPolicy | PASS |
| W07 | [RFC 826 Packet reception](https://www.rfc-editor.org/rfc/rfc826.html) | Do not create a new mapping on a foreign target. | receive | P06 | TestEthernetPolicy | PASS |
| W08 | [RFC 826 Packet reception](https://www.rfc-editor.org/rfc/rfc826.html) | Swap identities on an accepted local Request and reply on the same link. | answer | P14 | TestEthernetSample | PASS |
| W09 | [RFC 826 Packet reception](https://www.rfc-editor.org/rfc/rfc826.html) | A Reply must never elicit another Reply. | answer | P14 | TestEthernetPolicy | PASS |
| W10 | [RFC 826 Packet reception](https://www.rfc-editor.org/rfc/rfc826.html) | Endpoint can answer an eligible Request without allocating a row. | endpoint_reply | P57 | TestEndpoint | PASS |
| W11 | [RFC 826 Packet reception](https://www.rfc-editor.org/rfc/rfc826.html) | Legacy detector suppresses a valid reply on failed cache installation. | install | P06 | TestLegacyEndpointLimits | FAIL |
| W12 | [RFC 826 Packet format](https://www.rfc-editor.org/rfc/rfc826.html) | Profile codec checks configured widths and exact variable length. | decode_profile | P26 | TestProfileDifferential | PASS |
| W13 | [RFC 5494 3](https://www.rfc-editor.org/rfc/rfc5494.html#section-3) | Admission excludes reserved hardware 0 and 65535. Experimental numbers require host opt-in. | profile_admissible | P56 | TestProfileAdmission | PASS |
| W14 | [RFC 9542 EtherTypes](https://www.rfc-editor.org/rfc/rfc9542.html) | Optional EtherType policy sets a 0x0600 floor. Host checks assignments. | profile_admissible | P56 | TestProfileAdmission | PASS |
| W15 | [ARP](https://www.iana.org/assignments/arp-parameters/) | Ethernet hardware 1 and operations 1 and 2 only in the stable path. | decode | P01 | TestCodecDifferential | PASS |
| W16 | [ETH](https://www.iana.org/assignments/ieee-802-numbers/) | Check the 0x0806 demultiplexer. IANA marks this list unverified. | encapsulation | P11 | TestEthernetRejected | PASS |
| L01 | [RFC 894 Frame format](https://www.rfc-editor.org/rfc/rfc894.html) | Use Ethernet II and pad short output to 60 bytes excluding FCS. | encode_frame | P13 | TestEthernetBounds | PASS |
| L02 | [RFC 1042 LLC](https://www.rfc-editor.org/rfc/rfc1042.html) | LLC/SNAP is outside Ethernet II. | - | - | - | NOT_APPLICABLE |
| L03 | [802.3](https://github.com/glebvmx/network-specs/blob/f6e99fe8e9e08a558b3f3fe3c9501f1ebd4ba1d2/ieee/802.3.md) | Lengths 60–1514 excluding FCS are tested. Full MAC clauses unavailable. | frame_payload | P10 | TestEthernetBounds | UNVERIFIED |
| L04 | [802.1Q](https://github.com/glebvmx/network-specs/blob/f6e99fe8e9e08a558b3f3fe3c9501f1ebd4ba1d2/ieee/802.1Q.md) | Single C-tag, 60–1518 bytes, VID 0–4094. Full bridge clauses unavailable. | encapsulation | P11 | TestEthernetBounds | UNVERIFIED |
| L05 | [802.1AX](https://github.com/glebvmx/network-specs/blob/f6e99fe8e9e08a558b3f3fe3c9501f1ebd4ba1d2/ieee/802.1AX.md) | Aggregation is owned by the host. | - | - | - | NOT_APPLICABLE |
| H01 | [RFC 1122 2.3.2.1](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.3.2.1) | Expire dynamic mappings at configurable TTL. Administrative mappings persist. | live | P08 | TestIPv4Peers | PASS |
| H02 | [RFC 1122 2.3.2.1](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.3.2.1) | Space retransmissions by at least one second per persistent resolver slot. | service | P18 | TestResolverPeers | PASS |
| H03 | [RFC 1122 2.3.2.2](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.3.2.2) | Retain the newest ticket. Host must queue the actual packet. | admit | P16 | TestResolverPeers | PARTIAL |
| H04 | [RFC 1122 2.4](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.4) | Return results to the caller. Host supplies packet queue and link indications. | ipv4_step | P55 | TestIPv4Transcript | PARTIAL |
| H05 | [RFC 1812 3.3.2](https://www.rfc-editor.org/rfc/rfc1812.html#section-3.3.2) | Wait for retry exhaustion on a miss unless the clock has reached its terminal value (2^64 − 1). | service | P15 | TestRouterResolution | PASS |
| H06 | [RFC 1812 3.3.2](https://www.rfc-editor.org/rfc/rfc1812.html#section-3.3.2) | Reject multicast and broadcast sender MACs in ARP replies. | valid_mac | P12 | TestRouterResolution | PASS |
| H07 | [RFC 1812 3.3.2](https://www.rfc-editor.org/rfc/rfc1812.html#section-3.3.2) | The host owns ICMP and forwarding decisions after timeout. | service | P16 | TestResolverPeers | PARTIAL |
| A01 | [RFC 5227 2.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1) | Wait before probing. The host must supply uniform jitter and schedule polls. | acd_timer | P20 | TestACDPeers | PARTIAL |
| A02 | [RFC 5227 2.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1) | Broadcast three Requests with zero SPA before activation. | acd_request | P19 | TestACDPeers | PASS |
| A03 | [RFC 5227 2.1.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1.1) | Abort on a competing Probe during probing. | acd_observe | P21 | TestACDPeers | PASS |
| A04 | [RFC 5227 2.1.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1.1) | Detect another claim even if it targets another address. | acd_observe | P21 | TestACDPeers | PASS |
| A05 | [RFC 5227 2.1.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1.1) | Rate limit reattempts after ten conflicts to one per minute. | acd_start | P24 | TestACDPeers | PASS |
| A06 | [RFC 5227 2.1.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1.1) | Notify the configuring agent on conflict. Address replacement is external. | acd_conflict | P22 | TestACDPeers | PARTIAL |
| A07 | [RFC 5227 2.3](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.3) | Propose two Announcements at the required intervals on timely polls. | acd_timer | P20 | TestACDPeers | PASS |
| A08 | [RFC 5227 2.4](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.4) | Defend once, then relinquish on a second conflict within ten seconds. | acd_conflict | P22 | TestACDPeers | PASS |
| A09 | [RFC 5227 2.5](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.5) | Endpoint answers a valid foreign Probe for an active address even with strict learning. | endpoint_step | P58 | TestEndpoint | PASS |
| A10 | [RFC 5227 2.5](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.5) | Legacy strict detector suppresses the response to that Probe. | acd_observe | P21 | TestACDPeers | FAIL |
| A11 | [RFC 5227 2.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1) | Do not learn a zero sender from a Probe. | endpoint_step | P21 | TestEndpoint | PASS |
| A12 | [RFC 3927 2.5](https://www.rfc-editor.org/rfc/rfc3927.html#section-2.5) | Broadcast endpoint output for 169.254/16 SPA while preserving ARP THA. | encode_endpoint | P58 | TestEndpointBoundaries | PASS |
| A13 | [RFC 3927 2.5](https://www.rfc-editor.org/rfc/rfc3927.html#section-2.5) | Receive broadcast Link-Local Reply for the local THA. | endpoint_payload | - | TestEndpoint | PASS |
| A14 | [RFC 3927 2.1](https://www.rfc-editor.org/rfc/rfc3927.html#section-2.1) | The host selects usable candidates and enforces link-only forwarding. | valid_ip | - | TestEndpointBoundaries | PARTIAL |
| A15 | [RFC 3927 2.5](https://www.rfc-editor.org/rfc/rfc3927.html#section-2.5) | Legacy encoder unicasts replies with Link-Local SPA. | encode_frame | P13 | TestLegacyEndpointLimits | FAIL |
| P01 | [RFC 1027 2](https://www.rfc-editor.org/rfc/rfc1027.html#section-2) | Require exact enabled rule, distinct egress and a unicast target assertion. | proxy_answer | P28 | TestProxyPeers | PASS |
| P02 | [RFC 1027 2](https://www.rfc-editor.org/rfc/rfc1027.html#section-2) | Host validates actual route, mask, physical link and broadcast exclusions. | proxy_step | P29 | TestProxyDifferential | PARTIAL |
| P03 | [RFC 925 Multi-LAN](https://www.rfc-editor.org/rfc/rfc925.html) | No multi-LAN discovery or ARP propagation. | - | - | - | NOT_APPLICABLE |
| P04 | [RFC 1029 Multi-LAN](https://www.rfc-editor.org/rfc/rfc1029.html) | No redundant gateway election or fault recovery protocol. | - | - | - | NOT_APPLICABLE |
| P05 | [RFC 3069 VLAN aggregation](https://www.rfc-editor.org/rfc/rfc3069.html) | No super-VLAN or sub-VLAN forwarding. | - | - | - | NOT_APPLICABLE |
| D01 | [RFC 1542 3.1.1](https://www.rfc-editor.org/rfc/rfc1542.html#section-3.1.1) | Exercise early delivery directly to chaddr before IP configuration in a fixture. | earlyDelivery | - | TestLinuxCore | PASS |
| D02 | [RFC 2131 4.1](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.1) | With giaddr and ciaddr zero and flag clear, deliver OFFER to yiaddr and chaddr. | earlyDelivery | - | TestLinuxCore | PASS |
| D03 | [RFC 2131 4.1](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.1) | With broadcast flag set, deliver OFFER to limited and Ethernet broadcasts. | sendDHCP | - | TestLinuxCore | PASS |
| D04 | [RFC 2131 4.1](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.1) | Unicast ACK to ciaddr, resolving only a cold neighbor. | expectDelivery | - | TestLinuxCore | PASS |
| D05 | [RFC 2131 4.3](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.3) | Use BOOTREPLY, address fields and transaction identifiers for fixed server replies. | dhcpReply | - | TestLinuxCore | PASS |
| D06 | [RFC 2132 9.6](https://www.rfc-editor.org/rfc/rfc2132.html#section-9.6) | Use message type 53 for OFFER and ACK, plus lease, server, mask and end. | dhcpReply | - | TestLinuxCore | PASS |
| D07 | [RFC 2131 4.4.1](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.4.1) | Client address check, DECLINE and lease lifecycle are host responsibilities. | acd_step | P19 | TestACDPeers | PARTIAL |
| S01 | [RFC 6890 2.2](https://www.rfc-editor.org/rfc/rfc6890.html#section-2.2) | Address predicate excludes zero and values at or above 224.0.0.0. Host filters prefixes. | valid_ip | - | TestIPv4Boundaries | PARTIAL |
| S02 | [RFC 8190 2](https://www.rfc-editor.org/rfc/rfc8190.html#section-2) | Special-use flags require route and scope context outside the codec. | valid_ip | - | TestIPv4Boundaries | PARTIAL |
| S03 | [IP](https://www.iana.org/assignments/iana-ipv4-special-registry/) | Host enforces special ranges, directed broadcasts and non-forwardable addresses. | valid_ip | - | TestIPv4Boundaries | PARTIAL |
| X01 | [RFC 903 RARP](https://www.rfc-editor.org/rfc/rfc903.html) | No reverse lookup or RARP EtherType. | - | - | - | NOT_APPLICABLE |
| X02 | [RFC 2390 InARP](https://www.rfc-editor.org/rfc/rfc2390.html) | No inverse lookup session. | - | - | - | NOT_APPLICABLE |
| X03 | [RFC 1433 Directed ARP](https://www.rfc-editor.org/rfc/rfc1433.html) | No directed extension. | - | - | - | NOT_APPLICABLE |
| X04 | [RFC 1868 UNARP](https://www.rfc-editor.org/rfc/rfc1868.html) | No remote withdrawal operation. | - | - | - | NOT_APPLICABLE |
| X05 | [RFC 6820 Scaling](https://www.rfc-editor.org/rfc/rfc6820.html) | Background problem statement. No data center control plane. | - | - | - | NOT_APPLICABLE |
| X06 | [RFC 7342 Scaling](https://www.rfc-editor.org/rfc/rfc7342.html) | Operational survey. No fabric-wide scaling claim. | - | - | - | NOT_APPLICABLE |
| X07 | [RFC 6575 Mediation](https://www.rfc-editor.org/rfc/rfc6575.html) | No pseudowire mediation. | - | - | - | NOT_APPLICABLE |
| X08 | [RFC 8302 TRILL](https://www.rfc-editor.org/rfc/rfc8302.html) | No TRILL directory or suppression. | - | - | - | NOT_APPLICABLE |
| X09 | [RFC 9047 EVPN](https://www.rfc-editor.org/rfc/rfc9047.html) | No BGP flags or EVPN routes. | - | - | - | NOT_APPLICABLE |
| X10 | [RFC 9161 EVPN](https://www.rfc-editor.org/rfc/rfc9161.html) | No EVPN proxy or suppression database. | - | - | - | NOT_APPLICABLE |

## Differences from v1.3.0

The [baseline](https://github.com/glebvmx/rattler-arp/commit/79f59f0debd5a158b1ab6986a4e50b25eb935454) remains available through its existing entry points. Tests pin the differences. The [endpoint and admission APIs](API.md#optional-endpoint-and-profile-admission) require explicit selection.

| Priority and clauses | Minimal input | Expected | v1.3.0 observation | v1.3.1 disposition |
| --- | --- | --- | --- | --- |
| P0 A09–A11 | Strict, active IP, foreign broadcast Probe for it, SPA zero | Reply to SHA with TPA zero, no learning | Detector rejected | Endpoint replies. Legacy and inspection policy stay separate. |
| P0 W08–W11 | Permitted local Request, a full cache with a new sender, zero capacity or zero TTL | Reply without eviction or unusable binding | Installation failure suppressed reply | Endpoint can reply after failed learning. Denials and conflicts still win. |
| P1 W12–W14 | Explicit hardware 65535, protocol 2048, widths 6/4 | Exclude reserved assignment at admission | Structural codec accepted bytes | Optional guard added. Reservation alone imposes no decoder ban. |
| P1 A12–A15 | Reply with SPA 169.254.1.1, unicast THA | Ethernet broadcast, retain THA | Unicast destination | Endpoint encoder broadcasts. Address selection and forwarding stay external. |
| P1 D01–D07 | OFFER before configuration, then ACK with cold and warm neighbor | Verify BOOTP fields and UDP destinations | Single-byte delivery markers only | Fixed DHCP replies and capture checks. No server or lease claims. |
| P1 H05–H07 | First miss, group sender Reply, polls to 3000 ms | No early failure, no group learning, timeout after retries | Coverage split across tests | Combined resolver regression. ICMP stays external. |

The opt-in behavior does not automatically change the SDK, Core transitions, Linux adapter or inspection policy. Treat the three legacy FAIL rows as unresolved for any deployment selecting those paths. The host must choose a suitable profile and verify its integration before active use.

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
