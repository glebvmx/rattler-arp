# Ethernet/IPv4 profile and evidence

[Public API](API.md) · [Design](DESIGN.md) · [Proofs and executable results](PROOFS.md) · [Independent review](VERIFICATION.md)

Version 1 stabilizes a deterministic Ethernet/IPv4 library. It requires a host that owns the interfaces, configuration, timer service, address lifecycle and packet queues. The table separates the stable profile, optional features and host requirements. Each proof ID references the narrower [checked obligation](PROOFS.md#obligations). A test or an RFC citation does not extend that obligation.

## Requirement matrix

[Source inventory and errata](STANDARDS.md) · [Library](src/lib.rt) · [AnTT claims](PROOFS.md#obligations) · [Replay tests](simulator) · [Linux fixture](linuxarp/differential_linux_test.go)

Read each verdict within its named profile. PASS means executable evidence for that bounded requirement. PARTIAL needs additional host behavior. FAIL records an observed deviation. NOT_APPLICABLE gives an exclusion and UNVERIFIED lacks source evidence. The proof column points to a related, often narrower invariant. A dash means no corresponding theorem, implementation or test. D01–D06 cover fixed Linux server reply fixtures. D07 and the host rows cover the [Go host package](HOST.md) with caller-supplied configuration and explicit time. A PASS is scoped to the named API and tests. It does not imply live integration or general router, DHCP or IEEE certification. ARP, ETH and IP denote the IANA ARP, IEEE number and special IPv4 tables respectively.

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
| W11 | [RFC 826 Packet reception](https://www.rfc-editor.org/rfc/rfc826.html) | The default ACD path answers permitted local Requests at full or zero capacity and zero TTL. | acd_step | P57 | TestDefaultEndpoint | PASS |
| W12 | [RFC 826 Packet format](https://www.rfc-editor.org/rfc/rfc826.html) | Profile codec checks configured widths and exact variable length. | decode_profile | P26 | TestProfileDifferential | PASS |
| W13 | [RFC 5494 3](https://www.rfc-editor.org/rfc/rfc5494.html#section-3) | Admission excludes reserved hardware 0 and 65535. Experimental numbers require host opt-in. | profile_admissible | P56 | TestProfileAdmission | PASS |
| W14 | [RFC 9542 EtherTypes](https://www.rfc-editor.org/rfc/rfc9542.html) | Optional EtherType policy sets a 0x0600 floor. Host checks assignments. | profile_admissible | P56 | TestProfileAdmission | PASS |
| W15 | [ARP](https://www.iana.org/assignments/arp-parameters/) | Ethernet hardware 1 and operations 1 and 2 only in the stable path. | decode | P01 | TestCodecDifferential | PASS |
| W16 | [ETH](https://www.iana.org/assignments/ieee-802-numbers/) | Check the 0x0806 demultiplexer. IANA marks this list unverified. | encapsulation | P11 | TestEthernetRejected | PASS |
| L01 | [RFC 894 Frame format](https://www.rfc-editor.org/rfc/rfc894.html) | Use Ethernet II and pad short output to 60 bytes excluding FCS. | encode_frame | P13 | TestEthernetBounds | PASS |
| L02 | [RFC 1042 LLC](https://www.rfc-editor.org/rfc/rfc1042.html) | LLC/SNAP is outside Ethernet II. | - | - | - | NOT_APPLICABLE |
| L03 | [802.3](https://github.com/glebvmx/network-specs/blob/f6e99fe8e9e08a558b3f3fe3c9501f1ebd4ba1d2/ieee/802.3.md) | FCS-aware capture checks and 60–1514 byte untagged input after stripping. IEEE 802.3-2022 clause review pending. | StripFCS | P10 | TestCapturedEthernet | UNVERIFIED |
| L04 | [802.1Q](https://github.com/glebvmx/network-specs/blob/f6e99fe8e9e08a558b3f3fe3c9501f1ebd4ba1d2/ieee/802.1Q.md) | Single C-tag, PCP/DEI, VID 0–4094 and 60–1518 bytes after stripping FCS. IEEE 802.1Q-2022 clause review pending. | encapsulation | P11 | TestCapturedEthernet | UNVERIFIED |
| L05 | [802.1AX](https://github.com/glebvmx/network-specs/blob/f6e99fe8e9e08a558b3f3fe3c9501f1ebd4ba1d2/ieee/802.1AX.md) | Aggregation is owned by the host. | - | - | - | NOT_APPLICABLE |
| H01 | [RFC 1122 2.3.2.1](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.3.2.1) | Expire dynamic mappings at configurable TTL. Administrative mappings persist. | live | P08 | TestIPv4Peers | PASS |
| H02 | [RFC 1122 2.3.2.1](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.3.2.1) | Space retransmissions by at least one second per persistent resolver slot. | service | P18 | TestResolverPeers | PASS |
| H03 | [RFC 1122 2.3.2.2](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.3.2.2) | Host retains one owned IP datagram per neighbor and returns the latest on resolution. | Resolve | P16 | TestPacketQueue | PASS |
| H04 | [RFC 1122 2.4](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.4) | Host passes link broadcast indication on receive and preserves TOS in queued datagrams. Miss alone cannot complete a ticket. | ReceiveIPv4 | - | TestLinkIndications | PASS |
| H05 | [RFC 1812 3.3.2](https://www.rfc-editor.org/rfc/rfc1812.html#section-3.3.2) | Wait for retry exhaustion on a miss unless the clock has reached its terminal value (2^64 − 1). | service | P15 | TestRouterResolution | PASS |
| H06 | [RFC 1812 3.3.2](https://www.rfc-editor.org/rfc/rfc1812.html#section-3.3.2) | Reject multicast and broadcast sender MACs in ARP replies. | valid_mac | P12 | TestRouterResolution | PASS |
| H07 | [RFC 1812 3.3.2](https://www.rfc-editor.org/rfc/rfc1812.html#section-3.3.2) | For a directly connected router destination, return at most one eligible ICMP host unreachable payload after timeout. | Resolve | P16 | TestRouterTimeout | PASS |
| A01 | [RFC 5227 2.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1) | Client samples uniform millisecond jitter and schedules each poll by monotonic deadline. Host calls Step at the deadline. | Deadline | P20 | TestAddressTimers | PASS |
| A02 | [RFC 5227 2.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1) | Broadcast three Requests with zero SPA before activation. | acd_request | P19 | TestACDPeers | PASS |
| A03 | [RFC 5227 2.1.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1.1) | Abort on a competing Probe during probing. | acd_observe | P21 | TestACDPeers | PASS |
| A04 | [RFC 5227 2.1.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1.1) | Detect another claim even if it targets another address. | acd_observe | P21 | TestACDPeers | PASS |
| A05 | [RFC 5227 2.1.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1.1) | Rate limit reattempts after ten conflicts to one per minute. | acd_start | P24 | TestACDPeers | PASS |
| A06 | [RFC 5227 2.1.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1.1) | Notify the owner of address loss and accept a replacement after cooldown. | Step | P22 | TestLinkLocalConflict | PASS |
| A07 | [RFC 5227 2.3](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.3) | Propose two Announcements at the required intervals on timely polls. | acd_timer | P20 | TestACDPeers | PASS |
| A08 | [RFC 5227 2.4](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.4) | Defend once, then relinquish on a second conflict within ten seconds. | acd_conflict | P22 | TestACDPeers | PASS |
| A09 | [RFC 5227 2.5](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.5) | Endpoint answers a valid foreign Probe for an active address even with strict learning. | endpoint_step | P58 | TestEndpoint | PASS |
| A10 | [RFC 5227 2.5](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.5) | Default active detector answers valid Probes in strict mode without a zero-address binding. | acd_step | P58 | TestACDPeers | PASS |
| A11 | [RFC 5227 2.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1) | Do not learn a zero sender from a Probe. | endpoint_step | P21 | TestEndpoint | PASS |
| A12 | [RFC 3927 2.5](https://www.rfc-editor.org/rfc/rfc3927.html#section-2.5) | Broadcast endpoint output for 169.254/16 SPA while preserving ARP THA. | encode_endpoint | P58 | TestEndpointBoundaries | PASS |
| A13 | [RFC 3927 2.5](https://www.rfc-editor.org/rfc/rfc3927.html#section-2.5) | Receive broadcast Link-Local Reply for the local THA. | frame_payload | - | TestEndpoint | PASS |
| A14 | [RFC 3927 2.1](https://www.rfc-editor.org/rfc/rfc3927.html#section-2.1) | Select usable Link-Local candidates, exclude the previous conflict and forbid routed use. | Candidate | - | TestLinkLocalConflict | PASS |
| A15 | [RFC 3927 2.5](https://www.rfc-editor.org/rfc/rfc3927.html#section-2.5) | The default encoder broadcasts Link-Local Replies without changing THA. | encode_frame | P13 | TestDefaultEndpoint | PASS |
| P01 | [RFC 1027 2](https://www.rfc-editor.org/rfc/rfc1027.html#section-2) | Require exact enabled rule, distinct egress and a unicast target assertion. | proxy_answer | P28 | TestProxyPeers | PASS |
| P02 | [RFC 1027 2](https://www.rfc-editor.org/rfc/rfc1027.html#section-2) | Validate route, aggregate, physical network and broadcast exclusions on a supplied direct-route snapshot. | ProxyRule | - | TestProxyPolicy | PASS |
| P03 | [RFC 925 Multi-LAN](https://www.rfc-editor.org/rfc/rfc925.html) | No multi-LAN discovery or ARP propagation. | - | - | - | NOT_APPLICABLE |
| P04 | [RFC 1029 Multi-LAN](https://www.rfc-editor.org/rfc/rfc1029.html) | No redundant gateway election or fault recovery protocol. | - | - | - | NOT_APPLICABLE |
| P05 | [RFC 3069 VLAN aggregation](https://www.rfc-editor.org/rfc/rfc3069.html) | No super-VLAN or sub-VLAN forwarding. | - | - | - | NOT_APPLICABLE |
| D01 | [RFC 1542 3.1.1](https://www.rfc-editor.org/rfc/rfc1542.html#section-3.1.1) | Exercise early delivery directly to chaddr before IP configuration in a fixture. | earlyDelivery | - | TestLinuxCore | PASS |
| D02 | [RFC 2131 4.1](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.1) | With giaddr and ciaddr zero and flag clear, deliver OFFER to yiaddr and chaddr. | earlyDelivery | - | TestLinuxCore | PASS |
| D03 | [RFC 2131 4.1](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.1) | With broadcast flag set, deliver OFFER to limited and Ethernet broadcasts. | sendDHCP | - | TestLinuxCore | PASS |
| D04 | [RFC 2131 4.1](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.1) | Unicast ACK to ciaddr, resolving only a cold neighbor. | expectDelivery | - | TestLinuxCore | PASS |
| D05 | [RFC 2131 4.3](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.3) | Use BOOTREPLY, address fields and transaction identifiers for fixed server replies. | dhcpReply | - | TestLinuxCore | PASS |
| D06 | [RFC 2132 9.6](https://www.rfc-editor.org/rfc/rfc2132.html#section-9.6) | Use message type 53 for OFFER and ACK, plus lease, server, mask and end. | dhcpReply | - | TestLinuxCore | PASS |
| D07 | [RFC 2131 4.4.1](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.4.1) | Probe an acknowledged lease and propose DHCPDECLINE on conflict with a ten-second retry floor. Renew and expire by deadline. | Step | - | TestDHCPDecline | PASS |
| S01 | [RFC 6890 2.2](https://www.rfc-editor.org/rfc/rfc6890.html#section-2.2) | Require valid IPv4 subnet membership and exclude unusable unicast peers. | Permit | - | TestSpecialAddresses | PASS |
| S02 | [RFC 8190 2](https://www.rfc-editor.org/rfc/rfc8190.html#section-2) | Apply on-link, internal and global scope rules with more-specific exceptions. | Permit | - | TestSpecialAddresses | PASS |
| S03 | [IP](https://www.iana.org/assignments/iana-ipv4-special-registry/) | Reject directed broadcasts, unusable special ranges and link-only forwarding. Handle /31 and /32 explicitly. | Permit | - | TestSpecialAddresses | PASS |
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

## Changes since v1.3.1

[Previous matrix](https://github.com/glebvmx/rattler-arp/blob/v1.3.1/CONFORMANCE.md) · [Host integration](HOST.md) · [Migration](API.md#optional-endpoint-and-profile-admission)

* W11 and A10 now use the same ACD transition as W10 and A09. Exercise a zero-SPA Probe under strict learning and permitted Requests with full capacity or zero TTL. The old detector rejected both. ACD now replies without forcing a cache write. Direct cache operations, inspection and Core retain their own admission policies.
* A15 now uses the Link-Local broadcast rule in both encoders. A unicast THA stays in the ARP payload. A broadcast Reply with Link-Local SPA can be received when its THA is local. [Tests](simulator/endpoint_test.go) exercise both entry points.
* H03, H04, H07, A01, A06, A14, P02, D07 and S01–S03 require the host functions in this release. [Host tests](host) and [worker comparisons](simulator/host_test.go) exercise their boundaries. The external caller still owns clocks, actual transmission, routing data and address installation.
* [Excluded formats](simulator/host_test.go) include non-ARP EtherTypes, alternative operations and unsupported hardware. The fifteen exclusions are scope decisions. No overlay control plane is implemented.
* For L03 and L04 the [IEEE 802.3-2022](https://standards.ieee.org/ieee/802/10422/) and [802.1Q-2022](https://standards.ieee.org/ieee/802.1Q/10323/) catalog entries were accessible. The [IEEE GET program](https://ieeexplore.ieee.org/browse/standards/get-program/page/series?id=68) returned error 418 on the stand. Synthetic CRC and tag checks cannot establish conformance to inaccessible clauses or behavior on a physical NIC.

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
