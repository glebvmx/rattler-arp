# Bounded Go host integration

[ARP profile](CONFORMANCE.md) · [Source](host) · [Executable examples](host/queue_test.go) · [Worker comparisons](simulator/host_test.go)

The `host` package is an optional local implementation of host decisions. It consumes Go oracle transitions. The [worker tests](simulator/host_test.go) compare actual detector output and proxy decisions against Rattler. Host scheduling, packet ownership, the route snapshot and DHCP/ICMP bytes have Go tests only. The package neither sends packets nor writes HOP state.

## Ownership and time

Use one serialized owner per VRF, interface lifetime and VLAN. Carry forward the returned oracle state on every event, including rejected frames. Use monotonically increasing milliseconds and fence before the last 60 seconds of the clock range. Retire pending buffers and discard old state before changing the owner, route, interface, identity or policy. Keep slot high-water marks and cooldowns across idle periods. A new object is a new lifetime.

## IPv4 packets and resolution

Use `ReceiveIPv4` after local destination filtering and VLAN restoration. Input starts at the destination MAC, excludes FCS and has at most one C-tag. The returned copy retains link broadcast and multicast indicators and complete IPv4 header, including TOS. It validates IPv4 length and header checksum. When a capture explicitly includes FCS, call `StripFCS` first. It verifies the trailing little-endian Ethernet CRC and returns an alias of the remaining bytes. Apply the normal VLAN-specific frame bounds afterwards.

Use `NewNeighbor` for a directly attached peer. For local sends pass an empty ingress prefix. For a router pass the source link prefix. Routed packets must be eligible unicast on both links. Reject link broadcasts and multicasts before forwarding. The caller enforces the remaining IP forwarding rules, including TTL and MTU. This profile handles at most 1500 IP bytes.

1. Submit a valid datagram with a positive increasing ticket. On acceptance the slot owns one copy. Release the previous ticket when `Replaced` is set.
2. Deliver a receive event through the appropriate ARP transition and pass its updated state to the same neighbor. Poll with ticket zero and an empty datagram at deadlines and after learning.
3. On a hit, `Completed` names the ticket and `Packet` contains its bytes. On timeout the buffer retires once. In router mode `ICMP` may contain a type 3 code 1 payload quoting the original packet. Noninitial fragments and ICMP errors are suppressed. The caller applies ICMP rate limits and return routing before transmission.

## Address checks

Create a `Client` for the link. Call `Begin` with a validated DHCPACK lease or a `Candidate` from 169.254/16. The DHCP profile uses chaddr identity, no client identifier and a supplied absolute expiry. DHCP parsing and acquisition are external. The detector uses the standard Go generator to choose a uniform integer in 0–1000 ms for each jitter input. The scheduler returns the earlier of the next ACD deadline and lease expiry.

Call `Step` with each received ARP frame and with nil at each `Deadline`. Send the returned frame before crediting any proposed address activation. A failed transmission requires fencing and fresh validation. Action 4 alone may signal a conflicting static neighbor and leaves the lease intact in that case. A nonzero `Lost` signals the configuring agent to withdraw the address and invalidate the old neighbor state. On DHCP conflict, broadcast `Decline` as the UDP payload from 0.0.0.0 port 68 to 255.255.255.255 port 67. Respect `RetryAt` and supply a new validated lease. On Link-Local conflict use `Candidate(lost)`. A matching renewal ACK may extend an active lease with `Renew`. At expiry, withdraw without a DECLINE.

## Address and proxy policy

`Permit` takes an IPv4 address in network numeric order, a real connected prefix and a scope. It restricts unicast peer use according to the [IANA IPv4 special registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml), including specific exceptions in 192.0.0.0/24. Private, shared and benchmark addresses are internal. Link-Local candidates exclude both edge /24s and cannot be routed. Directed broadcasts and network addresses are excluded on prefixes shorter than /31. Documentation ranges are reserved for fixtures. The lower-level codec still round-trips all 32 bits.

For each request, call `ProxyRule` with the authorized aggregate, ingress, exact approved target, original event and a current routing snapshot. Feed a successful result once to `ProxyStep` with that same event and VRF. Never cache or reuse authorization. Include blocking entries as well as direct routes. Longest-prefix selection rejects ambiguous winners, a default route, same physical link, foreign network and non-unicast destinations. The caller supplies trustworthy physical network identifiers and the complete current routing data.
