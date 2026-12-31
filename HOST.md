# Ethernet/IPv4 host runtime

[ARP profile](CONFORMANCE.md) · [Source](host) · [Executable examples](host/queue_test.go) · [Worker comparisons](simulator/host_test.go)

The `host` package offers a checked session and lower-level Go helpers. Both return decisions for the caller to apply. Neither opens sockets, writes neighbors or changes addresses.

## Unified runtime

Use [host.Open](host/runtime.go) with the absolute path to the [pinned Linux worker](ci/stand/proofs.sha256). The runtime uses the same executable and process protections as the [Core SDK](SDK.md). Each call to `Step(ctx, lifetime, now, command)` advances one link. The caller supplies monotonic milliseconds and commands by value. Keep input slices immutable for the duration of the call. Serialize effects in submission order.

- Set a nonzero generation, interface, unicast MAC, local IPv4, canonical subnet and positive TTL. A VLAN of 65535 means untagged. Configure up to 64 cache rows and 16 distinct directly attached peers. An empty `Ingress` selects locally originated packets. The configuration and peer order stay fixed for the session.
- With `InspectionLimit == 0`, submit `Begin{Lease: lease}` for the configured IP. Supply an acknowledged renewal with `Renew`. Send `Receive` for local ARP and `Poll{}` for address deadlines. Only an active address can resolve peers or answer an authorized `Proxy` command. A `Proxy` command carrying a local claim or local target goes through ACD first. Submit the frame only once. Each proxy decision needs the complete current route snapshot and explicit aggregate, physical link and target. Preserve the same session when retrying the same address after loss.
- A positive `InspectionLimit` selects untrusted DHCP inspection for an already assigned address. The owner performs local address detection and renewal outside this profile. Use `Publish` with an increasing version and up to 64 sorted leases. A newer malformed or oversized snapshot consumes the version and revokes all leases. The budget counts malformed frames too. Both `Lookup` and `Resolve` require a live matching lease even for a static row. This mode rejects proxy, address management and uninspected receive commands.
- Submit `Static{IP: ip, MAC: mac}` to install a binding or use zero MAC to remove it. Submit a `Resolve` with a ticket and packet as described below. Poll that peer after learning a binding. If `Scheduled` is true, schedule the returned `Deadline`. Use `Poll{}` when `TimerIP` is zero, otherwise `Resolve{IP: result.TimerIP}`. Recheck the deadline after every step, including ties and rejected frames. On a delayed timer use the actual current time.
- Consume `Result.Action` once. Nested notices and deliveries carry the same decision. A nonzero `Address.Lost` withdraws the local address, flushes cache entries and returns all pending tickets in `Cancelled`. Expiry takes precedence even over a newly submitted ticket. In that case the new packet remains with the caller. An ordinary neighbor conflict leaves the local lease intact.
- `ErrInvalid` rejects a host command before dispatch. A rejected worker action can still change time, budget or leases. A failed exchange closes the process and returns no proposal. Call `Fence` to recover the last committed pending tickets once. `Close` discards them. Keep generation allocation, single ownership, transmission failures and cross-session cooldowns under external control. There is no durable state.

The [worker](wire/src/main.rt) retains cache, detector, inspector and resolver slots. The [Go verifier](host/stream.go) checks complete mutable state, ticket retirements and output bytes before committing staged queue changes. Go owns packet copies, jitter, route selection, scheduling, ICMP and DHCP payloads. The [peer tests](host/runtime_test.go) exercise both profiles. These tests cover the process boundary. The [Linux adapter](DESIGN.md#linux-sessions) still has its own bounded lifecycle.

## Lower-level Go helpers

The standalone helpers below use the Go oracle directly. The [worker comparisons](simulator/host_test.go) cover detector and proxy output.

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
