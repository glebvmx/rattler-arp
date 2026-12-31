# Security and trust model

[Design](DESIGN.md) · [Verification plan](PROOFS.md)

The [stable API](API.md) has had no production security assessment. Run the replay and benchmark tools on bounded, trusted trace configurations in an isolated environment. The worker accepts a private binary protocol from the Go harness. Do not expose its stdin as a network service.

## Trusted inputs

The host controls interface identity, VLAN classification, local addresses, monotonic event time, routing instance, cache capacity, TTL and the trusted binding table. The adapter must isolate configuration operations from receive events. Incorrect metadata or an unauthorized configuration writer can defeat isolation.

In v1, construct a receive event with kind 7 and trusted metadata. Never take its kind, key, timestamp or local MAC from the network. Cap the frame before allocation. The envelope guard rejects raw payload commands and inconsistent field shapes without advancing time. It still accepts validly shaped administrative events from its caller. Never pass user-supplied replay JSON into the control plane. For a well-sized but invalid frame the host-supplied time can still expire other bindings. Serialize the clock and fence stale generations before calling the library.

Treat every ARP field as untrusted. A valid format establishes only that the message can be interpreted. ARP supplies no sender authentication, integrity protection or replay protection.

| Situation | Intended behavior and residual risk |
| --- | --- |
| Ordinary learning | A sender can claim an address and change a dynamic mapping when learning is permitted. |
| Strict policy | Learning, replying to nonzero senders, static installation and lookup hits require an exact IP/MAC pair on the configured interface and VLAN. Local Request and Announce commands do not consult this list. A claim on the local IP can signal a conflict before policy checks. Copying a trusted pair can still bypass the filter. |
| Static mapping | Network traffic cannot change a configured binding. A stale administrative binding can still direct traffic to the wrong peer. |
| Expiry | The supplied time controls freshness. A bad clock can delay expiry or make entries disappear early. |
| Resource pressure | Each resolver slot holds one ticket and issues at most one request per second. Bound the total slot count, aggregate requests, trace length and processing budget at the adapter. |
| Frame metadata | The frame path checks source against SHA, destination and VID against local configuration. Tag provenance and FCS validation remain host responsibilities. Supplying payload-only events bypasses the frame checks. |

The [resolver](DESIGN.md#next-hop-resolution) trusts the host to supply local identities and one persistent slot per key. Recreating a slot to handle another packet can bypass cooldown and replay an old ticket. Keep high-water marks across idle periods. On ticket exhaustion, stop admission and retire the generation safely. On reconfiguration, cancel outstanding buffers, fence late results and preserve the request interval across resets. Never share slots across VRFs. Raw transmit commands bypass the resolver and must be controlled separately.

Strict mode allows sending a query before a binding exists. It prevents an unlisted answer from satisfying the lookup. An allowed cache update need not be a response to the specific request. An ARP reply carries no resolver ticket.

A policy reload must prevent old bindings from being reused under a new trust configuration. For the base API, construct a fresh state from validated settings and reapply authorized static entries before resuming traffic.

## Indexed lookup limits

The [index](DESIGN.md#indexed-cache) uses public, predictable key bits. A sender can concentrate addresses in one list. Collisions preserve full-key comparison but can force a linear scan. Even a rejected receive can trigger a cache index rebuild. Limit ingress work and active states externally. Budget for temporary copies and allocator overhead in addition to the logical row bound. Rebuild from trusted configuration when changing policy. A direct lookup does not enforce inspector leases.

## Conflict detection

The detector observes link-local claims before cache admission. An unlisted sender can still trigger a defense or cause loss of an address. A spoofed probe can prevent activation. Strict learning never authorizes a binding for 0.0.0.0. Since v1.3.2 both ACD entry points reply to a valid Probe under strict learning and may reply without a free cache slot. This exposes the active address to unlisted probers. Filter and rate limit at ingress. Never feed a denied inspection frame to the endpoint. Neither policy authenticates the claimant. Protect the link and monitor repeated conflicts.

One detector assumes one local MAC on a link. A host with aliases, bridges or multiple local interfaces must account for its own reflected traffic. Enforce host-wide resource limits and supply fresh random delays. Serialize link changes and stop using the address before reconfiguration. Raw packet constructors, cache calls and the resolver cannot enforce this ordering. Treat send failure, clock exhaustion and missing event delivery as reasons to keep a candidate disabled until the adapter recovers safely.

## Profile and proxy configuration

Allow only wire profiles configured by the host. A successful parse of opaque bytes says nothing about address validity on another network. Never choose a profile by copying the arriving header.

Leave [Proxy ARP](DESIGN.md#proxy-arp) disabled unless the route owner explicitly authorizes an exact target on this ingress. Supply the correct state per VRF, use the actual physical interfaces and verify a current non-default route to the requested host. Exclude local addresses, directed broadcasts and non-forwardable destinations before setting `unicast`. The core cannot infer a subnet broadcast from a target alone. Discard stale decisions before transmit, particularly after interface reuse, route withdrawal or policy replacement. A stale or malicious rule can redirect traffic even with strict sender checks. Rate-limit responses at the host.

## Inspection authority

Use one authenticated control-plane writer with the authoritative DHCP snooping view of each port and VLAN. Only that writer may call `publish`. It must bind leases to the actual ingress circuit, compute absolute deadlines and persist a strictly increasing version per generation. [RFC 3046 §2.1](https://www.rfc-editor.org/rfc/rfc3046.html#section-2.1) describes the trust boundary for relay information. The ARP library consumes validated administrative inputs. It has no credentials or proof of their provenance.

- Default to an untrusted port. Trust is explicit configuration of a single VRF, interface lifetime and VLAN. Never derive it from a frame or reuse the state when the link identity changes.
- A newer malformed snapshot revokes all leases and purges dynamic cache rows, even though the action reports rejection. A writer with unauthorized access could cause denial of service. Serialize updates, retain the returned version, and use a higher version to recover.
- If the feed is lost, fence traffic and publish an empty higher version before resuming untrusted inspection. Existing authorizations otherwise remain usable until their deadlines. On restart prevent replay of the old stream. A trusted port intentionally bypasses DHCP checks even when the feed is empty.
- Keep raw payload, administrative and publication inputs inaccessible to network senders. A bare `lookup` checks cache TTL and strict policy only. Use the [inspected entry point](DESIGN.md#dynamic-arp-inspection) for all reads and receives on the protected state.
- Set a frame budget per port and VLAN and bound aggregate work outside the library. This fixed-window policy counts admitted frames including malformed input. It does not bound adapter work, the number of ports, snapshot frequency or total CPU. Copying an authorized sender pair remains possible.

## Linux adapter

Use only disposable isolated network namespaces with a dedicated virtual Ethernet pair. [Packet sockets](https://man7.org/linux/man-pages/man7/packet.7.html) require CAP_NET_RAW in the governing user namespace. The harness creates virtual links only inside that test namespace. Keep the kernel from answering for the worker IP. Trust the worker executable and the local configuration source. The integration profile does not compose strict mode, DHCP inspection, conflict detection or proxy replies.

[Netlink can lose events](https://man7.org/linux/man-pages/man7/netlink.7.html). The port drains notifications before processing and again after replay. A matching link or IPv4 notification, ambiguous sender, queue overrun, truncation or drain limit retires the port. Packet capture truncation discards that frame. Unreliable ancillary data retires the port. Socket closure precedes the final worker fence. If the replay budget is exhausted or the worker fails, obtain fresh configuration before reopening.

Serialize reconfiguration and transmission. Polling cannot make the final check atomic with a kernel change or recover a lost notification that the kernel did not report. A new Go handle has no persistent generation counter. Its owner must allocate a fresh generation, reject stale external work and prevent concurrent owners, including after restart. Never wrap a generation. Never bind to a physical or production interface for these tests.

## Offline shadow replay

Only a trusted producer may declare port identities, configuration changes, static operations, timestamps, tickets and reference decisions. Protect the generation and revision assigned at capture. A frame carries neither. A copied packet presented with current metadata may still pass the current policy. Cross-port fencing and one authorized control writer remain host responsibilities.

The [replay command](CORE.md) starts the selected local worker. Pin its executable and run without network privileges. The adapter exposes proposed frames, MACs, addresses and policy rows in its report. Use authorized anonymized inputs, avoid public logs and limit access to output. A `sanitized` label does not verify anonymization or origin. A match cannot grant transmission rights. The existing neighbor owner retains all buffers and forwarding authority.

The [differential report](DIFFERENTIAL.md) omits addresses, packet contents and ticket IDs. Treat digests, port indices, event positions and decision codes as sensitive metadata. Keep full stand evidence private. Only authorized, independently sanitized examples may be shared.

## Live observation

Use the [live input](LIVE.md) only with trusted local copies and independently captured outcomes. Authenticate and sanitize at the producer. The source label and epoch are declarations. A fresh connection starts without prior sequence state. Keep copies and diagnostics private. The producer must bound queueing and tolerate a slow or disconnected reader without blocking forwarding. Stop on incomplete comparisons. No report authorizes packet transmission, policy changes or a handover.

## Core SDK

Use an unprivileged account, a trusted immutable worker and a private execution environment. The SDK pins the executable by digest and runs the open descriptor through Linux procfs. A hash check cannot protect a file from concurrent in-place modification. The process has the caller’s OS privileges. Protect diagnostics and snapshots that reveal policy or addresses. Authenticate and serialize control-plane input before submission. After an interrupted exchange, discard proposals and reconcile all pending buffers before initializing a fresh session. Keep the current neighbor writer in charge.

## Unified host runtime

Bind each [host session](HOST.md#unified-runtime) to one immutable lifetime. Only the trusted event loop may send administrative commands. Never infer a proxy target permission or a lease from a received frame. Keep the untrusted inspection profile isolated from ordinary receives and lookups. Each session owns one child, up to 16 packet copies and a bounded report. Limit the total number of sessions, route snapshot size and input rate at the caller.

Apply each verified action at most once. If transmission fails, stop the owner, fence pending packets and revalidate the configuration. A process failure cannot establish whether a prior external effect occurred. Reconcile against the caller’s journal before a restart. Retain generation and rate-limit history across restarts or address changes. Keep packet bytes, DHCP data and private runtime evidence out of public logs.

## Reporting a concern

Use the repository's private vulnerability reporting option if enabled, or contact the maintainer privately. Include the affected revision, configuration and a minimal synthetic reproducer. Do not publish credentials, live packet captures, customer addresses or internal infrastructure details in public issues.
