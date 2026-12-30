# Security and trust model

[Design](DESIGN.md) · [Verification plan](PROOFS.md)

This research library has had no production security assessment. Run the replay and benchmark tools on bounded, trusted trace configurations in an isolated environment. The worker accepts a private binary protocol from the Go harness. Do not expose its stdin as a network service.

## Trusted inputs

The host controls interface identity, VLAN classification, local addresses, monotonic event time, routing instance, cache capacity, TTL and the trusted binding table. The adapter must isolate configuration operations from receive events. Incorrect metadata or an unauthorized configuration writer can defeat isolation.

Treat every ARP field as untrusted. A valid format establishes only that the message can be interpreted. ARP supplies no sender authentication, integrity protection or replay protection.

| Situation | Intended behavior and residual risk |
| --- | --- |
| Ordinary learning | A sender can claim an address and change a dynamic mapping when learning is permitted. |
| Strict policy | Learning, replying to received requests, static installation and lookup hits require an exact IP/MAC pair on the configured interface and VLAN. Local Request and Announce commands do not consult this list. A claim on the local IP can signal a conflict before policy checks. Copying a trusted pair can still bypass the filter. |
| Static mapping | Network traffic cannot change a configured binding. A stale administrative binding can still direct traffic to the wrong peer. |
| Expiry | The supplied time controls freshness. A bad clock can delay expiry or make entries disappear early. |
| Resource pressure | Each resolver slot holds one ticket and issues at most one request per second. Bound the total slot count, aggregate requests, trace length and processing budget at the adapter. |
| Frame metadata | The frame path checks source against SHA, destination and VID against local configuration. Tag provenance and FCS validation remain host responsibilities. Supplying payload-only events bypasses the frame checks. |

The [resolver](DESIGN.md#next-hop-resolution) trusts the host to supply local identities and one persistent slot per key. Recreating a slot to handle another packet can bypass cooldown and replay an old ticket. Keep high-water marks across idle periods. On ticket exhaustion, stop admission and retire the generation safely. On reconfiguration, cancel outstanding buffers, fence late results and preserve the request interval across resets. Never share slots across VRFs. Raw transmit commands bypass the resolver and must be controlled separately.

Strict mode allows sending a query before a binding exists. It prevents an unlisted answer from satisfying the lookup. An allowed cache update need not be a response to the specific request. An ARP reply carries no resolver ticket.

A policy reload must prevent old bindings from being reused under a new trust configuration. For the v0.5.0 API, construct a fresh state from validated settings and reapply authorized static entries before resuming traffic.

## Conflict detection

The detector observes link-local claims before cache admission. An unlisted sender can still trigger a defense or cause loss of an address. A spoofed probe can prevent activation. Strict mode never authorizes a binding for 0.0.0.0 and suppresses replies to those probes. Permissive mode answers a probe for an active address without learning the sender. Neither policy authenticates the claimant. Protect the link and monitor repeated conflicts.

One detector assumes one local MAC on a link. A host with aliases, bridges or multiple local interfaces must account for its own reflected traffic. Enforce host-wide resource limits and supply fresh random delays. Serialize link changes and stop using the address before reconfiguration. Raw packet constructors, cache calls and the resolver cannot enforce this ordering. Treat send failure, clock exhaustion and missing event delivery as reasons to keep a candidate disabled until the adapter recovers safely.

## Profile and proxy configuration

Allow only wire profiles configured by the host. A successful parse of opaque bytes says nothing about address validity on another network. Never choose a profile by copying the arriving header.

Leave [Proxy ARP](DESIGN.md#proxy-arp) disabled unless the route owner explicitly authorizes an exact target on this ingress. Supply the correct state per VRF, use the actual physical interfaces and verify a current non-default route to the requested host. Exclude local addresses, directed broadcasts and non-forwardable destinations before setting `unicast`. The core cannot infer a subnet broadcast from a target alone. Discard stale decisions before transmit, particularly after interface reuse, route withdrawal or policy replacement. A stale or malicious rule can redirect traffic even with strict sender checks. Rate-limit responses at the host.

## Reporting a concern

Use the repository's private vulnerability reporting option if enabled, or contact the maintainer privately. Include the affected revision, configuration and a minimal synthetic reproducer. Do not publish credentials, live packet captures, customer addresses or internal infrastructure details in public issues.
