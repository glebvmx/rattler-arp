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
| Resource pressure | Bound cache size, trace lengths and processing budgets. Flood control and pending-packet limits are explicit milestones. |
| Frame metadata | The frame path checks source against SHA, destination and VID against local configuration. Tag provenance and FCS validation remain host responsibilities. Supplying payload-only events bypasses the frame checks. |

A policy reload must prevent old bindings from being reused under a new trust configuration. For the v0.2.0 API, construct a fresh state from validated settings and reapply authorized static entries before resuming traffic.

## Reporting a concern

Use the repository's private vulnerability reporting option if enabled, or contact the maintainer privately. Include the affected revision, configuration and a minimal synthetic reproducer. Do not publish credentials, live packet captures, customer addresses or internal infrastructure details in public issues.
