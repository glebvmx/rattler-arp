# rattler-arp

[Русский](README.ru.md) · [Roadmap](ROADMAP.md) · [Design](DESIGN.md) · [Verification](PROOFS.md) · [Security](SECURITY.md) · [Handoff](HANDOFF.md)

A design for a deterministic Ethernet/IPv4 ARP engine in [Rattler](https://github.com/glebvmx/rattler), with AnTT contracts and an independent Go reference. The intended consumer is **HOP NOS Core**.

**Project status — design only.** This revision contains documentation. There is no published implementation, checked ARP theorem, benchmark result or v0.1.0 release.

## What the first milestone covers

The adapter supplies exactly 28 ARP bytes, an interface ID, a VLAN scope and a monotonic timestamp. The planned core decodes requests, replies and gratuitous announcements, updates a scoped neighbor cache and returns actions. The caller performs I/O.

For example, a host on VLAN 10 may receive a request for its own IPv4 address. In strict mode, the sender must match the configured IP/MAC pair on that interface and VLAN. A match permits learning and a reply. An unknown pair leaves the cache unchanged. A matching entry on VLAN 20 grants no permission on VLAN 10.

The [roadmap](ROADMAP.md) extends this payload profile to Ethernet framing, active resolution, address conflict detection, inspection and integration with HOP NOS Core. ARP itself does not authenticate a sender.

## How to review this design

1. Follow the receive path and time rules in [DESIGN.md](DESIGN.md).
2. Check the planned claims, assumptions and negative controls in [PROOFS.md](PROOFS.md).
3. Consult [HANDOFF.md](HANDOFF.md) for the pause point and resumption criteria.

The primary protocol reference is [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html). The cache policy and strict allowlist are explicit design choices.
