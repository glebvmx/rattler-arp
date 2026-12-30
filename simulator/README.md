# ARP differential simulator

From the repository root, point `ARP_WORKER` at the compiled Rattler worker.
Use an absolute path so the Go fuzz test can find it from its package directory.

```sh
export ARP_WORKER=/absolute/path/to/arp-worker
go run ./cmd/arp-sim -worker "$ARP_WORKER" -seed 1 -steps 100000
go run ./cmd/arp-sim -trace simulator/sample.json
go test ./simulator -count=1 -v
go test ./simulator -run '^$' -fuzz '^FuzzWorker$' -fuzztime 30s -parallel 1
go test ./simulator -run '^$' -fuzz '^FuzzCodecWorker$' -fuzztime 30s -parallel 1
```

The generated run splits its event budget evenly between permissive and strict
policies. An odd extra event goes to permissive mode. Both traces start with the
same boundary cases and use the same seed for subsequent events. The default
budget is 100,000 events. Each trace starts a fresh worker and has a 60-second
deadline. The simulator compares the clock, action, payload and full cache
against `oracle.Step` after every event. Cache order is immaterial. A mismatch
reports the policy and one-based event number. Repeat the same invocation to
reproduce it. Each successful trace prints action counts in this order

```text
OK  Hit  Miss  Reject  Conflict  SendRequest  SendReply  SendAnnounce
```

The worker tests skip when `ARP_WORKER` is unset. An empty or unusable path
fails the tests. Use `-count=1` to rerun against a newly compiled executable
at the same path.

`TestWorkerBoundaries` requires all eight actions under each policy. It covers
stale time, static bindings, trust mismatches, gratuitous updates, sender
validation and expiration. A full cache must preserve expired bindings on
other interfaces and VLANs when reclaiming space.

`TestCodecDifferential` and `FuzzCodecWorker` run the worker with `--codec`.
Each record contains a little-endian uint32 length and up to 65,535 payload
bytes. The worker returns a one-byte acceptance flag. On success it also
returns the decoded opcode, SHA, SPA, THA and TPA as little-endian integers
of widths 1, 8, 4, 8 and 4 bytes, followed by the 28 encoded network bytes.
The test compares all fields and the re-encoded bytes independently.

## JSON input

Use `-trace FILE` or `-trace -` for stdin. The [sample](sample.json) requests
192.0.2.2, receives its trusted reply, looks up the entry, advances the clock
to expiration and repeats the lookup.

- Supply `ttl`, `capacity`, `strict` and `events`. An optional `trusted` array
  contains distinct `key` and `mac` bindings. The initial cache is empty.
- A key contains numeric `interface`, `vlan` and `ip` fields. VLAN 65535 means
  untagged. IP and MAC values are unsigned integers with the first network
  octet most significant. All times use the same logical unit.
- Event kinds 0 through 6 mean Tick, Lookup, ConfigureStatic, RemoveStatic,
  Request, Announce and Receive. For the last three events use local `key`
  and `mac`. Request takes four target IP octets in network order. Receive
  takes the raw ARP payload. Use a byte array or base64 string for `data`.
  Omitted event fields default to zero or empty.
- Use 1–100,000 events, up to 4096 cache entries and 4096 trusted keys, at
  most 65,535 bytes per payload and at most 16 MiB of JSON.
