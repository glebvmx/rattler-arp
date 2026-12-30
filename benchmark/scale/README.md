# Cache scaling measurements

[Results](scale.md) · [135 trials](scale.tsv) · [Checksums](../results.sha256)

The retained run used Linux amd64, AMD Ryzen 9 5900X, logical CPU 12, Go 1.27.5, [this driver revision](https://github.com/glebvmx/rattler-arp/commit/7faadbd4bf004d93915e80f85a037de837cf8480) and the [pinned worker](../../ci/stand/proofs.sha256) with SHA-256 `acae792e734d092d89247baa5c3bb1001a9afc6a9bb1c1a4173e28d524be2092`.

At 4,096 rows the index reduced hit p99 from 1,834 to 161 ns. Concentrating keys in a single list raised its hit p99 to 4,057 ns. Indexed replacement p50 was 25,067 ns versus 5,801 ns for the vector. Estimated resident memory rose from 267 to 567 KiB per table pair. The Go map had the lowest hit p99 at this size, 71 ns.

The [driver](main.go) runs the original vector and indexed Rattler cache in the same [worker](../../wire/src/main.rt), then compares them with the [Go map](../../oracle/state.go). Each size uses three measured rounds with rotating engine order. Each engine starts in a new process for each size and round. Process start, IPC and table construction are outside the timed loops.

Run from the repository root after [stand verification](../../PROOFS.md#reproduce-the-checks), with Linux procfs, an available logical CPU and a new TSV path.

```sh
export ARP_WORKER="$PWD/bazel-bin/wire/worker"
taskset -c 12 go run ./benchmark/scale -log /path/to/new/scale.tsv > /path/to/new/scale.md
```

## Workloads

Tables hold 16, 256 or 4,096 dynamic rows plus an equally populated trusted table. All rows use interface 1 and VLAN 10, start at time 0 and expire at 100. Each pass visits position `(251*i + 17) % rows` at time 1. The odd stride visits every position once per full sweep. MACs start at `02:00:00:00:00:01` and increment by one. IPs start at 192.0.0.1.

| Operation | Input |
|---|---|
| hit | Query the existing key at each position. |
| miss | Add the table size to each queried IP. |
| strict-hit | Require a matching trusted binding as well as a cache hit. |
| collision-hit | Multiply each IP offset by 16 on insert and query. The full key still matters. |
| replace | Install a static binding for an existing key with an updated MAC. Include the full transition, index maintenance and any map copies. |

The driver checks the sum of returned MACs over both read passes, with zero for a miss. For replacement it checks all action kinds through the sum of one plus each kind, then each engine verifies the final binding. These checks guard the measurement inputs. Detailed behavioral comparisons belong to the [simulator](../../simulator/README.md).

## Reading the results

- Latency uses one monotonic timer around each of 8,192 lookups or 512 replacements. Reported p50 and p99 are nearest-rank values in nanoseconds. They include timer overhead, which can dominate very short operations.
- Throughput uses a separate single timer over 32,768 lookups or 512 replacements, including key generation and checksum accumulation. It starts from the state left by the latency pass and is expressed in millions of operations per second. Both replacement passes use the same sequence of 512 keys and MACs. At 4,096 rows each throughput operation therefore reinstalls an identical static binding. The latency pass converts those keys from dynamic to static. Go's transition clones both maps. The Rattler paths consume the prior state.
- Resident memory is sampled separately before timing, from Linux `VmRSS` in `/proc/self/status`. Each process holds `131072 / rows` independently filled strict tables alive at the second reading. The reported KiB per table is the RSS increase divided by the number of copies, including both cache and policy data. One value per engine, size and round is repeated across operations. It includes allocator and runtime effects. Go requests GC before both readings. The estimate does not measure peak transient memory during writes.
- Each summary cell is the median of the three trial values. The TSV retains counts, percentiles, elapsed batch time, checksums, RSS readings and copy counts for every trial. Hardware, placement, scheduler load and clock resolution affect the results. The measurement covers cache operations in isolation and excludes frame I/O.
