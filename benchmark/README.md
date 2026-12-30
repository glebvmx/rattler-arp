# ARP microbenchmarks

For v0.8.0 see [cache scaling](scale/README.md) and the [latency, throughput and RSS results](scale/scale.md).

## Original paired measurements

The retained measurements cover v0.1.0 payload operations and cache lookup. They exclude the Ethernet adapter added in v0.2.0.

[Seven-pair report](results/measurements.md) · [Raw logs](results/paired01) · [Checksums](results.sha256)

The comparison uses the same request and scoped keys on Linux amd64, AMD Ryzen 9 5900X, pinned to one logical CPU. The [Rattler worker](../wire/src/main.rt) runs optimized timing loops in-process. [Go 1.27.5 benchmarks](../oracle/benchmark_test.go) use the standard harness. Both exclude launch, IPC, fixture allocation and table preparation. The Go allocation counters describe Go only.

One warmup pair precedes seven measured pairs. Each pair reverses engine order. Go targets 100 ms per case. The worker uses fixed counts, including one million iterations for each codec operation. The [driver](main.go) reports the median and range and computes ratios within each pair. The worker hash is in the [v0.1.0 proof manifest](https://github.com/glebvmx/rattler-arp/blob/v0.1.0/ci/stand/proofs.sha256). The paired inputs are pinned in [the harness revision](https://github.com/glebvmx/rattler-arp/commit/e2e20044b7aafe8f6beafec63433945dac3f360a).

| Median ns/op | Rattler | Go |
| --- | ---: | ---: |
| Encode | 6.987 | 13.330 |
| Decode | 6.887 | 3.951 |
| Last-row hit, 16 rows | 13.101 | 23.960 |
| Last-row hit, 64 rows | 37.114 | 24.050 |
| Last-row hit, 1,024 rows | 507.954 | 26.110 |

The input uses interface 1, VLAN 10, consecutive IPv4 and MAC addresses, TTL 100 and time 1 or 100. Hits use the final inserted row. Misses use the next key. The Go reference uses maps. The Rattler table scans a vector and a strict hit also scans the trusted table. This comparison includes the different data structures. It does not isolate programming-language overhead or predict packet forwarding rates.

To repeat after [stand verification](../PROOFS.md#reproduce-the-checks), choose a quiet CPU and an unused output directory.

```sh
export ARP_WORKER="$PWD/bazel-bin/wire/worker"
taskset -c 3 go run ./benchmark -logs /absolute/path/to/new-trials > report.md
sha256sum --strict -c benchmark/results.sha256
```

The checksum command validates the archived measurements. Timing from a new run will vary.
