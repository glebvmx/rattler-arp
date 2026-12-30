# Single-core ARP cache measurements

Median of three rotated rounds. See [method](README.md).

| Rows | Operation | Engine | p50 ns | p99 ns | Mops/s | RSS KiB/table |
|---:|---|---|---:|---:|---:|---:|
| 16 | hit | vector | 20 | 31 | 99.8890 | 1.27 |
| 16 | hit | indexed | 20 | 31 | 112.3053 | 6.12 |
| 16 | hit | go | 50 | 51 | 38.0475 | 2.59 |
| 16 | miss | vector | 30 | 31 | 66.6469 | 1.27 |
| 16 | miss | indexed | 20 | 31 | 120.7966 | 6.12 |
| 16 | miss | go | 40 | 51 | 44.2896 | 2.59 |
| 16 | strict-hit | vector | 30 | 40 | 65.1519 | 1.27 |
| 16 | strict-hit | indexed | 20 | 31 | 90.0363 | 6.12 |
| 16 | strict-hit | go | 70 | 71 | 21.2007 | 2.59 |
| 16 | collision-hit | vector | 20 | 31 | 93.3753 | 1.27 |
| 16 | collision-hit | indexed | 20 | 31 | 78.7897 | 6.12 |
| 16 | collision-hit | go | 50 | 51 | 37.4738 | 2.59 |
| 16 | replace | vector | 70 | 110 | 18.0256 | 1.27 |
| 16 | replace | indexed | 311 | 411 | 3.3967 | 6.12 |
| 16 | replace | go | 281 | 1262 | 1.6969 | 2.59 |
| 256 | hit | vector | 80 | 160 | 14.1499 | 18.32 |
| 256 | hit | indexed | 21 | 51 | 79.9707 | 36.38 |
| 256 | hit | go | 50 | 60 | 35.9399 | 36.93 |
| 256 | miss | vector | 130 | 141 | 8.0837 | 18.32 |
| 256 | miss | indexed | 30 | 31 | 56.2940 | 36.38 |
| 256 | miss | go | 40 | 61 | 42.1513 | 36.93 |
| 256 | strict-hit | vector | 141 | 251 | 6.7398 | 18.32 |
| 256 | strict-hit | indexed | 30 | 61 | 47.4441 | 36.38 |
| 256 | strict-hit | go | 70 | 81 | 20.3686 | 36.93 |
| 256 | collision-hit | vector | 80 | 140 | 14.6376 | 18.32 |
| 256 | collision-hit | indexed | 90 | 151 | 12.9406 | 36.38 |
| 256 | collision-hit | go | 50 | 60 | 37.5331 | 36.93 |
| 256 | replace | vector | 401 | 501 | 2.6293 | 18.32 |
| 256 | replace | indexed | 1904 | 2315 | 0.5372 | 36.38 |
| 256 | replace | go | 2535 | 36670 | 0.3810 | 36.93 |
| 4096 | hit | vector | 942 | 1834 | 1.0275 | 266.62 |
| 4096 | hit | indexed | 90 | 161 | 11.7840 | 567.00 |
| 4096 | hit | go | 50 | 71 | 31.1782 | 589.62 |
| 4096 | miss | vector | 1844 | 4188 | 0.5107 | 266.62 |
| 4096 | miss | indexed | 150 | 161 | 6.8983 | 567.00 |
| 4096 | miss | go | 50 | 80 | 35.0115 | 589.62 |
| 4096 | strict-hit | vector | 1864 | 3727 | 0.5350 | 266.62 |
| 4096 | strict-hit | indexed | 171 | 311 | 5.4159 | 567.00 |
| 4096 | strict-hit | go | 90 | 111 | 16.5084 | 589.62 |
| 4096 | collision-hit | vector | 952 | 2104 | 1.0195 | 266.62 |
| 4096 | collision-hit | indexed | 1102 | 4057 | 0.8976 | 567.00 |
| 4096 | collision-hit | go | 50 | 71 | 30.1251 | 589.62 |
| 4096 | replace | vector | 5801 | 11131 | 0.1716 | 266.62 |
| 4096 | replace | indexed | 25067 | 43022 | 0.0398 | 567.00 |
| 4096 | replace | go | 48923 | 93097 | 0.0223 | 589.62 |
