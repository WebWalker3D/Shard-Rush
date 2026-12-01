# SRP/2 peer transfer benchmarks

[Individual runs, hashes, stream counts, bytes, CPU time, sampled RSS and allocated blocks](../benchmarks/results/srp2/comparison.json) · [Benchmark harness](../benchmarks/srp2_compare.py)

## Measured results

Each row gives the median of three complete transfers per protocol. The ratio divides the SRP/1 median time by the SRP/2 median time. All 30 CLI transfers passed independent whole-file SHA-256 and size checks.

| Workload | SRP/1 median (range), s | SRP/2 median (range), s | Elapsed-time speedup | TLS stream volume, SRP/1 → SRP/2 |
|---|---:|---:|---:|---:|
| 96 MiB fresh random, capped | 8.079 (8.070–8.102) | 8.080 (8.072–8.081) | **1.00×** | 96.16 → 96.15 MiB |
| 96 MiB scattered edits, capped | 8.089 (8.081–8.096) | 0.310 (0.290–0.338) | **26.14×** | 96.16 → 2.38 MiB |
| 96 MiB + 137 B insertion, capped | 8.096 (8.096–8.126) | 0.290 (0.255–0.328) | **27.92×** | 96.16 → 2.18 MiB |
| 1 GiB fresh random, direct | 1.083 (0.798–1.280) | 0.666 (0.646–0.783) | **1.63×** | Direct, unmetered |
| 1 GiB fresh sparse, direct | 0.834 (0.833–1.358) | 0.063 (0.051–0.066) | **13.27×** | Direct, unmetered |

The scattered edit fixture changed exactly 1 MiB in sixteen places. SRP/2 reconstructed 93.75 MiB from the receiver's prior file. With the unaligned insertion, it reconstructed 93.95 MiB. The difference between bytes changed and bytes transferred includes literal tiles around edits and shard boundaries, plus signatures, recipes and connection overhead. The SHA-256 checks cover every byte of the published file.

The sparse image had three allocated 4 MiB extents and 1,012 MiB of holes. The SRP/2 output occupied 12 MiB according to `st_blocks`. The SRP/1 output occupied approximately 1,024 MiB. Both used Zstandard in automatic mode. Both sent about 12 MiB of application data frames. The large time savings here include avoiding disk writes and repeated zero processing. Filesystem support for sparse ranges matters.

Fresh random data crossed the capped link at almost the same speed on both versions. Direct four-stream TLS on the 1 GiB random file measured 945 MiB/s (SRP/1) and 1,538 MiB/s (SRP/2). Three direct repetitions on shared hardware give limited precision. No physical NIC, external host, cold-cache disk or competing transfer suite was measured.

The measured system ran Linux 6.18.64 on x86_64 with 9 visible CPUs, an AMD EPYC 9V74 model and an ext4 workspace. Both executables identify GCC 14.2.0 and used the same installed OpenSSL 3.5.9 and Zstandard 1.5.7. The SHA-256 fingerprints of both frozen executables are in the [raw results](../benchmarks/results/srp2/comparison.json).

## Comparison

The benchmark runs the SRP/1 executable from published commit `5daafebb9dba036d8c86186a80a9dce284aecc27` and the SRP/2 executable through their normal `serve` and `send` commands. It freezes copies of both binaries before the first run. Both endpoints in a trial run the same version with TLS 1.3, certificate pinning, token authentication, automatic compression, four requested streams, 4 MiB shards, and a four-shard pipeline window. Each trial starts a server and uses a new destination directory. Each client reports success only after the receiver commits the file. The independent harness checks its SHA-256 and length.

All comparisons use wall time from starting the client process to its successful exit, including TLS negotiation, basis inspection, data transfer, shard verification and receiver synchronization. Each fixture is generated and synchronized before timing. A separate read verifies each destination after timing. The same source and basis files are reused across repetitions, with buffered I/O and uncontrolled page cache. Basis creation and distribution are excluded because these scenarios model a receiver that already holds the prior file. Server startup is excluded for both versions. A balanced crossover alternates version order within each scenario. Each repetition shuffles scenario order.

The shaped cases use a transparent TCP relay over loopback. One 12 MiB/s capacity budget covers all sockets and *both* directions together. Parallel connections share that budget. The relay counts encrypted TCP stream bytes after successful writes. These include handshakes, control exchanges, basis signatures, recipes, authentication and TLS records. IP/TCP headers and link-layer retransmissions fall outside that count. The direct first-copy comparison connects to the server without the relay. Both endpoints are processes on the same Linux machine and share CPU, memory, and storage.

| Workload | Source | Receiver at the start |
|---|---|---|
| Capped first copy | 96 MiB of deterministic pseudorandom data | Empty destination, no basis |
| Capped scattered edits | Same 96 MiB source as first copy, with 64 KiB replaced every 97 blocks | Empty destination, original 96 MiB available as the SRP/2 basis |
| Capped shifted revision | Same source with 137 inserted bytes at offset 1 MiB | Empty destination, original 96 MiB available as the SRP/2 basis |
| Direct first copy | 1 GiB of deterministic pseudorandom data from another seed | Empty destination, no basis |
| Direct sparse first copy | 1 GiB sparse image, three pseudorandom 4 MiB extents (12 MiB allocated data) with holes elsewhere | Empty destination, no basis |

SRP/1 provides verified resume for interrupted transfers and lacks a prior-file basis option. Every measured transfer starts with an empty output directory and no resume journal. The baseline sends a complete new file. The OS-level storage state in both runs includes the previous file in the same workspace. The SRP/2 receiver receives an explicit path to it only on the revision workloads. Inputs are generated fixtures. There is no artificial packet loss or simulated WAN latency.

## Reproduce

Run these commands from the project root on Linux with the normal build dependencies and `findmnt` installed.

```bash
git worktree add --detach ../shardrush-srp1 5daafebb9dba036d8c86186a80a9dce284aecc27
make -C ../shardrush-srp1 -j4
make -j4
python3 benchmarks/srp2_compare.py \
  --v1 ../shardrush-srp1/build/shardrush --v2 ./build/shardrush \
  --output benchmarks/work/my-srp2-results.json
```

The runner writes temporary files beneath `benchmarks/work` by default and removes them at exit. Supply `--work-parent` to choose the filesystem to measure. Allow several GiB of disk space for the source fixtures and the independently verified output. Sizes, rate, repetitions and scenario selection are configurable with `--help`.
