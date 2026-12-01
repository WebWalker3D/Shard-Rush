# Measured performance

Measured 2026-11-30 (America/New_York). All numbers below are measurements of
this implementation in the stated environment. They are not a claim of
universal superiority over other protocols or a prediction for a remote link.

## SRP/1: 1 GiB incompressible file

Thirty successful transfers: three repetitions for each combination of
plain/TLS and 1/2/4/8/automatic lanes. Compression was **off** throughout.
Each run transferred 1 GiB of deterministic pseudorandom data. All destinations
passed an independent conventional SHA-256 and size check.

Timing begins before launching the client process and ends after the receiver's
file/directory synchronization and explicit COMMIT exchange. Thus it includes
authentication, transfer, per-shard verification and final synchronization.
Independent test-harness rereading happens afterward and is not timed.

| Transport | Requested lanes | Median MiB/s | Observed range, MiB/s | Median seconds |
|---|---:|---:|---:|---:|
| PLAIN | 1 | 705.5 | 685.8–774.6 | 1.452 |
| PLAIN | 2 | 1,200.9 | 1,184.8–1,268.7 | 0.853 |
| PLAIN | 4 | 1,481.3 | 1,431.6–1,704.0 | 0.691 |
| PLAIN | 8 | 1,637.7 | 1,606.4–1,648.1 | 0.625 |
| PLAIN | auto | 1,007.7 | 624.9–1,083.8 | 1.016 |
| TLS | 1 | 530.1 | 479.1–589.0 | 1.932 |
| TLS | 2 | 1,007.5 | 924.1–1,045.4 | 1.016 |
| TLS | 4 | 1,436.1 | 1,105.6–1,438.1 | 0.713 |
| TLS | 8 | 1,413.3 | 1,411.3–1,480.2 | 0.725 |
| TLS | auto | 934.7 | 905.3–1,011.9 | 1.096 |

One MiB is 1,048,576 bytes. The fastest encrypted median, four lanes, is about
1.40 GiB/s or 12.05 Gbit/s of **logical application data** in this local test.
It is 2.71 times the one-lane TLS median. The eight-lane plaintext median is
2.32 times its one-lane baseline. These ratios compare SRP/1 configurations,
not different products. TLS four/eight-lane differences are small relative to
observed run variation; the evidence does not establish a universal winner.

Automatic mode started with two lanes and used two in all six of these runs.
The files finished too quickly to establish the benefit of its growth heuristic.
It was slower than the best fixed settings here. Automatic mode is a conservative
starting point; `--streams 4` and `--streams 8` are useful measured alternatives
for a fast path. Do not infer that more lanes help a slow or busy disk.

A separate functional regression transfers 96 MiB through a relay with one
shared 16 MiB/s budget. It verifies growth beyond the initial two lanes and
observes a lane retiring while more than four MiB remain, then independently
checks the completed file. This tests the controller's behavior, not a WAN
speed advantage. [Recorded result](../benchmarks/results/peer-auto-functional.json).

### Environment and reproducibility

- Same-host `127.0.0.1` TCP loopback: both endpoints shared CPUs, memory and storage.
- AMD EPYC 9V74 host, nine logical CPUs visible to the process.
- Linux 6.18.57, x86_64, glibc 2.41.
- Source and destination were on the workspace **ext4** filesystem, not `/tmp` tmpfs.
- Source fixtures were created and synchronized outside timing, then reused.
  Source page cache was likely warm; cache was neither cleared nor controlled.
- OpenSSL 3.5.9, libcurl 8.14.1, Zstandard 1.5.7.
- Four-MiB shards, eight shards per lane batch, maximum eight lanes.
- Run order was shuffled; each benchmark used a frozen executable snapshot.
- Binary SHA-256: `cfaeda9b9426cbaec52f8b18f6d7f57ce7b7a16bb565900a885f5121e48dcaa2`.

The backing storage is a hosted workspace. Successful synchronization means the
Linux filesystem accepted the durability operations; no power-cut test was
performed. Loopback does not test a physical NIC, WAN latency, packet loss,
routing, or independent remote disks.

```bash
python3 benchmarks/run.py --size 1GiB --repeats 3 \
  --streams 1,2,4,8,auto --transports plain,tls --kinds incompressible \
  --output-dir benchmarks/results/my-peer-run --fail-fast
```

Raw evidence: [JSON](../benchmarks/results/peer-1g/results.json) and
[CSV](../benchmarks/results/peer-1g/results.csv). These include individual results,
actual registered lanes, CPU time, sampled RSS, fixture hashes, binary hash,
filesystem metadata and the full command parameters. Registered lanes include
any that were later retired and are not an average active count.

## HTTP: explicit per-connection limit

A local HTTP/1.1 fixture served the same 32 MiB object with each connection capped
at **4 MiB/s**. Three repetitions per configuration were shuffled. Source bytes
and their expected SHA-256 were identical. This demonstrates one bottleneck
where parallel requests can help; it does not predict arbitrary CDN behavior.

| Client | Median seconds | Median MiB/s |
|---|---:|---:|
| curl, one connection | 8.054 | 3.973 |
| Shard Rush, one request | 8.062 | 3.969 |
| Shard Rush, four requests | 2.071 | 15.453 |
| Shard Rush, automatic | 2.825 | 11.329 |

Four-request Shard Rush was **3.89 times** as fast as the curl baseline under
this explicit per-connection cap. Automatic mode was **2.85 times** as fast.
The single-request implementations were effectively tied in this fixture.

Shard Rush's timing includes its piece hashes, full-file SHA-256 and durable
no-overwrite publication. The curl baseline includes an external full-file
SHA-256 check, `fdatasync`, and directory sync; curl writes the final filename
directly, so its publication contract is simpler. This is not a comparison
against aria2 or a server with an aggregate rate cap.

The HTTP engine was frozen for this measurement. Its recorded executable
predates the final peer-only one-shot/resume changes; HTTP and shared transport
behavior were unchanged by those changes. The separate SRP/1 results above use
the final executable hash.

```bash
python3 benchmarks/http_compare.py --size-mib 32 \
  --per-connection-mib 4 --repeats 3 \
  --output benchmarks/results/my-http-run.json
```

Raw evidence: [HTTP JSON](../benchmarks/results/http-capped.json).
A separate [public HTTPS compatibility smoke test](../benchmarks/results/public-https-smoke.json)
downloaded a real GitHub-hosted file with normal certificate verification and
an independent matching hash. Its tiny-file latency is not a speed benchmark.

## Compression: 512 MiB mixed-content fixture

Twelve additional transfers used eight lanes, both transports, and three
repetitions with compression off and automatic. Each fixture contained 75%
structured repeated text and 25% pseudorandom data, rather than only zeros.
All twelve results passed independent byte-size and SHA-256 checks.

| Transport | Compression | Median logical MiB/s | Observed range, MiB/s |
|---|---|---:|---:|
| Plain | Off | 1,378.2 | 1,312.2–1,417.6 |
| Plain | Automatic | 1,414.1 | 1,318.8–1,419.5 |
| TLS | Off | 856.9 | 444.6–1,192.9 |
| TLS | Automatic | 1,106.4 | 1,089.5–1,284.2 |

Counted SRP DATA bytes fell from **536,879,104 to 134,305,097**, approximately
**75.0% less**. This is the strongest result of this fixture. The small plaintext
speed difference is within observed variation, and the uncompressed TLS runs
varied widely; these short runs do not establish a reliable universal
compression-speed advantage. Compression is selected from sampled content
compressibility, not a full prediction of CPU-versus-network cost. Measure
`off` as well as `auto` on a fast link, especially for already-compressed files.

Raw evidence: [off JSON](../benchmarks/results/peer-compressible-off/results.json),
[off CSV](../benchmarks/results/peer-compressible-off/results.csv),
[automatic JSON](../benchmarks/results/peer-compressible-auto/results.json), and
[automatic CSV](../benchmarks/results/peer-compressible-auto/results.csv).

## Interpret the limits

The initial 128 MiB exploration was discarded: `/tmp` was memory-backed, and a
protocol revision occurred during that exploratory run. None of its throughput
numbers are used here. Final runs freeze the executable and use workspace storage.

SRP/1 `wire_bytes` counts DATA headers, encoded payloads and digest trailers.
HTTP `wire_bytes` counts delivered response bodies. Neither is a NIC packet
capture or a measurement of all TLS/TCP/IP overhead. Compression comparisons
must distinguish logical throughput from transmitted payload bytes.

No test here establishes best performance on every link, zero-copy benefit on
a physical NIC, cold-disk throughput, WAN loss recovery, or superiority to a
properly tuned mature transfer suite. For a particular deployment, run the
same file and integrity policy between its real endpoints, compare stream
counts, and include receiver synchronization in the elapsed time.
