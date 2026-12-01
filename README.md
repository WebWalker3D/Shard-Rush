# Shard Rush

**A native Linux file-transfer tool with its own SRP/1 wire protocol.**

Shard Rush sends and receives large files across concurrent, dynamically
assigned lanes. It verifies each shard, resumes interrupted work, and
reports success after the receiver synchronizes and publishes the result.
It also accelerates compatible public HTTP/HTTPS downloads with validated
byte-range requests.

**Status:** experimental 0.1.0 reference implementation. The protocol and
implementation are new. Local integration and performance evidence are in
this repository; real WAN superiority has not been established.

Copyright (c) 2026 Blaine Bouvier · **CPAL-1.0** ·
[License](LICENSE) · [Attribution](NOTICE)

## What SRP/1 does

- Defines binary message framing, transfer negotiation, lane binding,
  scheduling, verified acknowledgments, resume exchange and final commit.
- Starts fresh peer transfers without hashing the entire file first.
- Assigns batches from a shared work queue, so faster lanes receive more work.
- Pipelines multiple shards per lane to reduce acknowledgment stalls.
- Hashes original shard bytes with SHA-256 and validates digest trailers.
- Uses TLS 1.3 by default, certificate verification/pinning, and a shared token.
- Optionally compresses shards with Zstandard; automatic mode samples first.
- Writes directly to file offsets, with bounded buffers and no shard-file
  reassembly pass.
- Revalidates saved partial data and current source ranges before resuming.
- Publishes without overwriting existing files; final success follows a file
  flush and parent-directory synchronization.

SRP/1 is an **application protocol over TCP**, with its own messages and
transfer state machine. Linux supplies transport reliability and congestion
control. The executable does not wrap rsync, scp or aria2. Public servers
use the separate HTTP adapter; they do not need SRP/1 installed.

## Build on Linux

Debian/Ubuntu build dependencies:

```bash
sudo apt-get install build-essential pkg-config libssl-dev libcurl4-openssl-dev libzstd-dev python3
git clone https://github.com/WebWalker3D/Shard-Rush.git
cd Shard-Rush
make -j"$(nproc)"
make test
```

Requirements: a C++17 compiler, OpenSSL 3, libcurl 7.85 or newer, Zstandard,
POSIX/Linux interfaces, and Python 3.10+ for tests. Build uses only installed
libraries; no dependency downloads occur during `make`.

Run directly as `./build/shardrush`, or install for your user:

```bash
install -Dm755 build/shardrush "$HOME/.local/bin/shardrush"
shardrush version
```

The binary links to your system libraries. Build locally when your Linux
distribution cannot run a binary compiled on a newer distribution. No
root privileges are needed to run transfers.

## Send a file between two machines

### 1. On the receiving machine

```bash
mkdir -p incoming
shardrush keygen --cert server-cert.pem --key server-key.pem --token-file shared-token.txt

shardrush serve --dir ./incoming --host 0.0.0.0 --port 8737 \
  --cert server-cert.pem --key server-key.pem --token-file shared-token.txt
```

`keygen` prints a certificate SHA-256 fingerprint. Copy that fingerprint
and the shared token securely to the sending machine. Keep the private key
on the server. The shared token authorizes reading and writing files in
the served directory, so use a dedicated directory and share it only with
the intended peers. Allow TCP port 8737 between the machines if required.

### 2. On the sending machine

```bash
shardrush send ./model.gguf RECEIVER_IP \
  --port 8737 --token-file ./shared-token.txt --pin SERVER_FINGERPRINT \
  --streams auto
```

Use `--name other-name.gguf` to choose a different destination filename.
The final file appears in `incoming` only after successful verification and
publication. Existing destination files are never silently overwritten.

### 3. Pull a file instead

With a server already serving a directory containing the file:

```bash
shardrush receive SERVER_IP model.gguf --output ./model.gguf \
  --port 8737 --token-file ./shared-token.txt --pin SERVER_FINGERPRINT
```

Both machines use the same executable. `serve` accepts pushes and supplies
pulls. Plain filenames are served; remote directory traversal is refused.
Add `--once` to serve exactly one authenticated OPEN attempt and exit; a failed
attempt returns a nonzero status.

### Resume

Rerun the same send/receive command. Keep the hidden partial and journal
files until completion. Completed ranges are rehashed locally and checked
against the source before they can be skipped. The first resume stage may
therefore spend time reading local disk even when it sends few bytes.

The source must stay unchanged throughout a transfer. Use a snapshot or
an immutable copy for data that another process is actively modifying.

## Download a public file

```bash
shardrush download 'https://example.org/large-file.bin' \
  --output large-file.bin --streams auto
```

When the publisher provides a conventional SHA-256, supply it:

```bash
shardrush download 'https://example.org/large-file.bin' \
  --output large-file.bin --sha256 EXPECTED_SHA256 --streams 4
```

The downloader probes range support, validates exact byte offsets and
representation identity, and falls back to one stream when safe sharding
is unavailable. It does not trust an `Accept-Ranges` header alone. HTTPS
certificate verification stays enabled. Saved ranges are rehashed before
reuse. See [HTTP behavior](docs/HTTP.md).

## Measured results

Local 1 GiB tests reached a median **1,436 MiB/s with TLS and four lanes**,
compared with **530 MiB/s with one lane**, including verification and final
receiver synchronization. Eight plaintext lanes reached **1,638 MiB/s**.
These are same-host loopback measurements with warm source cache on the
workspace filesystem, not physical-network claims.

In a separate HTTP fixture capped at 4 MiB/s per connection, a 32 MiB download
took a median **2.07 s with four Shard Rush requests** versus **8.05 s with curl**.
[Raw results, methodology and limits](docs/BENCHMARKS.md).

## Tune for your path

The defaults are starting values. Measure complete transfer time on the
actual machines and storage. More streams can increase CPU use or slow a
busy disk without increasing throughput.

```bash
shardrush send ./model.gguf RECEIVER_IP \
  --token-file ./shared-token.txt --pin SERVER_FINGERPRINT \
  --streams 4 --chunk-size 4MiB --window 8 --compression off --json
```

| Option | Purpose |
|---|---|
| `--streams auto` | Adjust active parallelism from observed useful progress |
| `--streams N` | Fixed lanes/requests for reproducible tuning |
| `--max-streams N` | Automatic concurrency ceiling; default 8 |
| `--chunk-size 4MiB` | Independently verified/resumable piece size |
| `--window 8` | Peer shards per batch; increases application work in flight |
| `--compression auto` | Sample before selecting Zstandard for a peer shard |
| `--compression off` | Useful for already-compressed media, archives and many models |
| `--congestion NAME` | Select an available Linux TCP algorithm per peer socket |
| `--timeout SECONDS` | Bound operation stalls |
| `--json` | Machine-readable final metrics on stdout |
| `--quiet` | Suppress progress output |

The application leaves kernel TCP buffer autotuning in place. It does not
change system-wide sysctls. A congestion algorithm must already be available
in the kernel to be selected.

`--plain` explicitly disables TLS for trusted-network tests. It retains
token challenge authentication and corruption detection, but does not
encrypt content or protect the payload from an active network attacker.
Always distinguish plain and TLS measurements.

## Tests and benchmarks

```bash
make test
python3 benchmarks/run.py --help
```

Tests use real local client/server processes and independent conventional
file hashes. They cover boundary sizes, parallel push/pull, TLS, rejected
credentials, interrupted transfers, resume and malformed HTTP responses.
The final local gate passed 17 native checks and 50 integration tests;
see [release validation](docs/VALIDATION.md).
The benchmark harness generates fixtures outside the timed interval and
records multiple repetitions with the same verification/durability policy.

Read [measured results and limitations](docs/BENCHMARKS.md),
[protocol specification](docs/PROTOCOL.md), and
[research decisions](docs/RESEARCH.md). Loopback results are local software
measurements and do not prove which tool wins on your WAN.

## Scope

This release transfers one regular file per command. It does not implement
directory synchronization, metadata/ACL preservation, automatic NAT
traversal, a GUI, or a new UDP congestion-control algorithm. It has not had
an independent security audit. File hashes describe bytes; the peer
`manifest_sha256` is an ordered protocol manifest hash, not the conventional
SHA-256 of the whole file. HTTP `sha256` is the conventional file hash.

## License

Original project code is licensed under the **Common Public Attribution
License Version 1.0 (CPAL-1.0)**. See [LICENSE](LICENSE) and the completed
source/attribution notices in [NOTICE](NOTICE). Dependencies keep their own
licenses; see [THIRD_PARTY.md](THIRD_PARTY.md).
