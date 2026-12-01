# Shard Rush on real networks

Measured 2026-12-01. These runs compare Shard Rush with `scp` and `rsync`
between real machines on real networks. The earlier
[SRP/2 benchmark report](docs/SRP2-BENCHMARKS.md) used a single host with a
shaped loopback relay instead.

Raw results: [internet path](benchmarks/results/wan/v100-to-fsn-internet.json) ·
[VPN path](benchmarks/results/wan/vm130-openvpn.json) ·
Harness: [`benchmarks/wan_compare.py`](benchmarks/wan_compare.py)

All 132 transfers were timed and then checked separately with SHA-256 and
length at the destination. 131 passed. One SRP/2 transfer aborted, and no file
was committed for it (see [Failures](#failures)).

## Summary

- **New files over the internet:** SRP/2 with 8 streams pulled 256 MiB in
  **5.4 s**, against 20.4 s for rsync and 21.6 s for scp: **3.75×** faster
  than rsync and **3.98×** faster than scp. Pushes in the other direction gained much less: the best
  Shard Rush push was about **1.25×** faster than rsync.
- **Revisions over the internet:** rsync was **2.2–2.8×** faster than SRP/2,
  because SRP/2 sent more bytes. For the scattered edits it sent 1.8 MB against
  rsync's 1.2 MB. For the 137-byte insertion it sent 6.1 MB against 0.18 MB,
  about 34× more. Both were about 5–15× faster than scp, which resends the
  whole file.
- **Through a slow VPN:** every tool hit the same ~4 MiB/s tunnel ceiling on
  new files. On revisions, SRP/2 was slightly faster than rsync despite sending
  more bytes.
- **`--streams auto` is conservative on long paths:** on the internet path it
  settled on 3 streams, and a fixed `--streams 8` pulled 1.6× faster.

## Path A: internet, US cloud host ↔ German dedicated server

| Endpoint | Details |
|---|---|
| Client | A rented cloud GPU container in the United States (Vast.ai). Ubuntu 24.04, overlay filesystem. It was also serving a production inference workload during the run. |
| Server | A Hetzner dedicated server in Falkenstein, Germany. Intel Core i5-13500, Debian 13, ext4, kernel 7.0, CUBIC congestion control. |
| Network | Public internet, no VPN. Shard Rush connected directly to the server's public IP over TLS 1.3. scp/rsync used SSH to the same address. |

"Push" means US → Germany and "pull" means Germany → US. Each row gives the
median of three runs on 256 MiB files, with the range in brackets.

### New file (256 MiB of pseudorandom data)

| Tool | Push, s | Pull, s |
|---|---:|---:|
| scp | 23.88 (22.43–24.61) | 21.64 (21.63–21.88) |
| rsync | 21.47 (20.55–42.68) | 20.38 (20.27–20.46) |
| Shard Rush 0.1.0 (SRP/1), `--streams auto` | **17.16** (16.01–22.97) | 8.62 (7.58–9.02) |
| Shard Rush 0.2.0 (SRP/2), `--streams 1` | 25.99 (24.93–31.08) | 12.97 (12.95–13.09) |
| Shard Rush 0.2.0 (SRP/2), `--streams auto` | 19.44 (19.09–23.68) | 8.74 (8.66–8.77) |
| Shard Rush 0.2.0 (SRP/2), `--streams 8` | 18.09 (14.37–18.69) | **5.44** (5.41–5.51) |

The best pull reached 47 MiB/s. Parallel TCP connections gained the most here:
on a long path, one connection cannot fill the link. Pushes from the cloud host
gained much less, which suggests its upstream capacity was the limit. Automatic
mode used three streams in both directions.

### Revision, sparse image

The receiver already held the previous 256 MiB version. rsync received it at
the destination name. SRP/2 received it as `--basis`.

| Workload | scp, s | rsync, s | SRP/2 auto, s | Bytes sent, rsync → SRP/2 |
|---|---:|---:|---:|---:|
| 1 MiB of scattered edits, push | 22.27 | **1.46** | 4.14 | 1.23 MB → 1.84 MB |
| 1 MiB of scattered edits, pull | 21.71 | **1.99** | 4.31 | 1.23 MB → 1.84 MB |
| 137 bytes inserted at 1 MiB, push | — | **2.07** | 4.84 | 0.18 MB → 6.13 MB |
| 1 GiB sparse image (12 MiB of data), push | — | **3.67** | 6.17 | 12.6 MB → 12.6 MB |

## Path B: home Wi-Fi over OpenVPN ↔ datacenter VM

| Endpoint | Details |
|---|---|
| Client | A Fedora 44 laptop on 802.11ac Wi-Fi, btrfs. |
| Server | A 4-vCPU Ubuntu 26.04 VM in Falkenstein, ext4, behind a pfSense edge. |
| Network | OpenVPN over UDP to the pfSense edge. The round trip measured 119 ms. scp/rsync opened a fresh SSH connection for every transfer. |

The tunnel capped single transfers at about 4 MiB/s in both directions. Each
row gives the median of three runs on 128 MiB files, with the range in brackets.

| Workload | scp, s | rsync, s | SRP/1 auto, s | SRP/2 auto, s | SRP/2 8 streams, s |
|---|---:|---:|---:|---:|---:|
| New file, push | 31.36 | **29.82** | 33.16 | 33.41 | 31.20 |
| New file, pull | 32.51 | 27.77 | 32.98 | 29.88 | **25.97** |
| 1 MiB of scattered edits, push | 31.40 | 3.22 | — | **2.89** | — |
| 1 MiB of scattered edits, pull | 31.74 | 6.18 | — | **5.86** | — |
| 137 bytes inserted, push | — | **2.77** | — | 2.91 | — |
| 1 GiB sparse image (12 MiB of data), push | — | **5.46** | — | 7.66 | — |

SRP/2 with one stream took 32.75 s to push and 28.07 s to pull. For the
scattered edits, SRP/2 sent 2.23 MB against rsync's 1.34 MB. For the insertion
it sent 3.01 MB against 0.14 MB. On this link, extra streams could not add
capacity, and the volume difference cost little time.

## Method

- **Matched settings.** Both Shard Rush versions used TLS 1.3 with a pinned
  certificate, token authentication, automatic Zstandard compression and
  default shard and window sizes. SRP/2 runs were forced with `--protocol 2`.
  The fixed-stream rows used `--streams 1` or `--streams 8`.
- **Same files for every tool.** Each fixture was generated deterministically
  on the client, uploaded before timing, and checked by hash on both endpoints.
  The edit fixture replaces sixteen 64 KiB segments spread across the file. The
  shift fixture inserts 137 bytes at offset 1 MiB. The sparse image has three
  4 MiB pseudorandom extents and holes everywhere else.
- **What the time covers.** Timing runs from client process start to
  successful exit. For Shard Rush that includes the TLS handshake, basis
  scanning, shard verification and the receiver's durable commit. The server
  starts before timing. The SHA-256 check of the destination is not timed.
- **SSH handshake.** On path A, scp/rsync reused an already-authenticated SSH
  connection, so their times exclude the handshake that Shard Rush's TLS times
  include. On path B every scp/rsync run opened a new SSH connection.
- **Tool options.** rsync ran with `-I --no-whole-file --stats`, plus `-S -z`
  for the sparse image. scp ran with defaults.
- **Order.** Scenario order was shuffled for each repetition, and tool order
  rotated, so no tool always ran first or last.
- **Byte counts.** Shard Rush byte counts are its own `wire_bytes` report.
  rsync counts are its `--stats` totals for both directions, excluding SSH
  framing.
- **Caveats.** Page cache was not controlled. Both paths carried other
  traffic. The internet client was a shared, busy cloud host. The executables
  were built from commit `c97ba60` (0.2.0) and `5daafeb` (0.1.0).

## Failures

One SRP/2 push on path B (`--streams 8`) stopped with
`source changed during transfer; no destination committed`. Nothing modified
the file. The source-identity check also compares ctime, and btrfs can update
ctime without a data change, so this is probably a false positive. It is
unconfirmed. The other 131 transfers passed verification.

## Reproduce

Run from the client. The remote host needs SSH access and an open TCP port for
the Shard Rush server.

```bash
python3 benchmarks/wan_compare.py --remote user@SERVER \
  --v1 path/to/shardrush-0.1.0 --v2 build/shardrush \
  --size-mib 256 --sparse-mib 1024 --reps 3 \
  --output benchmarks/results/wan/my-path.json
```

`--ssh-option` passes extra `ssh -o` settings. `--reuse-ssh` runs scp/rsync
over the harness's persistent SSH connection. `--only fresh:pull,edit:push`
limits the scenarios. The harness removes its remote run directories after each
trial. The uploaded fixtures stay under `--remote-dir` until you delete them.
