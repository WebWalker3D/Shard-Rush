# SRP/2 peer protocol

Shard Rush 0.2.0 implements SRP/2 for Linux peers. The receiver can construct
each shard using a mixture of new bytes, compressed bytes, zeros, verified
earlier output, and matching bytes from a previous file. A previous file is
optional. SHA-256 covers the original bytes of every shard regardless of its
representation on the wire.

## Starting a session

Connections begin with the TLS 1.3 and shared-token authentication described in
the [SRP/1 specification](PROTOCOL.md). The bootstrap frames use the existing
32-byte SRP1 envelope. An SRP/2-capable server starts its 32-byte challenge
with the eight bytes `53 52 50 32 00 43 41 50` and follows them with 24
cryptographically random bytes. Both HMAC proofs cover the entire challenge.
The client reads the capability after checking the server proof. A released
0.1.0 client can use that challenge normally. A server limited to version 1
uses the original random challenge. Shard Rush 0.3.0 servers also write
`54 49 4C 45 53 00 00 01` (`TILES`, two zero bytes, 1) in challenge bytes 8
through 15 to advertise anchored basis tiles. The remaining 16 bytes stay
random. A 0.2.0 client compares only the first eight bytes.

The default client chooses the highest shared version. Explicit version 2
requires the advertised capability. Explicit version 1 selects the legacy
wire protocol. A client that requests a local basis also requires version 2.
A server can limit accepted sessions with the same `--protocol` option.

### One-round-trip handshake (Shard Rush 0.3.0)

A 0.3.0 client offers the TLS ALPN protocol `shardrush/3`. A 0.3.0 server
selects it; a released server ignores it, and both peers then use the
challenge exchange above. With `shardrush/3` selected:

- Each side computes 32 bytes from the TLS exporter with label
  `EXPORTER-shardrush-token-binding` and no context. The client proof is the
  token HMAC-SHA256 of `SRP fast client authentication v1` followed by that
  value; the server proof uses `SRP fast server authentication v1`. The
  exporter is unique to the TLS session, so it replaces the server challenge.
- The client sends FAST_PROOF (type 30, 32-byte payload, SRP1 envelope) and its
  first frame (OPEN2 or LANE2) without waiting. The server checks the proof,
  answers FAST_PROOF_OK (type 31, its proof), and then reads the first frame.
  The client verifies FAST_PROOF_OK before it reads any reply.
- OPEN2 bit 3 marks a one-round-trip open, allowed only on such a connection.
  After the flags byte the client appends the session id (16 bytes), the lane
  secret (32 bytes), and a u8 that is 1 when a pulling client holds a saved
  journal. The server uses that session, echoes it in OFFER2, and rejects an id
  already in use. A pull whose byte is 0 skips PULL_STATE2, so OFFER2 and READY
  travel together.
- Because the client named the session, its lanes may send LANE2 as soon as
  their own TLS handshake completes. The server holds such a lane for up to 10
  seconds until the session is registered, which happens after any resume
  negotiation and before READY. The reference client announces early only the
  lanes it starts immediately, since the server hands work to every lane.

Plain (`--plain`) connections keep the challenge exchange.

### QUIC transport (optional, experimental)

`--transport auto` or `--transport quic` carries the same frames over QUIC
(RFC 9000) on the UDP port with the same number. It needs OpenSSL 3.5 or newer
on both peers; `shardrush version` prints `peer QUIC yes` when built with it.
A server listens for QUIC only with `--transport auto` or `quic`. Each lane and
the control channel is its own QUIC connection with one bidirectional stream,
so every lane keeps its own congestion control, as TCP lanes do. QUIC requires
ALPN `shardrush/3` and therefore always uses the one-round-trip handshake.
With `auto` the client starts QUIC and, if it is not connected within 250 ms,
races TCP and keeps whichever connects first; each lane decides separately.

The default is TCP. OpenSSL 3.5's QUIC moved a single 16 MiB stream at
0.6 MiB/s over a real 119 ms path where TCP moved 3 to 4 MiB/s, and its
handshake took about three round trips. On a simulated 120 ms path a 64 MiB
upload took 29.7 s over QUIC and 6.4 s over TCP. On a real transatlantic path
(see [BENCHMARK.md](../BENCHMARK.md)), QUIC pulls completed but every 256 MiB
QUIC upload failed after about 125 s with a QUIC protocol shutdown, publishing
nothing. QUIC is experimental and suits short paths or networks where only UDP
passes.

The reference server keeps every QUIC object on one thread, which relays each
stream to a worker through a local socket pair. OpenSSL 3.5 stalled for seconds
when several threads used connections of one listener concurrently.

Unless specified below all fields follow SRP/1 integer, string and header
encoding. The following messages have zero flags, id and offset.

| Message | Envelope | Payload and effect |
|---|---|---|
| OPEN2 (26) | SRP1 | SRP/1 OPEN fields, followed by a u8 bit mask. Bit 0 means the pulling client has a local basis. Bit 1 means the client requested a single fixed lane. Bit 2 offers anchored basis tiles; a client sets it only after the server advertised them. |
| OFFER2 (27) | SRP2 | SRP/1 OFFER fields, followed by a u8 bit mask. Bit 0 enables basis advertisements. Bit 1 requests upload resume negotiation. Bit 2 selects data on the control connection. Bit 3 selects anchored tiles (TILES frames and BASIS_RANGE). The server sets it only when the client offered bit 2 and a basis is in use. |
| PULL_STATE2 (29) | SRP2 | One byte, 0 for fresh work or 1 if the pulling receiver has saved ranges to validate. |
| LANE2 (28) | SRP1 | Same session id, secret and lane index as LANE. The server checks that the session uses version 2 and allows separate lanes. LANE_OK and following frames use SRP2. |

The client switches its control channel immediately after sending OPEN2 and its
lane after sending LANE2. Version-2 envelopes replace the four-byte magic with
`SRP2` and write `2` in byte 4. Other header fields retain their positions.
Unknown flags and invalid mode combinations are rejected. The server switches
before reporting errors on a recognized version-2 OPEN or LANE.

The upload receiver offers resume only when the journal has hints to validate.
The pull receiver reports this after opening its output. When needed, both peers
run SRP/1's bounded, two-sided rehash exchange using version-2 envelopes. An
existing SRP/1 partial with matching geometry can supply hints. Each accepted
range must agree with both the journal and current source. READY follows
negotiation. A fresh upload avoids the empty resume exchange entirely.

## Sending work and completing it

A transfer with at most one shard, a fixed single requested lane, or a
negotiated ceiling of one uses the already authenticated control connection.
An empty or entirely resumed file goes directly to completion. Larger
multi-lane transfers retain one control channel and independently authenticated
lanes.

The receiver allocates disjoint shards from the shared queue and sends numbered
BATCH grants (type 17). Sequence numbers on each lane begin at 1 and increase
by one. The reference receiver queues up to three nonempty grants on a fresh
lane, so the sender continues after a batch without waiting for its round-trip
acknowledgement. With 0.2.0 basis advertisements a lane uses one outstanding
grant, since the receiver sends that batch's signatures after the grant. With
anchored tiles the TILES frame follows each grant immediately, so a lane
queues up to eight grants while its unacknowledged TILES frames total under
48 KiB. That bound keeps both peers from blocking on writes at the same time.
Senders process grants in order and impose no queue limit of their own.
Scheduling divides the remaining work among the maximum number of lanes and
respects the configured window, so lanes added later still find work.

The adaptive client opens up to four lanes' TCP, TLS and token handshakes in
parallel with the control connection, and closes any it does not use. It
starts with two lanes, or four when anchored tiles are negotiated, and doubles
them while each step adds at least 10% throughput. It judges fresh transfers by
kernel TCP byte counters and basis transfers by verified file progress. Each
step settles for at least 0.5 s or four round trips and is measured over at
least 2 s or four round trips. Surplus lanes drain when a step does not help. A retiring lane finishes
its outstanding grants before closing.

For each grant, the sender and receiver use [BASIS and RECIPE frames](SRP2-WIRE.md).
The sender then sends BATCH_SENT (24), carrying the grant sequence and the
single-byte retirement hint. The receiver verifies and writes the batch before
issuing completion. An empty terminal BATCH acknowledges preceding work on
that lane. LANE_DONE (22) echoes that final sequence. Separate-lane mode also
sends LANES_FINISHED (23) on the control channel. Inline mode proceeds directly
to FINISH. Errors stop the transfer and leave reusable journal entries for a
subsequent command.

The ordered SHA-256 manifest starts with ASCII `SRP/2 ordered shard manifest`
followed by one NUL, the three big-endian u64 fields (file size, shard size,
shard count), and the ordered 32-byte shard hashes. The sender checks that the
open source remained stable and sends FINISH (20). The receiver checks the
manifest, checks the selected basis if present, synchronizes the output,
publishes it with no overwrite, synchronizes the directory, cleans up the
partial state and acknowledges with COMMIT (21). Conventional whole-file
SHA-256 in the benchmark is an independent check of the released binary.

## Files and availability

The receiving operator selects `--basis PATH` on `serve` for uploads or on
`receive` for pulls. This local path never goes on the wire. A configured
server basis shares the advertised tile lengths and SHA-256 fingerprints with
authenticated uploaders. Select files appropriate to share with token holders.
The basis is opened read-only, must be a regular file, and must remain stable.
A shorter or longer basis is allowed. A missing basis path is an error. Use
a new output name for a new revision.

SRP/2 creates a sized sparse partial and allocates storage as the output
requires. Whole-zero shards use hole punching when supported, including when
stale data already occupies the range. A filesystem that cannot punch holes
uses explicit zero writes. Filesystem-reported source holes can skip reads.
A dense file can encounter an out-of-space error during reconstruction.
Journal rehashing and publication retain the same integrity guarantees.

Basis matches are limited to the current grant, or with anchored tiles to
tiles advertised so far in the transfer, which include 1 MiB on each side of
every granted shard. A file-wide rearrangement can therefore need substantial
literal traffic. A dense first copy of unrelated
pseudorandom or encrypted bytes will send roughly the file size. Public HTTP(S)
downloads use the existing [HTTP adapter](HTTP.md). The new peer protocol
requires a Shard Rush endpoint on both sides.

## Prior work and design decisions

Tridgell and Mackerras showed how a previous destination file permits economical
remote updates. Gear-based content-defined cuts can realign after an insertion.
The SRP/2 encoder uses this idea only for basis-enabled batches. Fresh transfers
use a fixed grid with cheap sample lookups followed by exact comparison.
Restricting an index to one grant lets the first data travel before scanning
the full file and puts a fixed ceiling on metadata. The tradeoff is reduced
reuse across distant parts of a file. The distinct contribution here is the
wire design and its negotiation and scheduling across lanes. See the
[rsync technical report](https://rsync.samba.org/tech_report/) and
[FastCDC paper](https://www.usenix.org/conference/atc16/technical-sessions/presentation/xia).

Linux describes filesystem-dependent extent reporting and the behavior of
deallocating whole blocks. These rules motivate both the sparse shortcut and
its fallback. See [lseek(2)](https://man7.org/linux/man-pages/man2/lseek.2.html)
and [fallocate(2)](https://man7.org/linux/man-pages/man2/fallocate.2.html).

## Validation

The 0.2.0 release candidate passed 17 native transport checks and 61 Python
tests. Eleven of the Python cases exercise SRP/2 through the CLI, including
TLS, basis reconstruction, shifted bytes, stale partials, sparse output, bad
recipes, compression, interrupted resume and no overwrite. Separate TLS
interoperability runs verified both push and pull for 0.1.0 to 0.2.0, 0.2.0 to
0.1.0, and 0.2.0 to 0.2.0. Requiring version 2 against a released 0.1.0 server
failed before creating an output file.

[Interoperability results](../benchmarks/results/srp2/interop.json) ·
[Benchmarks and environment](SRP2-BENCHMARKS.md) ·
[Regression tests](../tests/test_srp2.py)
