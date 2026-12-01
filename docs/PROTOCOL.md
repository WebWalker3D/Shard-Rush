# SRP/1: ShardRush Protocol, version 1

SRP/1 is a binary file-transfer application protocol implemented by ShardRush.
It carries an upload or download over one control connection and a bounded set
of persistent data connections. It uses Linux TCP congestion control and
retransmission; it does not replace TCP or implement a new congestion controller.

This document describes the shipped implementation. The protocol is experimental,
and there is no assertion of interoperability with unrelated transfer programs.

## 1. Encoding and framing

All integers are unsigned and big endian. A string is a `u32` byte length followed
by that many bytes. Fixed byte arrays have no length prefix. Native structures,
padding, and host byte order are never transmitted. A receiver reads exact record
lengths; socket or TLS read boundaries have no significance.

Every frame begins with this 32-byte header:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | ASCII `SRP1` |
| 4 | 1 | Version, exactly `1` |
| 5 | 1 | Message type |
| 6 | 2 | Flags |
| 8 | 8 | Request/shard ID |
| 16 | 8 | Absolute file offset |
| 24 | 8 | Payload byte length, excluding this header |

The transport-wide payload ceiling is 64 MiB + 1024 bytes. Peer control messages
are further capped at 1 MiB, and DATA frames are capped by the negotiated shard
size plus Zstandard's compression bound and the 32-byte digest. Unknown versions,
types, flags, invalid lengths, truncated frames, and unexpected trailing control
bytes are errors. An error terminates the affected transfer; the implementation
does not search file data for a framing magic to recover synchronization.

Unless a message definition says otherwise, flags, request ID, and offset are
zero. No extra fields are permitted after the described payload.

## 2. Authentication and security modes

TLS 1.3 is the default for **every** connection. The client verifies the server
using its SHA-256 certificate fingerprint (`--pin`) or a CA chain and hostname/IP
(`--ca` or the system trust store). ShardRush also authenticates shared-token
possession on every control and data connection:

| Type | Name | Payload |
| ---: | --- | --- |
| 1 | CHALLENGE | Server nonce, 32 random bytes |
| 2 | AUTH | Client nonce[32], client proof[32] |
| 3 | AUTH_OK | Server proof[32] |
| 4 | ERROR | Error message bytes, at most 4096 |

The client proof is HMAC-SHA256 with the configured token as key over the exact
concatenation `"SRP1 client authentication v1" || server_nonce || client_nonce`.
The server proof uses the domain `"SRP1 server authentication v1"` with the same
nonce order. Domain strings have no NUL terminator. Proofs are compared in
constant time.

Explicit `--plain` retains the challenge but disables TLS. **Plain mode does not
encrypt file contents or protect subsequent payloads against active tampering.**
It is intended only for trusted networks. SHA-256 transfer checksums are not a
substitute for authenticated encryption.

## 3. Geometry and bounds

A transfer has a logical byte size `S` and shard size `C`. The shard count is
`S / C + (S % C != 0)`. Shard `i` starts at `i*C` and has length
`min(C, S-i*C)`. Empty files have no shards. Geometry is immutable during a
transfer, so data grants need only name shard indices.

Implementation limits:

| Property | Limit/default |
| --- | --- |
| Shard size | 4 KiB through 4 MiB; default 4 MiB |
| Shard count | At most 1,048,576 |
| Data lanes | 1–32; default maximum 8 |
| Granted shards per batch per lane | 1–32; default 8 |
| Concurrent server control transfers | At most 4 |
| Concurrent accepted server connection workers | At most 64 |
| Resume work per negotiation batch | At most 1024 records and 8 MiB of source ranges |
| File name | Visible leaf name, at most 180 bytes; no separators/traversal |

File size must also fit a nonnegative Linux `off_t`. Each worker has a bounded
buffer. An uncompressed receiver streams through 256 KiB. The sender holds at
most one raw shard and, when compressing, one bounded compressed shard. A
compressed receiver similarly holds a compressed shard and its bounded output.
Hash and state arrays use memory proportional to the bounded shard count.

## 4. Opening a transfer

After transport authentication, the first frame is OPEN for a control connection
or LANE for a data connection.

| Type | Name | Payload fields, in order |
| ---: | --- | --- |
| 10 | OPEN | mode:u8, leaf:string, shard_size:u64, initial_lanes:u32, max_lanes:u32, window:u32, compression:u8, then file_size:u64 only for upload |
| 11 | OFFER | file_size:u64, shard_size:u64, max_lanes:u32, window:u32, compression:u8, session_id[16], lane_secret[32] |
| 14 | READY | Empty |
| 15 | LANE | session_id[16], lane_secret[32], lane_index:u32 |
| 16 | LANE_OK | Empty |

Mode 1 is upload: the client supplies the source size. Mode 2 is download: the
server opens the requested regular file and supplies its size. Compression values
are 0=off, 1=on, 2=automatic. The server limits maximum lanes and batch window to
its own configured caps; it uses the client's shard size and compression mode.
The client rejects unexpected geometry or parameter changes. A fixed lane count
above the negotiated server cap is an error.

The server generates a fresh session ID and a fresh random lane secret. OFFER is
followed by resume negotiation. Only after negotiation succeeds does the server
register the session and send READY. Each data connection repeats the transport
authentication, presents its session and lane secret, and obtains LANE_OK.
Duplicate lane indices, indices at or above the negotiated maximum, and expired
sessions are rejected. The client always opens the data connections, including
for a download, so a server need not initiate a reverse connection.

With `serve --once`, the first authenticated OPEN attempt claims the one-shot
server, including an attempt rejected during negotiation or destination checks.
Additional OPEN attempts are rejected while that attempt is active; its data
lanes can still join. The server exits zero only after that attempt completes
the FINISH/COMMIT exchange. An interrupted or rejected attempt ends the server
with a nonzero exit code. Unauthenticated connections do not consume the attempt.

## 5. Strict resume negotiation

Resume is receiver-driven and happens on the control connection before READY.

| Type | Name | Payload |
| ---: | --- | --- |
| 12 | RESUME | count:u32, then `count` records of shard_index:u64 and SHA256[32] |
| 13 | RESUME_REPLY | count:u32, then records of shard_index:u64 and accepted:u8 |
| 25 | RESUME_PROGRESS | Empty progress notification; peer echoes the same empty frame |

The receiver first re-reads any locally retained candidate shard and checks its
hash against its journal hint. Only matching local data is proposed in RESUME.
The sender re-reads each proposed source range, calculates its current SHA-256,
and accepts only an exact match. The receiver trusts only accepted proposals.
An empty RESUME followed by an empty RESUME_REPLY ends negotiation. Repeated
indices and out-of-bounds records are invalid.

A nonempty batch describes at most 8 MiB of logical source ranges as well as at
most 1024 records. The sender validates both bounds before hashing any requested
source data. The receiver flushes pending candidates at either limit or when
approximately one quarter of its configured timeout has elapsed. When local
rehashing rejects candidates without producing a pending batch, it instead sends
RESUME_PROGRESS and waits for the empty echo. While preparing a reply, the source
can use the same exchange between shard hashes. Progress frames are valid only
during resume, have zero flags/ID/offset, and carry no payload. They do not accept
any bytes or terminate negotiation; only an empty RESUME batch does that.

These messages keep long aggregate resume scans from appearing idle. A single
shard hash is synchronous, so hashing one shard (up to 4 MiB), plus control
latency, must still fit the peer's `--timeout`. Use compatible timeout settings
on the two endpoints and raise the timeout for very slow storage.

No whole-file prehash is required for a fresh transfer. A resume can read many
retained shards on both hosts; that work is included in elapsed transfer time.
Filename, file size, modification time, and journal existence alone never justify
skipping a shard. A changed source with the same size can reuse only ranges that
still match; other ranges are transferred again.

## 6. Bounded data batches and verification

Each data lane is receiver-driven, regardless of which host opened it.

| Type | Name | Header fields | Payload |
| ---: | --- | --- | --- |
| 17 | BATCH | ID=per-lane sequence, offset=0 | count:u32, then shard indices:u64 |
| 18 | DATA | ID=shard index, offset=canonical shard offset | Encoded file bytes followed by SHA256[32] |
| 19 | ACK | ID=matching batch sequence, offset=0 | Same count and indices as BATCH |
| 22 | LANE_DONE | ID=matching empty batch sequence | Empty |
| 24 | BATCH_SENT | ID=matching batch sequence, offset=0 | retire:u8, exactly 0 or 1 |

BATCH sequences start at 1 and increase. A receiver obtains unassigned shards
from a shared queue and marks them assigned. The sender validates that grants are
in range, unique, and not already verified/assigned. It sends every DATA frame in
the batch in the requested order, then BATCH_SENT. The receiver consumes and
verifies those DATA frames, validates BATCH_SENT, and sends ACK. Several shards
therefore travel consecutively without a request/response round trip per shard.
The application has one bounded batch outstanding per lane; the implementation
does not claim an unlimited sliding byte window.

For raw DATA, flags=0 and payload length is exactly the logical shard length plus
32. SHA-256 covers the raw file bytes and is appended **after** those bytes. The
sender hashes while emitting the raw bytes; the receiver hashes while reading and
writing them. A shard is verified only after the trailer matches and all
positioned writes succeed. The destination is one partial file written at final
offsets; there is no concatenation pass.

For compressed DATA, flags=1 and the data portion is exactly one Zstandard frame.
The digest still covers the uncompressed original file bytes. The declared
Zstandard content size must equal the canonical shard length, decoding must
produce exactly that length, and trailing compressed frames/data are rejected.
The decoder is configured with a bounded window. Compression uses level 1. In
automatic mode a first/middle/last sample is compressed first; a full shard is
compressed only when the sample suggests a useful saving, and the encoded shard
is used only when it saves at least 5%. Explicit `on` permits expansion.

ACK means verified received bytes. It does **not** mean the file is durable.
The sender records its corresponding source hashes on ACK. A disconnected or
corrupt lane aborts the active transfer. Verified partials are preserved for a
subsequent invocation; this version does not transparently reconnect a failed
lane inside the same session.

An empty BATCH requests a graceful lane end. The sender replies LANE_DONE. For
lane retirement the sender sets the BATCH_SENT retire bit, or a local receiver
decides to retire; the receiver then sends an empty BATCH instead of granting
more work. Existing shard writes always finish before retirement.

## 7. Adaptive concurrency

Fixed `--streams N` uses the requested number, limited by missing shard count.
Automatic mode starts with up to two lanes and samples verified useful throughput
at intervals of at least one second. If enough work remains, it probes one extra
lane. If the next sample gains less than 5%, it stops growing and asks the newest
lane to retire after its current batch. Growth is capped by `--max-streams` and
the server's cap. This is a conservative local heuristic, not an assertion of
optimality or a replacement for TCP congestion control. Measurements can be
affected by cache, CPU, disk speed, RTT, and other traffic.

Because the application has a bounded batch window, the aggregate granted bytes
across lanes must be sufficient for the bandwidth-delay product to avoid an
application-level throughput cap. Expose and benchmark both window and lane
count instead of assuming more sockets are always beneficial.

## 8. Completion, manifest, and publication

| Type | Name | Payload |
| ---: | --- | --- |
| 23 | LANES_FINISHED | Empty, client to server on control connection |
| 20 | FINISH | Ordered manifest SHA256[32], sender to receiver |
| 21 | COMMIT | Same ordered manifest SHA256[32], receiver to sender |

After all client lane workers finish, the client sends LANES_FINISHED. This
barrier prevents a fast transfer from expiring the session while another
already-launched connection is still completing its handshake. The server waits
for verified completion and stopped lanes, then the barrier, before closing the
session to new lanes.

The sender checks that its open source still has the original device, inode,
size, modification time and change time before FINISH. These checks detect
ordinary source mutation; they are not filesystem snapshots and cannot guarantee
consistency against adversarial concurrent rewrites. Sources must remain stable.

The ordered manifest is:

```
SHA256(
    "SRP/1 ordered shard manifest" || 0x00 ||
    BE64(file_size) || BE64(shard_size) || BE64(shard_count) ||
    SHA256(shard_0) || SHA256(shard_1) || ...
)
```

The domain includes exactly one trailing NUL. An empty file has geometry and no
shard hashes. This is **not** the conventional SHA-256 of the complete file and
is intentionally reported as `manifest_sha256`.

The receiver compares FINISH with its own manifest, synchronizes the partial with
`fdatasync`, publishes the final name using same-directory `linkat` (which fails
if the final name already exists), and syncs the directory. It removes the
partial name and journal, syncs the directory again, then sends COMMIT. The
sender reports success only after that matching COMMIT arrives. If a connection
fails after publication but before COMMIT is delivered, the sender can report
failure even though the final file exists; an automatic retry will not overwrite
that file. This is an intentional no-overwrite ambiguity, not a successful
sender acknowledgement.

## 9. Local partials and filesystem safety

For destination `name`, the receiver uses `.name.srp.part`, `.name.srp.state`, and
`.name.srp.lock` in the same directory. The lock uses nonblocking `flock` and is
retained after completion to avoid an unlink/recreate lock race. Partials,
journals and locks must be regular files owned by the process user, with one
link, opened with `O_NOFOLLOW`. Final-name existence is checked without following
symlinks; no existing final object is overwritten. Server file access uses an
open directory descriptor and validated leaf names.

Fresh nonempty partials use native `fallocate` before data writers start; only
`EOPNOTSUPP`/`ENOSYS` fall back to the already-sized file. ENOSPC and other errors
fail early. The implementation does not use `posix_fallocate` zero-writing
emulation. Existing partials of a different size, incompatible journals, and
unsafe filesystem objects are preserved and rejected.

Journal format: ASCII `SRPST001` (8 bytes), BE64(file_size), BE64(shard_size), then
40-byte records of BE64(shard_index) and SHA256[32]. Records are appended after
verified writes under the transfer mutex. A truncated final record is discarded
on reopen. The journal is bounded to 128 MiB and is **only a hint**: neither a
journal record nor an application ACK promises crash durability. The strict
resume checks in section 5 are required even when records look valid.

The dedicated destination directory must be protected from hostile local users.
The protocol's advisory lock coordinates ShardRush processes; it cannot prevent
an unrelated process with directory-write permission from changing temporary
names or file contents.

## 10. Metrics and limits

Final JSON includes direction, logical `bytes` (`logical_bytes` is an alias),
`wire_bytes`, `resumed_bytes`, elapsed `seconds`, logical `mib_per_second`, number
of successfully joined `streams`, and `manifest_sha256`. `wire_bytes` counts DATA
frame headers, encoded data, and digest trailers. It excludes authentication,
other control messages, TLS/TCP/IP headers, and retransmissions; it is not an
interface byte counter. Streams counts all successfully opened lanes, including
a probe later retired. On resume, logical MiB/s includes bytes validated and
reused; report resumed bytes alongside that rate.

Client elapsed time begins before opening the source/connecting and ends after
durable completion acknowledgement (or after sending that acknowledgement for a
download). It includes resume hashing, native preallocation, compression, and
sync costs. TCP packet acknowledgements, socket send completion, and verified
application ACKs cannot substitute for COMMIT.

The current scheduler is single-file, with moderate bounded batches and a shared
work queue. It does not implement sparse-hole preservation, directory sync,
multi-source transfer, packet-level FEC, custom UDP, or a new transport algorithm.
Performance must be measured against equivalent security, verification, storage,
and durability contracts on the actual hosts and network.
