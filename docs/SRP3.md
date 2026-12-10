# SRP/3: transfer intelligence (0.4.0)

SRP/3 is an explicit opt-in TCP peer protocol; TLS 1.3 is the default. Use
`--protocol 3` on a client and the server's default auto mode or
`--protocol 3`. Auto clients intentionally keep SRP/1–2 negotiation for
compatibility; explicit SRP/3 requests never downgrade. SRP/3 rejects
QUIC/auto carrier mode. This is not a WAN-performance or independent
security-audit claim.

## Bootstrap and frames

Authentication, exporter-bound fast proof, and the SRP1 bootstrap are unchanged.
OPEN3 (32) has the same payload as OPEN2; OFFER3 (33) has the same payload
as OFFER2; LANE3 (34) has the same payload as LANE2. Immediately after
sending/receiving OPEN3 or LANE3, the peers use SRP3 magic and version 3
in the common 32-byte envelope. All remaining SRP/2 frame types and recipe
semantics are retained, except WAIT3 and COMMIT below. Fast-open control
sessions work, but SRP/3 does not announce lanes before the OFFER.
Malformed versions, unnegotiated carriers and unknown frames are rejected.

## Scheduler and recovery

The receiver owns all shard leases. A shard is missing, assigned to exactly
one lane, or verified; a verified shard is never written again. An EWMA of
verified useful bytes per grant and locally observed TCP RTT controls bounded
batch size, with the same configured window, lane and tile budgets.
The last two shards per potential lane use one-shard grants and one outstanding
grant. A lane without work stays available rather than retiring early.
WAIT3 (35) has zero flags, id, offset and length; it may be emitted by an
idle receiver while other lanes finish. It does not advance grant sequence
or acknowledge anything. Empty BATCH terminates the lane normally.

A TCP timeout, closed connection, syscall failure or TLS unexpected EOF can
abandon a data lane. Only after its worker unwinds, the receiver returns
that lane's unverified shard IDs to the queue. Each ID has at most four
attempts per session. The source records its shard hash before writing the
recipe, and repeated source grants must retain that hash. The receiver
journals each shard only after reconstruction, SHA-256 verification and
write. A lost lane mid-batch therefore retains already verified shards.
A fatal frame/recipe/hash/disk/authentication error aborts the transfer.
No overlapping receiver writes or unauthenticated retry messages are allowed.
If every usable lane fails, or the control connection is lost, rerun the
command to revalidate saved partials. Inline transfers retain durable resume.
Unlike torrent endgame duplication, this version does not speculatively
send the same shard on live lanes. The adaptive lane-count probe may stop
adding lanes but SRP/3 retains opened lanes for recovery until completion.

## Manifest and completion

Let H be SHA-256. Each leaf is H(0x00 || uint64be(shard index) || shard hash).
Each parent is H(0x01 || left || right), duplicating an odd final node.
The empty tree is H(0x02). The final manifest is H(ASCII
"SRP/3 merkle manifest" || NUL || uint64be(file size) ||
uint64be(shard size) || uint64be(shard count) || tree root).
The sender and receiver independently compute it from their shard hashes and
compare it in FINISH (32 bytes) and COMMIT. It is not conventional file SHA-256.
Proof exchange and trusted upfront roots for random access are future
features, not implemented in this revision.

COMMIT is 88 bytes: root, then seven big-endian u64 values: receiver-accounted
wire bytes, literal bytes, basis bytes, repeat bytes, zero bytes, reassigned
shards and recovered lanes. Source validates the root, logical byte totals
and retry bounds. Wire accounting includes verified recipe frames and
basis metadata; it excludes incomplete recipes and transport framing,
so it is not total network traffic after a fault. Receiver performs
existing fsync/no-replace/directory sync before COMMIT.
Resume format and SRP/2 basis reuse remain unchanged. There is no
partial-file publication or automatic execution of received data.

## Validation and future work

Test TLS push/pull, empty and odd tree, independent SHA-256/root,
basis reuse, one broken lane recovery in both directions, integrity
failure and forced old protocol rejection alongside legacy tests.
Benchmark cold dense, sparse, shifted basis, slow-tail and lossy WAN
against SRP/2 under identical parameters before enabling SRP/3 in auto.
Future: authenticated Merkle proof exchange, priority ranges with explicit
partial access, congestion-fair speculative endgame duplication, sub-shard
checkpoints, adaptive concurrency retirement, multi-source and QUIC.
