# SRP/2 data frames

The receiver grants a bounded ordered list of shards to a lane. Each shard has
an id, a target offset, and an exact logical length. The existing authenticated
session supplies those values to both endpoints. All integers below are
unsigned and big-endian. The SRP/2 frame envelope is 32 bytes. A basis session
uses either per-shard basis advertisements (type 42, the 0.2.0 format) or,
when both peers negotiate it, content-anchored tile windows (type 44). Every
session uses reconstruction recipes (type 43).

## Basis advertisements (type 42)

When the receiver opts into a local basis, the receiver advertises one frame
per granted shard, in grant order, before the sender writes the first recipe.
The header carries that shard's id and offset, with flags zero. The payload is
a sequence of 36-byte records, each containing a u32 length followed by the
SHA-256 of those bytes. An empty frame advertises no basis bytes for the
shard. Fresh transfers omit the advertisement phase entirely.

Records partition the part of the granted byte range available in the basis,
starting at the granted offset. The first record starts at displacement zero.
Subsequent records start at the sum of prior lengths in that shard. An
advertisement may end before the shard ends (for example at basis EOF).
Records have length 1 through 131072. Only the last record may be shorter
than 16384. The receiver assigns consecutive zero-based record ordinals
across the entire batch, in grant/record order.

The reference encoder chooses boundaries using a deterministic Gear hash. For
each new tile, skip the first 16384 bytes, initialize a 64-bit accumulator to
zero, and for each subsequent byte at index `i` compute
`h = (h << 1) + G[byte]` modulo 2^64. Cut just after that byte when
`(h & 0x7fff) == 0`, or at 131072 bytes, or at end of range. Every shard
starts a new partition. To generate the 256-entry table, start at zero and
emit 256 successive outputs of the SplitMix64 generator with increment
`0x9e3779b97f4a7c15` and mixing constants `0xbf58476d1ce4e5b9` and
`0x94d049bb133111eb` (the exact code is in `src/srp2.cpp`).

The sender can match a tile anywhere in the advertised batch using its digest
and length. This permits resynchronization after inserted or deleted bytes.
The receiver always validates the digest of the reconstructed output shard.
Modified or corrupted basis bytes which change the reconstructed shard cause
the operation to fail. The reference implementation requires a stable basis.
It reads only the granted windows from that file, so shifts beyond the batch
or a missed boundary can lead to more literal bytes.

## Anchored tile windows (type 44)

Peers use this frame instead of type 42 only after negotiating anchored tiles
(see [SRP/2](SRP2.md)). The receiver sends exactly one frame per nonempty
grant, immediately after that grant's BATCH frame, so the sender reads it
before the grant's first recipe without waiting a round trip. Its header
carries the first granted shard's id and offset, with flags zero. The payload
is a u32 window count, then for each window a u64 basis offset of its first
tile, a u32 tile count, and that many 14-byte records. A record holds the tile
length minus one as a u16, followed by the first 12 bytes of the tile's
SHA-256. Tiles in a window are contiguous from the window offset. Window
offsets never decrease. A frame may contain no windows.

Advertisements accumulate for the whole transfer. A BASIS_RANGE operation may
read any range inside a tile that the receiver advertised on any lane before
that recipe arrived. The sender may use tiles received on any of its lanes.

The reference receiver advertises, for each granted shard, every tile that
starts between 65536 bytes before the shard and the shard's end, unless it
already sent that tile on the same lane. It also advertises tiles starting
within 1 MiB on each side of the shard that it has not sent on any lane. Each
basis region is hashed once per transfer. Tile boundaries come from the Gear hash described above with different
bounds: skip the first 8192 bytes of each tile, cut when `(h & 0x1fff) == 0`,
or at 65536 bytes, or at end of file. Scanning starts 131072 bytes before the
span (or at offset zero), so both peers cut at the same content positions
regardless of where a shard or span begins. The sender cuts its source the
same way, starting 131072 bytes before each shard. A tile may cross a shard
edge; the sender then references only the part inside the shard.

The frame is bounded by 4 plus, for each granted shard, 26 bytes times
`(length + 2 MiB + 131072) / 8192 + 2`. Truncated digests only nominate
candidates. A false match yields a shard whose SHA-256 fails, which stops the
transfer without publication.

## Reconstruction recipes (type 43)

The sender emits exactly one frame per granted shard, in grant order. Header
id and offset must match the grant. Flags are zero. The payload is:

1. u32 operation count.
2. Exactly that many 13-byte descriptors, each containing a u8 kind, u32
   logical byte length, u32 argument, and u32 extra.
3. Bodies for RAW and ZSTD operations in descriptor order.
4. Exactly 32 bytes of SHA-256 for the entire original shard.

Operations reconstruct the shard consecutively from offset zero; each
advances the write position by its logical length.

| Kind | Argument and extra | Operation |
|---|---|---|
| 0 RAW | Both zero | Read exactly length literal bytes from the frame. |
| 1 ZSTD | Argument = encoded length, extra zero | Decode one Zstandard frame. It must declare the exact logical size and fit the bounded decoder window. The encoded length must be positive and smaller than the logical length. Compression must be negotiated. |
| 2 ZERO | Both zero | Generate exactly length zero bytes. A whole-zero shard may become a filesystem hole. |
| 3 COPY | Argument = grant ordinal, extra = displacement in that shard | Copy length bytes from an already reconstructed region. A same-shard reference must end at or before the current position. An earlier-shard reference must stay inside that earlier grant. |
| 4 BASIS | Argument = advertised record ordinal, extra zero | Read the named tile from the explicitly selected local basis. Its advertised length must equal the logical operation length. Not valid with anchored tiles. |
| 5 BASIS_RANGE | Argument = high 32 bits, extra = low 32 bits of a basis offset | Read length bytes from that basis offset. The whole range must lie inside one window the receiver advertised for this grant. Valid only with anchored tiles. Adjacent ranges that continue in the basis are merged into one operation. |

Every descriptor has positive length. A recipe must cover its grant exactly
and its computed encoded size must match the header length exactly. The
maximum operation count is ceil(shard_length / 16384), or
ceil(shard_length / 8192) + 3 with anchored tiles. At a 4 MiB shard the
maximum is 256 or 515 descriptors. An implementation must reject an unknown opcode,
a forward or overlapping COPY, an unadvertised basis reference, a compressed
literal in a compression-disabled session, and a malformed or trailing
Zstandard frame. Frame length, operation count, all descriptor bounds, and
encoded sizes are checked before acting on the recipe. The decoder hashes
reconstructed bytes, compares the trailer, and writes the verified shard to
its output offset. Batch acknowledgment, the ordered manifest, and publication
follow the enclosing session protocol.

## Reference encoder choices

Fresh transfers inspect a 64 KiB grid. Four sampled machine words screen each
tile for zero or previous-output candidates. The sender compares every byte
before emitting either operation. A filesystem-reported full hole can generate
a ZERO operation without reading the source extent. Unsupported hole reporting
falls back to ordinary reads. The receiver writes explicit zero bytes when its
filesystem cannot punch a hole. Whole-zero SHA-256 is cached by length in a
single entry per worker thread.

With anchored tiles, every tile overlapping a shard yields at most one
operation, and parts of tiles that cross a shard edge are matched through
BASIS_RANGE. With 0.2.0 advertisements, every shard restarts the partition, so
the first and last tile of each shard rarely match after an insertion.

A batch-local index also finds previously transmitted tiles when a basis is
enabled. Basis matching takes precedence over previous-output COPY, and zero
generation takes precedence over both. Consecutive literal operations merge
before optional Zstandard compression. High-entropy, fresh files therefore
take one RAW operation per shard in the common case. Neither peer builds a
whole-file tile index. With a maximum 32 grants per batch and 4 MiB shards,
each side tracks at most 8192 basis records or encountered tiles per lane in
the 0.2.0 format. With anchored tiles the receiver releases cached tiles more
than 1 MiB plus 128 KiB behind the lowest offset still to be granted, and the
sender forgets tiles far behind its current grant once it holds over a million.

The JSON logical counters count original file bytes. Literal bytes include
RAW and ZSTD before compression. Other categories report ZERO, COPY or BASIS
coverage. Resumed bytes are outside these four categories. The v2 data wire
count includes complete recipe and advertisement frames, their headers, the
encoded literal bodies, recipe descriptors, advertisements, and trailers.
Outer control exchanges, TLS records, and TCP/IP headers are outside that
counter.
