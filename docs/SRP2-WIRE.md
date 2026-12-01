# SRP/2 data frames

The receiver grants a bounded ordered list of shards to a lane. Each shard has
an id, a target offset, and an exact logical length. The existing authenticated
session supplies those values to both endpoints. All integers below are
unsigned and big-endian. The SRP/2 frame envelope is 32 bytes. This data path
uses two frame types.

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
| 4 BASIS | Argument = advertised record ordinal, extra zero | Read the named tile from the explicitly selected local basis. Its advertised length must equal the logical operation length. |

Every descriptor has positive length. A recipe must cover its grant exactly
and its computed encoded size must match the header length exactly. The
maximum operation count is ceil(shard_length / 16384). At a 4 MiB shard the
maximum is 256 descriptors. An implementation must reject an unknown opcode,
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

A batch-local index also finds previously transmitted tiles when a basis is
enabled. Basis matching takes precedence over previous-output COPY, and zero
generation takes precedence over both. Consecutive literal operations merge
before optional Zstandard compression. High-entropy, fresh files therefore
take one RAW operation per shard in the common case. Neither peer builds a
whole-file tile index. With a maximum 32 grants per batch and 4 MiB shards,
each side tracks at most 8192 basis records or encountered tiles per lane.

The JSON logical counters count original file bytes. Literal bytes include
RAW and ZSTD before compression. Other categories report ZERO, COPY or BASIS
coverage. Resumed bytes are outside these four categories. The v2 data wire
count includes complete recipe and advertisement frames, their headers, the
encoded literal bodies, recipe descriptors, advertisements, and trailers.
Outer control exchanges, TLS records, and TCP/IP headers are outside that
counter.
