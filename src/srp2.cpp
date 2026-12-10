// SPDX-License-Identifier: CPAL-1.0
#include "srp2.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <map>
#include <mutex>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <zstd.h>

namespace sr::v2 {
namespace {
constexpr uint8_t Basis = 42, Recipe = 43, Tiles = 44;
constexpr uint32_t KiB = 1024, MinTile = 16 * KiB, MaxTile = 128 * KiB, Grid = 64 * KiB;
constexpr uint32_t MaxPiece = 4 * 1024 * KiB, DescriptorSize = 13;
constexpr uint32_t MaxGrant = 32;
constexpr uint64_t HeaderSize = 32;
// Content-anchored basis tiles: smaller tiles, cut from content that precedes
// each region so both peers find the same boundaries regardless of shard edges.
constexpr uint32_t AMinTile = 8 * KiB, AMaxTile = 64 * KiB, AMask = 0x1fff;
constexpr uint64_t Lookback = 2 * AMaxTile, Margin = 1024 * KiB;
constexpr uint32_t KeySize = 12, TileRecord = 2 + KeySize, WindowHeader = 12;

enum Kind : uint8_t { Raw, Zstd, Zero, Copy, FromBasis, BasisRange };
struct Op {
  Kind kind;
  uint32_t length, arg = 0, extra = 0;
};
struct Range {
  uint32_t piece, offset, length;
};
struct TileKey {
  std::array<uint8_t, KeySize> digest;
  uint32_t length;
  bool operator==(const TileKey& other) const {return length == other.length && digest == other.digest;}
};
struct TileKeyHash {
  size_t operator()(const TileKey& key) const {
    uint64_t value;
    std::memcpy(&value, key.digest.data(), sizeof(value));
    return size_t(value ^ key.length);
  }
};
struct Catalog {
  std::vector<Range> ranges;
  std::map<Digest, uint32_t> by_digest;
};

// Disjoint, merged half-open byte ranges.
class Intervals {
  std::map<uint64_t, uint64_t> spans_;
public:
  void add(uint64_t low, uint64_t high) {
    if (low >= high) return;
    auto it = spans_.upper_bound(low);
    if (it != spans_.begin()) {
      auto previous = std::prev(it);
      if (previous->second >= low) {
        low = previous->first;
        high = std::max(high, previous->second);
        it = spans_.erase(previous);
      }
    }
    while (it != spans_.end() && it->first <= high) {
      high = std::max(high, it->second);
      it = spans_.erase(it);
    }
    spans_[low] = high;
  }
  bool contains(uint64_t low, uint64_t high) const {
    auto it = spans_.upper_bound(low);
    if (it == spans_.begin()) return false;
    return std::prev(it)->second >= high;
  }
  std::vector<std::pair<uint64_t, uint64_t>> missing(uint64_t low, uint64_t high) const {
    std::vector<std::pair<uint64_t, uint64_t>> gaps;
    uint64_t position = low;
    auto it = spans_.upper_bound(low);
    if (it != spans_.begin()) position = std::max(position, std::prev(it)->second);
    for (; it != spans_.end() && it->first < high && position < high; ++it) {
      if (it->first > position) gaps.push_back({position, it->first});
      position = std::max(position, it->second);
    }
    if (position < high) gaps.push_back({position, high});
    return gaps;
  }
  std::vector<std::pair<uint64_t, uint64_t>> ranges() const {return {spans_.begin(), spans_.end()};}
  void erase_below(uint64_t limit) {
    for (auto it = spans_.begin(); it != spans_.end() && it->first < limit;) {
      if (it->second <= limit) {it = spans_.erase(it); continue;}
      auto high = it->second;
      spans_.erase(it);
      spans_[limit] = high;
      break;
    }
  }
};

void validate_grant(const std::vector<Piece>& grant, uint8_t compression) {
  if (grant.empty() || grant.size() > MaxGrant || compression > 2)
    throw Error("invalid SRP/2 batch parameters");
  for (const auto& piece : grant)
    if (!piece.length || piece.length > MaxPiece ||
        piece.offset > uint64_t(std::numeric_limits<off_t>::max()) - piece.length)
      throw Error("invalid SRP/2 shard geometry");
}

uint32_t max_tiles(uint64_t length) {
  return uint32_t((length + MinTile - 1) / MinTile);
}
// Every tile overlapping a shard yields at most one operation; edge tiles may be partial.
uint32_t max_ops(uint64_t length, bool anchored) {
  return anchored ? uint32_t((length + AMinTile - 1) / AMinTile + 3) : max_tiles(length);
}

Header expect_header(Channel& ch, uint8_t type, const Piece& piece, uint64_t limit) {
  auto h = ch.receive_header(std::max<uint64_t>(4096, limit));
  if (h.type == 4) {
    auto text = ch.receive_payload(h, 4096);
    throw Error("peer: " + std::string(text.begin(), text.end()));
  }
  if (h.type != type || h.flags || h.id != piece.id || h.offset != piece.offset || h.length > limit)
    throw Error("unexpected SRP/2 data-path frame");
  return h;
}

// A public deterministic Gear table. Boundaries are hints; SHA-256 proves identity.
constexpr auto make_gear() {
  std::array<uint64_t, 256> table{};
  uint64_t state = 0;
  for (auto& value : table) {
    state += 0x9e3779b97f4a7c15ULL;
    uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    value = z ^ (z >> 31);
  }
  return table;
}
constexpr auto gear = make_gear();
uint32_t tile_length(const uint8_t* data, uint32_t remaining, bool cdc) {
  if (!cdc) return std::min(remaining, Grid);
  const uint32_t limit = std::min(remaining, MaxTile);
  uint64_t state = 0;
  for (uint32_t i = MinTile; i < limit; ++i) {
    state = (state << 1) + gear[data[i]];
    if ((state & 0x7fff) == 0) return i + 1;
  }
  return limit;
}

uint32_t anchored_length(const uint8_t* data, uint32_t remaining) {
  const uint32_t limit = std::min(remaining, AMaxTile);
  uint64_t state = 0;
  for (uint32_t i = AMinTile; i < limit; ++i) {
    state = (state << 1) + gear[data[i]];
    if ((state & AMask) == 0) return i + 1;
  }
  return limit;
}

// Streams anchored tiles from `start` to the end of a file through a bounded buffer.
class TileScanner {
  int fd_;
  uint64_t end_, position_, buffer_start_ = 0;
  Bytes buffer_;
public:
  TileScanner(int fd, uint64_t start, uint64_t end) : fd_(fd), end_(end), position_(start) {}
  bool next(uint64_t& offset, uint32_t& length, const uint8_t*& data) {
    if (position_ >= end_) return false;
    const auto want = uint32_t(std::min<uint64_t>(AMaxTile, end_ - position_));
    if (position_ < buffer_start_ || position_ + want > buffer_start_ + buffer_.size()) {
      buffer_start_ = position_;
      buffer_.resize(size_t(std::min<uint64_t>(1024 * KiB, end_ - position_)));
      pread_all(fd_, buffer_.data(), buffer_.size(), buffer_start_);
    }
    data = buffer_.data() + (position_ - buffer_start_);
    length = anchored_length(data, want);
    offset = position_;
    position_ += length;
    return true;
  }
};

TileKey tile_key(const uint8_t* data, uint32_t length) {
  auto digest = sha256(data, length);
  TileKey key{{}, length};
  std::copy(digest.begin(), digest.begin() + KeySize, key.digest.begin());
  return key;
}

uint64_t file_size(int fd, const char* what) {
  struct stat st{};
  if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0)
    throw Error(std::string("SRP/2 ") + what + " must be an open regular file");
  return uint64_t(st.st_size);
}

uint64_t tiles_limit(const std::vector<Piece>& grant) {
  // Every window holds at least one record, so headers never outnumber records.
  uint64_t limit = 4;
  for (const auto& piece : grant)
    limit += uint64_t(TileRecord + WindowHeader) * ((piece.length + 2 * Margin + 2 * AMaxTile) / AMinTile + 2);
  return limit;
}

struct Tile {
  uint64_t offset;
  uint32_t length;
  TileKey key;
};
// Shared by every lane of one transfer. Receivers hash each basis region once
// and advertise each margin tile once; senders pool tiles from every lane.
struct AnchorState {
  std::mutex mutex;
  std::map<uint64_t, Tile> scanned;             // receiver: tiles by basis offset
  Intervals scanned_starts, advertised_starts;  // receiver: tile-start ranges
  Intervals valid;                              // receiver: BASIS_RANGE may read here
  std::map<uint32_t, Intervals> lane_starts;    // receiver: starts sent on each lane
  std::unordered_map<TileKey, uint64_t, TileKeyHash> tiles;  // sender: tile -> basis offset
};

uint64_t advertise_anchored(Channel& ch, int fd, const std::vector<Piece>& grant, AnchorState& st,
                            uint32_t lane, uint64_t frontier) {
  const auto size = file_size(fd, "basis");
  std::vector<Tile> chosen;
  {
    std::lock_guard<std::mutex> lock(st.mutex);
    // Later grants never reach further back than their margin.
    const uint64_t keep = frontier > Margin + Lookback ? frontier - Margin - Lookback : 0;
    if (keep) {
      st.scanned.erase(st.scanned.begin(), st.scanned.lower_bound(keep));
      st.scanned_starts.erase_below(keep);
      st.advertised_starts.erase_below(keep);
      for (auto& entry : st.lane_starts) entry.second.erase_below(keep);
    }
    auto& mine = st.lane_starts[lane];
    Intervals wanted;
    for (const auto& piece : grant) {
      if (piece.offset >= size) continue;
      // Tiles overlapping this lane's own shards go to this lane even if another
      // lane carried them, so the sender never waits on another connection.
      const uint64_t own_low = piece.offset > AMaxTile ? piece.offset - AMaxTile : 0;
      for (const auto& [a, b] : mine.missing(own_low, std::min(size, piece.offset + piece.length)))
        wanted.add(a, b);
      // Margin tiles serve shifted content and are sent once per transfer.
      const uint64_t low = piece.offset > Margin ? piece.offset - Margin : 0;
      const uint64_t high = std::min(size, piece.offset + piece.length + Margin);
      for (const auto& [a, b] : st.advertised_starts.missing(low, high))
        for (const auto& [c, d] : mine.missing(a, b)) wanted.add(c, d);
    }
    for (const auto& [a, b] : wanted.ranges()) {
      for (const auto& [g0, g1] : st.scanned_starts.missing(a, b)) {
        TileScanner scanner(fd, g0 > Lookback ? g0 - Lookback : 0, size);
        uint64_t offset;
        uint32_t length;
        const uint8_t* data;
        while (scanner.next(offset, length, data) && offset < g1)
          if (offset >= g0) st.scanned.emplace(offset, Tile{offset, length, tile_key(data, length)});
        st.scanned_starts.add(g0, g1);
      }
      for (auto it = st.scanned.lower_bound(a); it != st.scanned.end() && it->first < b; ++it)
        chosen.push_back(it->second);
      mine.add(a, b);
      st.advertised_starts.add(a, b);
    }
    // Valid before the frame leaves, so any recipe that uses these tiles passes.
    for (const auto& tile : chosen) st.valid.add(tile.offset, tile.offset + tile.length);
  }
  Encoder windows;
  uint32_t count = 0;
  for (size_t i = 0; i < chosen.size();) {
    size_t j = i + 1;
    while (j < chosen.size() && chosen[j].offset == chosen[j - 1].offset + chosen[j - 1].length) ++j;
    windows.u64(chosen[i].offset);
    windows.u32(uint32_t(j - i));
    for (size_t k = i; k < j; ++k) {
      const auto length = chosen[k].length - 1;
      windows.u8(uint8_t(length >> 8));
      windows.u8(uint8_t(length));
      windows.bytes(chosen[k].key.digest.data(), KeySize);
    }
    ++count;
    i = j;
  }
  Encoder frame;
  frame.u32(count);
  frame.bytes(windows.data.data(), windows.data.size());
  if (frame.data.size() > tiles_limit(grant)) throw Error("SRP/2 tile advertisement exceeds its bound");
  ch.send(Tiles, grant.front().id, grant.front().offset, frame.data);
  return HeaderSize + frame.data.size();
}

void read_anchored(Channel& ch, const std::vector<Piece>& grant, AnchorState& st, Stats& stats) {
  const auto limit = tiles_limit(grant);
  auto header = expect_header(ch, Tiles, grant.front(), limit);
  auto bytes = ch.receive_payload(header, limit);
  Decoder d(bytes);
  const auto count = d.u32();
  std::lock_guard<std::mutex> lock(st.mutex);
  uint64_t previous_start = 0;
  for (uint32_t w = 0; w < count; ++w) {
    const auto start = d.u64();
    const auto tiles = d.u32();
    if (!tiles || start < previous_start || tiles > d.remaining() / TileRecord)
      throw Error("invalid SRP/2 tile window");
    previous_start = start;
    uint64_t position = start;
    for (uint32_t i = 0; i < tiles; ++i) {
      const uint32_t high = d.u8(), low = d.u8();
      const uint32_t length = ((high << 8) | low) + 1;
      auto value = d.bytes(KeySize);
      TileKey key{{}, length};
      std::copy(value.begin(), value.end(), key.digest.begin());
      st.tiles.emplace(key, position);
      if (position > std::numeric_limits<uint64_t>::max() - length) throw Error("invalid SRP/2 tile offset");
      position += length;
    }
  }
  d.end();
  // Bound sender memory on very large files: forget tiles far behind this grant.
  if (st.tiles.size() > (1u << 20)) {
    const uint64_t floor = grant.front().offset > 4 * Margin ? grant.front().offset - 4 * Margin : 0;
    for (auto it = st.tiles.begin(); it != st.tiles.end();)
      it = it->second < floor ? st.tiles.erase(it) : std::next(it);
  }
  stats.wire_bytes += HeaderSize + bytes.size();
}

void advertise_basis(Channel& ch, int fd, const std::vector<Piece>& grant, Catalog& catalog, Stats& stats) {
  struct stat st{};
  if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0)
    throw Error("SRP/2 basis must be an open regular file");
  const auto size = uint64_t(st.st_size);
  Bytes raw;
  for (uint32_t index = 0; index < grant.size(); ++index) {
    const auto& piece = grant[index];
    const uint32_t available = piece.offset < size ? std::min(piece.length, size - piece.offset) : 0;
    raw.resize(available);
    if (available) pread_all(fd, raw.data(), available, piece.offset);
    Encoder records;
    for (uint32_t p = 0; p < available;) {
      auto length = tile_length(raw.data() + p, available - p, true);
      auto digest = sha256(raw.data() + p, length);
      records.u32(length);
      records.bytes(digest.data(), digest.size());
      catalog.ranges.push_back({index, p, length});
      p += length;
    }
    ch.send(Basis, piece.id, piece.offset, records.data);
    stats.wire_bytes += HeaderSize + records.data.size();
  }
}

void read_basis(Channel& ch, const std::vector<Piece>& grant, Catalog& catalog, Stats& stats) {
  for (uint32_t index = 0; index < grant.size(); ++index) {
    const auto& piece = grant[index];
    const uint64_t limit = uint64_t(max_tiles(piece.length)) * 36;
    auto header = expect_header(ch, Basis, piece, limit);
    auto bytes = ch.receive_payload(header, limit);
    if (bytes.size() % 36) throw Error("invalid SRP/2 basis record alignment");
    Decoder d(bytes);
    uint32_t offset = 0;
    while (d.remaining()) {
      auto length = d.u32();
      auto value = d.bytes(32);
      if (!length || length > MaxTile || length > piece.length - offset ||
          (d.remaining() && length < MinTile))
        throw Error("invalid SRP/2 basis tile bounds");
      Digest digest;
      std::copy(value.begin(), value.end(), digest.begin());
      catalog.by_digest.emplace(digest, uint32_t(catalog.ranges.size()));
      catalog.ranges.push_back({index, offset, length});
      offset += length;
    }
    stats.wire_bytes += HeaderSize + bytes.size();
  }
}

uint64_t sample_word(const uint8_t* data) {
  uint64_t value;
  std::memcpy(&value, data, sizeof(value));
  return value;
}
uint64_t fingerprint(const uint8_t* data, uint32_t length) {
  constexpr uint64_t prime = 0x9e3779b185ebca87ULL;
  if (length < 8) {
    uint64_t value = 0;
    std::memcpy(&value, data, length);
    return value;
  }
  auto span = length - 8;
  // Native byte order is local only. Every candidate gets a full byte comparison.
  uint64_t result = sample_word(data);
  result = result * prime + sample_word(data + span / 3);
  result = result * prime + sample_word(data + (2 * span) / 3);
  return result * prime + sample_word(data + span);
}

bool zero_span(const uint8_t* data, uint32_t size) {
  static const std::array<uint8_t, MaxTile> zeros{};
  return std::memcmp(data, zeros.data(), size) == 0;
}

Digest zero_digest(uint32_t size) {
  static const std::array<uint8_t, MaxTile> zeros{};
  // Each lane caches a single size, bounded even with a hostile grant stream.
  thread_local uint32_t previous_size = 0;
  thread_local Digest previous{};
  if (previous_size != size) {
    Hash h;
    for (uint32_t p = 0; p < size; p += MaxTile)
      h.update(zeros.data(), std::min(MaxTile, size - p));
    previous = h.finish();
    previous_size = size;
  }
  return previous;
}

struct EncoderState {
  std::unordered_map<uint64_t, Range> seen;
  Bytes prior;
};

bool previous_equal(int fd, const std::vector<Piece>& grant, uint32_t index, const Bytes& current,
                    uint32_t p, uint32_t length, const Range& candidate, Bytes& prior) {
  if (candidate.length != length) return false;
  const uint8_t* data;
  if (candidate.piece == index) data = current.data() + candidate.offset;
  else {
    prior.resize(length);
    pread_all(fd, prior.data(), length, grant[candidate.piece].offset + candidate.offset);
    data = prior.data();
  }
  return std::memcmp(data, current.data() + p, length) == 0;
}

uint64_t range_offset(const Op& op) {return (uint64_t(op.arg) << 32) | op.extra;}

void append_op(std::vector<Op>& ops, Op op) {
  if (!ops.empty() && (op.kind == Raw || op.kind == Zero) && ops.back().kind == op.kind)
    ops.back().length += op.length;
  else if (!ops.empty() && op.kind == BasisRange && ops.back().kind == BasisRange &&
           range_offset(ops.back()) + ops.back().length == range_offset(op))
    ops.back().length += op.length;  // Contiguous basis runs become one operation.
  else ops.push_back(op);
}

std::vector<Op> make_recipe(int fd, const std::vector<Piece>& grant, uint32_t index,
                            const Bytes& raw, const Catalog& catalog, bool use_basis,
                            EncoderState& state) {
  std::vector<Op> ops;
  for (uint32_t p = 0; p < raw.size();) {
    auto length = tile_length(raw.data() + p, uint32_t(raw.size()) - p, use_basis);
    const auto* data = raw.data() + p;
    const auto sample = fingerprint(data, length);
    Op op{Raw, length};
    if (!sample && zero_span(data, length)) op.kind = Zero;
    if (op.kind == Raw && !catalog.by_digest.empty()) {
      auto it = catalog.by_digest.find(sha256(data, length));
      if (it != catalog.by_digest.end() && catalog.ranges[it->second].length == length)
        op = {FromBasis, length, it->second};
    }
    if (op.kind != Zero) {
      auto [it, inserted] = state.seen.emplace(sample, Range{index, p, length});
      if (!inserted) {
        if (op.kind == Raw && previous_equal(fd, grant, index, raw, p, length, it->second, state.prior))
          op = {Copy, length, it->second.piece, it->second.offset};
        it->second = {index, p, length};
      }
    }
    append_op(ops, op);
    p += length;
  }
  return ops;
}

// Sender, anchored mode: cut tiles from content before the shard so boundaries
// agree with the receiver's, and clip tiles that cross either shard edge.
std::vector<Op> make_anchored_recipe(int fd, uint64_t size, const std::vector<Piece>& grant, uint32_t index,
                                     const Bytes& raw, AnchorState& anchors, EncoderState& state) {
  const auto& piece = grant[index];
  const uint64_t start = piece.offset, end = piece.offset + piece.length;
  std::vector<Op> ops;
  TileScanner scanner(fd, start > Lookback ? start - Lookback : 0, size);
  uint64_t offset;
  uint32_t length;
  const uint8_t* data;
  uint64_t covered = start;
  while (covered < end && scanner.next(offset, length, data)) {
    const uint64_t tile_end = offset + length;
    if (tile_end <= start) continue;
    const uint64_t low = std::max(offset, start), high = std::min(tile_end, end);
    const auto segment = uint32_t(high - low);
    const bool whole = offset >= start && tile_end <= end;
    const auto p = uint32_t(low - start);
    Op op{Raw, segment};
    const auto sample = whole ? fingerprint(raw.data() + p, segment) : 1;
    if (whole && !sample && zero_span(raw.data() + p, segment)) op.kind = Zero;
    if (op.kind == Raw) {
      const auto key = tile_key(data, length);
      std::lock_guard<std::mutex> lock(anchors.mutex);
      auto it = anchors.tiles.find(key);
      if (it != anchors.tiles.end()) {
        const uint64_t at = it->second + (low - offset);
        op = {BasisRange, segment, uint32_t(at >> 32), uint32_t(at)};
      }
    }
    if (whole && op.kind != Zero) {
      auto [seen, inserted] = state.seen.emplace(sample, Range{index, p, segment});
      if (!inserted) {
        if (op.kind == Raw && previous_equal(fd, grant, index, raw, p, segment, seen->second, state.prior))
          op = {Copy, segment, seen->second.piece, seen->second.offset};
        seen->second = {index, p, segment};
      }
    }
    append_op(ops, op);
    covered = high;
  }
  if (covered != end) throw Error("source ended inside an SRP/2 shard");
  return ops;
}

bool try_compression(const uint8_t* data, uint32_t length, uint8_t mode) {
  if (!mode) return false;
  if (mode == 1) return true;
  if (length < 1024) return false;
  std::array<uint8_t, 6144> sample;
  auto n = std::min<uint32_t>(2048, length / 3);
  std::memcpy(sample.data(), data, n);
  std::memcpy(sample.data() + n, data + (length - n) / 2, n);
  std::memcpy(sample.data() + 2 * n, data + length - n, n);
  std::array<uint8_t, ZSTD_COMPRESSBOUND(6144)> scratch;
  auto result = ZSTD_compress(scratch.data(), scratch.size(), sample.data(), 3 * n, 1);
  return !ZSTD_isError(result) && result * 100 < 3 * n * 90;
}

uint32_t encoded_size(const Op& op) {
  if (op.kind == Raw) return op.length;
  if (op.kind == Zstd) return op.arg;
  return 0;  // ZERO, COPY, BASIS and BASIS_RANGE carry no body.
}
void account(const Op& op, Stats& s) {
  switch (op.kind) {
    case Raw: case Zstd: s.literal_bytes += op.length; break;
    case Zero: s.zero_bytes += op.length; break;
    case FromBasis: case BasisRange: s.basis_bytes += op.length; break;
    case Copy: s.repeat_bytes += op.length; break;
  }
}

void send_recipe(Channel& ch, const Piece& piece, const Bytes& raw, std::vector<Op>& ops,
                 const Digest& hash, uint8_t compression, Stats& stats) {
  std::vector<Bytes> compressed(ops.size());
  Encoder meta;
  meta.u32(uint32_t(ops.size()));
  uint64_t payload_size = 4 + ops.size() * DescriptorSize + hash.size();
  uint32_t p = 0;
  for (size_t i = 0; i < ops.size(); ++i) {
    auto& op = ops[i];
    if (op.kind == Raw && try_compression(raw.data() + p, op.length, compression)) {
      // Compressed literals must fit inside their uncompressed bound.
      auto& out = compressed[i];
      out.resize(op.length);
      auto n = ZSTD_compress(out.data(), out.size(), raw.data() + p, op.length, 1);
      if (!ZSTD_isError(n) && n < op.length) {
        op.kind = Zstd;
        op.arg = uint32_t(n);
      } else out.clear();
    }
    meta.u8(op.kind);
    meta.u32(op.length);
    meta.u32(op.arg);
    meta.u32(op.extra);
    payload_size += encoded_size(op);
    account(op, stats);
    p += op.length;
  }
  ch.send_header({Recipe, 0, piece.id, piece.offset, payload_size});
  ch.write(meta.data.data(), meta.data.size());
  p = 0;
  for (size_t i = 0; i < ops.size(); ++i) {
    const auto& op = ops[i];
    if (op.kind == Raw) ch.write(raw.data() + p, op.length);
    else if (op.kind == Zstd) ch.write(compressed[i].data(), op.arg);
    p += op.length;
  }
  ch.write(hash.data(), hash.size());
  stats.wire_bytes += HeaderSize + payload_size;
}

std::vector<Op> read_descriptors(Channel& ch, const Header& header, const std::vector<Piece>& grant,
                                 uint32_t index, const Catalog& catalog, uint8_t compression,
                                 AnchorState* anchors) {
  const bool anchored = anchors != nullptr;
  const auto& piece = grant[index];
  if (header.length < 4 + DescriptorSize + 32) throw Error("truncated SRP/2 recipe");
  Bytes count_bytes(4);
  ch.read(count_bytes.data(), count_bytes.size());
  auto count = Decoder(count_bytes).u32();
  if (!count || count > max_ops(piece.length, anchored)) throw Error("invalid SRP/2 operation count");
  uint64_t expected = 4 + uint64_t(count) * DescriptorSize + 32;
  if (expected > header.length) throw Error("SRP/2 descriptor list exceeds frame");
  Bytes descriptors(count * DescriptorSize);
  ch.read(descriptors.data(), descriptors.size());
  Decoder d(descriptors);
  std::vector<Op> ops;
  ops.reserve(count);
  uint32_t position = 0;
  for (uint32_t i = 0; i < count; ++i) {
    auto kind = d.u8();
    if (kind > BasisRange || (kind == FromBasis && anchored) || (kind == BasisRange && !anchored))
      throw Error("unknown SRP/2 operation");
    Op op{Kind(kind), d.u32(), d.u32(), d.u32()};
    if (!op.length || op.length > piece.length - position) throw Error("invalid SRP/2 operation length");
    switch (op.kind) {
      case Raw: case Zero:
        if (op.arg || op.extra) throw Error("invalid raw or zero SRP/2 arguments");
        break;
      case Zstd:
        if (!compression || !op.arg || op.arg >= op.length || op.extra)
          throw Error("invalid SRP/2 compressed literal");
        break;
      case Copy: {
        if (op.arg > index) throw Error("SRP/2 forward COPY");
        uint64_t available = op.arg == index ? position : grant[op.arg].length;
        if (op.extra > available || op.length > available - op.extra) throw Error("invalid SRP/2 COPY bounds");
        break;
      }
      case FromBasis:
        if (op.arg >= catalog.ranges.size() || catalog.ranges[op.arg].length != op.length || op.extra)
          throw Error("invalid SRP/2 basis reference");
        break;
      case BasisRange: {
        // References must stay inside a span this receiver advertised for the batch.
        const auto at = range_offset(op);
        std::lock_guard<std::mutex> lock(anchors->mutex);
        if (at > std::numeric_limits<uint64_t>::max() - op.length || !anchors->valid.contains(at, at + op.length))
          throw Error("invalid SRP/2 basis range");
        break;
      }
    }
    expected += encoded_size(op);
    position += op.length;
    ops.push_back(op);
  }
  if (position != piece.length || expected != header.length) throw Error("SRP/2 recipe lengths disagree");
  return ops;
}

void write_zeros(int fd, const Piece& piece) {
  for (;;) {
    if (fallocate(fd, FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE, off_t(piece.offset), off_t(piece.length)) == 0)
      return;
    if (errno == EINTR) continue;
    if (errno != EOPNOTSUPP && errno != EINVAL && errno != ENOSYS)
      throw Error(errno_text("clear zero SRP/2 range"));
    break;
  }
  // Some filesystems cannot punch holes. Existing resume bytes must be cleared.
  static const std::array<uint8_t, MaxTile> zeros{};
  for (uint32_t p = 0; p < piece.length; p += MaxTile)
    pwrite_all(fd, zeros.data(), std::min<uint64_t>(MaxTile, piece.length - p), piece.offset + p);
}

class DecoderState {
  std::unique_ptr<ZSTD_DCtx, decltype(&ZSTD_freeDCtx)> context_{nullptr, ZSTD_freeDCtx};
  Bytes encoded_;
public:
  Bytes raw;
  void decompress(Channel& ch, const Op& op, uint8_t* output) {
    if (!context_) {
      context_.reset(ZSTD_createDCtx());
      if (!context_ || ZSTD_isError(ZSTD_DCtx_setParameter(context_.get(), ZSTD_d_windowLogMax, 22)))
        throw Error("cannot initialize SRP/2 decompressor");
    }
    encoded_.resize(op.arg);
    ch.read(encoded_.data(), op.arg);
    if (ZSTD_getFrameContentSize(encoded_.data(), op.arg) != op.length ||
        ZSTD_findFrameCompressedSize(encoded_.data(), op.arg) != op.arg)
      throw Error("invalid SRP/2 Zstandard frame");
    auto n = ZSTD_decompressDCtx(context_.get(), output, op.length, encoded_.data(), op.arg);
    if (ZSTD_isError(n) || n != op.length) throw Error("SRP/2 decompression failed");
  }
};

Digest reconstruct(Channel& ch, int fd, int basis, const std::vector<Piece>& grant, uint32_t index,
                   const std::vector<Op>& ops, const Catalog& catalog, DecoderState& state, Stats& stats) {
  const auto& piece = grant[index];
  const bool all_zero = ops.size() == 1 && ops.front().kind == Zero;
  if (!all_zero) state.raw.resize(piece.length);
  uint32_t p = 0;
  for (const auto& op : ops) {
    account(op, stats);
    if (!all_zero) {
      auto* out = state.raw.data() + p;
      switch (op.kind) {
        case Raw: ch.read(out, op.length); break;
        case Zstd: state.decompress(ch, op, out); break;
        case Zero: std::memset(out, 0, op.length); break;
        case FromBasis: {
          const auto& r = catalog.ranges[op.arg];
          pread_all(basis, out, op.length, grant[r.piece].offset + r.offset);
          break;
        }
        case BasisRange: pread_all(basis, out, op.length, range_offset(op)); break;
        case Copy:
          if (op.arg == index) std::memcpy(out, state.raw.data() + op.extra, op.length);
          else pread_all(fd, out, op.length, grant[op.arg].offset + op.extra);
          break;
      }
    }
    p += op.length;
  }
  Digest supplied;
  ch.read(supplied.data(), supplied.size());
  Digest actual = all_zero ? zero_digest(uint32_t(piece.length)) : sha256(state.raw.data(), state.raw.size());
  if (actual != supplied) throw Error("reconstructed SRP/2 shard SHA-256 mismatch");
  if (all_zero) write_zeros(fd, piece);
  else pwrite_all(fd, state.raw.data(), state.raw.size(), piece.offset);
  return actual;
}

bool wholly_sparse(int fd, const Piece& piece) {
  // Only pread is used for source data. SEEK_DATA is an atomic query at the
  // supplied offset, so independent lanes may safely share the descriptor.
  off_t data;
  do {
    data = lseek(fd, off_t(piece.offset), SEEK_DATA);
  } while (data < 0 && errno == EINTR);
  if (data < 0) return errno == ENXIO;
  return uint64_t(data) >= piece.offset + piece.length;
}
} // namespace

struct Anchors {
  AnchorState state;
};

std::shared_ptr<Anchors> make_anchors() {return std::make_shared<Anchors>();}

uint64_t advertise(Channel& ch, int basis_fd, const std::vector<Piece>& grant, Anchors& anchors,
                   uint32_t lane, uint64_t frontier) {
  validate_grant(grant, 0);
  return advertise_anchored(ch, basis_fd, grant, anchors.state, lane, frontier);
}

Result send_batch(Channel& ch, int fd, const std::vector<Piece>& grant, uint8_t compression, bool use_basis,
                  Anchors* anchors, PieceCallback on_piece) {
  validate_grant(grant, compression);
  AnchorState* anchored = use_basis && anchors ? &anchors->state : nullptr;
  Result result;
  Catalog catalog;
  if (anchored) read_anchored(ch, grant, *anchored, result.stats);
  else if (use_basis) read_basis(ch, grant, catalog, result.stats);
  const uint64_t size = anchored ? file_size(fd, "source") : 0;
  EncoderState state;
  Bytes raw;
  for (uint32_t index = 0; index < grant.size(); ++index) {
    const auto& piece = grant[index];
    if (wholly_sparse(fd, piece)) {
      std::vector<Op> ops{{Zero, uint32_t(piece.length)}};
      auto digest = zero_digest(uint32_t(piece.length));
      if(on_piece) on_piece(piece.id,digest,{});
      send_recipe(ch, piece, raw, ops, digest, compression, result.stats);
      result.hashes.push_back(digest);
      continue;
    }
    raw.resize(piece.length);
    pread_all(fd, raw.data(), raw.size(), piece.offset);
    auto ops = anchored ? make_anchored_recipe(fd, size, grant, index, raw, *anchored, state)
                        : make_recipe(fd, grant, index, raw, catalog, use_basis, state);
    auto digest = ops.size() == 1 && ops.front().kind == Zero ?
      zero_digest(uint32_t(piece.length)) : sha256(raw.data(), raw.size());
    if(on_piece) on_piece(piece.id,digest,{});
    send_recipe(ch, piece, raw, ops, digest, compression, result.stats);
    result.hashes.push_back(digest);
  }
  return result;
}

// In anchored mode the caller already sent this grant's TILES frame with advertise().
Result receive_batch(Channel& ch, int fd, int basis_fd, const std::vector<Piece>& grant,
                     uint8_t compression, bool use_basis, Anchors* anchors, PieceCallback on_piece) {
  validate_grant(grant, compression);
  AnchorState* anchored = use_basis && anchors ? &anchors->state : nullptr;
  Result result;
  Catalog catalog;
  if (use_basis && !anchored) advertise_basis(ch, basis_fd, grant, catalog, result.stats);
  DecoderState state;
  Stats previous{};
  for (uint32_t index = 0; index < grant.size(); ++index) {
    const auto& piece = grant[index];
    uint64_t limit = 4 + uint64_t(max_ops(piece.length, anchored)) * DescriptorSize + piece.length + 32;
    auto header = expect_header(ch, Recipe, piece, limit);
    auto ops = read_descriptors(ch, header, grant, index, catalog, compression, anchored);
    auto digest = reconstruct(ch, fd, basis_fd, grant, index, ops, catalog, state, result.stats);
    result.hashes.push_back(digest);
    result.stats.wire_bytes += HeaderSize + header.length;
    if(on_piece) {
      const auto& now=result.stats;
      on_piece(piece.id,digest,{now.wire_bytes-previous.wire_bytes,now.literal_bytes-previous.literal_bytes,
        now.basis_bytes-previous.basis_bytes,now.repeat_bytes-previous.repeat_bytes,now.zero_bytes-previous.zero_bytes});
      previous=now;
    }
  }
  return result;
}
} // namespace sr::v2
