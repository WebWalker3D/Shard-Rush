// SPDX-License-Identifier: CPAL-1.0
#include "srp2.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <map>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <zstd.h>

namespace sr::v2 {
namespace {
constexpr uint8_t Basis = 42, Recipe = 43;
constexpr uint32_t KiB = 1024, MinTile = 16 * KiB, MaxTile = 128 * KiB, Grid = 64 * KiB;
constexpr uint32_t MaxPiece = 4 * 1024 * KiB, DescriptorSize = 13;
constexpr uint32_t MaxGrant = 32;
constexpr uint64_t HeaderSize = 32;

enum Kind : uint8_t { Raw, Zstd, Zero, Copy, FromBasis };
struct Op {
  Kind kind;
  uint32_t length, arg = 0, extra = 0;
};
struct Range {
  uint32_t piece, offset, length;
};
struct Catalog {
  std::vector<Range> ranges;
  std::map<Digest, uint32_t> by_digest;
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

void append_op(std::vector<Op>& ops, Op op) {
  if (!ops.empty() && (op.kind == Raw || op.kind == Zero) && ops.back().kind == op.kind)
    ops.back().length += op.length;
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
  return 0;
}
void account(const Op& op, Stats& s) {
  switch (op.kind) {
    case Raw: case Zstd: s.literal_bytes += op.length; break;
    case Zero: s.zero_bytes += op.length; break;
    case FromBasis: s.basis_bytes += op.length; break;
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
                                 uint32_t index, const Catalog& catalog, uint8_t compression) {
  const auto& piece = grant[index];
  if (header.length < 4 + DescriptorSize + 32) throw Error("truncated SRP/2 recipe");
  Bytes count_bytes(4);
  ch.read(count_bytes.data(), count_bytes.size());
  auto count = Decoder(count_bytes).u32();
  if (!count || count > max_tiles(piece.length)) throw Error("invalid SRP/2 operation count");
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
    if (kind > FromBasis) throw Error("unknown SRP/2 operation");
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

Result send_batch(Channel& ch, int fd, const std::vector<Piece>& grant, uint8_t compression, bool use_basis) {
  validate_grant(grant, compression);
  Result result;
  Catalog catalog;
  if (use_basis) read_basis(ch, grant, catalog, result.stats);
  EncoderState state;
  Bytes raw;
  for (uint32_t index = 0; index < grant.size(); ++index) {
    const auto& piece = grant[index];
    if (wholly_sparse(fd, piece)) {
      std::vector<Op> ops{{Zero, uint32_t(piece.length)}};
      auto digest = zero_digest(uint32_t(piece.length));
      send_recipe(ch, piece, raw, ops, digest, compression, result.stats);
      result.hashes.push_back(digest);
      continue;
    }
    raw.resize(piece.length);
    pread_all(fd, raw.data(), raw.size(), piece.offset);
    auto ops = make_recipe(fd, grant, index, raw, catalog, use_basis, state);
    auto digest = ops.size() == 1 && ops.front().kind == Zero ?
      zero_digest(uint32_t(piece.length)) : sha256(raw.data(), raw.size());
    send_recipe(ch, piece, raw, ops, digest, compression, result.stats);
    result.hashes.push_back(digest);
  }
  return result;
}

Result receive_batch(Channel& ch, int fd, int basis_fd, const std::vector<Piece>& grant,
                     uint8_t compression, bool use_basis) {
  validate_grant(grant, compression);
  Result result;
  Catalog catalog;
  if (use_basis) advertise_basis(ch, basis_fd, grant, catalog, result.stats);
  DecoderState state;
  for (uint32_t index = 0; index < grant.size(); ++index) {
    const auto& piece = grant[index];
    uint64_t limit = 4 + uint64_t(max_tiles(piece.length)) * DescriptorSize + piece.length + 32;
    auto header = expect_header(ch, Recipe, piece, limit);
    auto ops = read_descriptors(ch, header, grant, index, catalog, compression);
    auto digest = reconstruct(ch, fd, basis_fd, grant, index, ops, catalog, state, result.stats);
    result.hashes.push_back(digest);
    result.stats.wire_bytes += HeaderSize + header.length;
  }
  return result;
}
} // namespace sr::v2
