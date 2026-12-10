// SPDX-License-Identifier: CPAL-1.0
#pragma once
#include "transport.hpp"
#include <memory>

namespace sr::v2 {
struct Piece {
  uint64_t id, offset, length;
};
struct Stats {
  uint64_t wire_bytes = 0, literal_bytes = 0, basis_bytes = 0, repeat_bytes = 0, zero_bytes = 0;
};
struct Result {
  std::vector<Digest> hashes;
  Stats stats;
};
// Optional SRP/3 callback: source hashes before send; receiver hashes after verified writes.
using PieceCallback = std::function<void(uint64_t,const Digest&,const Stats&)>;

// Transfer-wide state for content-anchored basis tiles (negotiated, Shard Rush
// 0.3.0+), shared by every lane. A null pointer selects the 0.2.0 basis format.
struct Anchors;
std::shared_ptr<Anchors> make_anchors();
// Receiver, anchored mode: send the TILES frame for a grant immediately after
// its BATCH, so the sender never waits a round trip for signatures. `frontier`
// is the lowest offset that may still be granted; tiles far below it are
// released. Returns the frame bytes sent.
uint64_t advertise(Channel& channel, int basis_fd, const std::vector<Piece>& grant, Anchors& anchors,
                   uint32_t lane, uint64_t frontier);

Result send_batch(Channel& channel, int source_fd, const std::vector<Piece>& grant,
                  uint8_t compression, bool use_basis, Anchors* anchors = nullptr, PieceCallback on_piece = {});
Result receive_batch(Channel& channel, int target_fd, int basis_fd, const std::vector<Piece>& grant,
                     uint8_t compression, bool use_basis, Anchors* anchors = nullptr, PieceCallback on_piece = {});
}
