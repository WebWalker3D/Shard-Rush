// SPDX-License-Identifier: CPAL-1.0
#pragma once
#include "transport.hpp"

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

// `anchored` selects content-anchored basis tiles (negotiated, Shard Rush 0.3.0+).
Result send_batch(Channel& channel, int source_fd, const std::vector<Piece>& grant,
                  uint8_t compression, bool use_basis, bool anchored = false);
Result receive_batch(Channel& channel, int target_fd, int basis_fd, const std::vector<Piece>& grant,
                     uint8_t compression, bool use_basis, bool anchored = false);
}
