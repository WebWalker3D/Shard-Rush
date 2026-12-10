// SPDX-License-Identifier: CPAL-1.0
#pragma once
#include "transport.hpp"
#include <memory>

namespace sr::v4 {
struct SourceInfo {
    uint64_t size = 0;
    uint64_t block_size = 0;
    std::string identity;
    std::string trust;
};
struct SourceStats {
    uint64_t fetched_bytes = 0;
    uint64_t verified_bytes = 0;
    uint64_t reused_bytes = 0;
    uint64_t requests = 0;
};
class VerifiedSource {
public:
    virtual ~VerifiedSource() = default;
    virtual SourceInfo info() const = 0;
    virtual Bytes read_verified(uint64_t offset, size_t length) = 0;
    virtual void complete() = 0;
    virtual SourceStats stats() const = 0;
};
std::unique_ptr<VerifiedSource> open_peer_source(const Options& options);
std::unique_ptr<VerifiedSource> open_kairo_source(const Options& options);
}
