// SPDX-License-Identifier: CPAL-1.0
#pragma once
#include "kairo.hpp"
#include <functional>
#include <map>
#include <set>

namespace sr::kairo {
constexpr uint64_t MaxManifest = 64ULL << 20;
constexpr uint64_t MaxItems = 1000000;
constexpr uint64_t MaxTape = 1ULL << 40;
constexpr size_t MaxRead = 8ULL << 20;
constexpr uint64_t CachePayload = 128ULL << 20;
struct Entry {
    std::string path, kind, sha256, target;
    uint32_t mode = 0;
    int64_t mtime_ns = 0;
    uint64_t size = 0, offset = 0;
};
struct Block { uint64_t offset = 0, size = 0; std::string sha256; size_t pack = 0; };
struct Pack { std::string sha256; uint64_t offset = 0, size = 0; size_t first_block = 0, blocks = 0; };
struct Manifest {
    std::string pin;
    uint64_t block_size = 0, pack_size = 0, total_size = 0;
    std::vector<Entry> entries;
    std::vector<Pack> packs;
    std::vector<Block> blocks;
    std::map<std::string, size_t> paths;
};
bool valid_digest(const std::string& value);
bool clean_path(const std::string& value);
std::string parent_path(const std::string& value);
Manifest parse_manifest(const Bytes& bytes, const std::string& pin);
std::set<size_t> select_closure(const Manifest& manifest, const std::string& selected);
size_t resolve_file_entry(const Manifest& manifest, const std::string& path);

struct HttpConfig { bool allow_http = false; std::string ca, token; unsigned timeout = 60; int64_t expiry_seconds = 0; uint32_t expiry_nanos = 0; };
void validate_url(const std::string& url, bool allow_http);
std::string direct_base(const std::string& url, bool allow_http);
Bytes fetch_object(const HttpConfig& config, const std::vector<std::string>& urls,
                   uint64_t start, uint64_t size, uint64_t total, bool ranged,
                   v4::SourceStats& stats);
struct Ticket { std::string manifest_url; std::map<std::string, std::vector<std::string>> pack_urls; int64_t expiry_seconds = 0; uint32_t expiry_nanos = 0; };
Ticket parse_ticket(const Bytes& bytes, const std::string& pin, bool allow_http);
Bytes read_local(const std::string& path, size_t max, const char* kind);

// Opens directory components without following links. create_leaf affects only
// the final component and requires all parents to exist.
Fd open_directory(const std::string& path, bool create_leaf = false);
struct AnchoredPath { Fd parent; std::string leaf; };
AnchoredPath anchor_path(const std::string& path);
void publish_bytes(const std::string& output, const Bytes& bytes);
using TapeReader = std::function<Bytes(uint64_t, size_t)>;
void publish_tree(const Manifest& manifest, const std::string& destination,
                  const std::string& selected, const TapeReader& reader);
}
