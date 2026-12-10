// SPDX-License-Identifier: CPAL-1.0
#include "kairo_internal.hpp"
#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <iostream>
#include <list>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>

namespace sr::kairo {
namespace {
const std::set<std::string> SourceOptions = {
    "manifest-sha256", "base-url", "ticket", "manifest", "token-file", "ca", "timeout", "allow-http", "cache", "entry"
};
void check_options(const Options& options, const std::set<std::string>& extra = {}) {
    if (!options.positional.empty()) throw Error("unexpected KAIRO positional argument");
    for (const auto& item : options.values)
        if (!SourceOptions.count(item.first) && !extra.count(item.first)) throw Error("unsupported KAIRO option");
}
uint64_t exact_decimal(const std::string& s) {
    uint64_t value = 0;
    if (s.empty()) throw Error("KAIRO numeric option requires an integer");
    for (unsigned char c : s) {
        if (c < '0' || c > '9' || value > (UINT64_MAX - (c - '0')) / 10) throw Error("KAIRO numeric option invalid or overflowing");
        value = value * 10 + c - '0';
    }
    return value;
}
class BlockCache {
    struct Item { Bytes data; std::list<std::string>::iterator recency; };
    std::unordered_map<std::string, Item> memory;
    std::list<std::string> lru;
    uint64_t resident = 0;
    Fd directory;
    static std::string key(const Block& b) { return b.sha256 + "-" + std::to_string(b.size) + ".block"; }
    bool disk_read(const Block& b, Bytes& bytes) {
        if (directory.get() < 0) return false;
        auto name = key(b);
        Fd fd(openat(directory.get(), name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
        if (fd.get() < 0) {
            if (errno == ENOENT) return false;
            throw Error("unsafe or unreadable KAIRO cache entry");
        }
        struct stat st{};
        if (fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1 || (st.st_mode & 0077))
            throw Error("unsafe KAIRO cache entry");
        if (st.st_size == static_cast<int64_t>(b.size)) {
            bytes.resize(static_cast<size_t>(b.size));
            pread_all(fd.get(), bytes.data(), bytes.size(), 0);
            if (hex(sha256(bytes.data(), bytes.size())) == b.sha256) return true;
        }
        Bytes().swap(bytes); // A corrupt hit must not retain a second incoming-block allocation.
        if (unlinkat(directory.get(), name.c_str(), 0) != 0 && errno != ENOENT) throw Error("cannot repair KAIRO cache entry");
        return false;
    }
    void disk_write(const Block& b, const Bytes& bytes) {
        if (directory.get() < 0) return;
        auto random = random_bytes(16);
        const auto temp = ".incoming-" + hex(random.data(), random.size());
        Fd file(openat(directory.get(), temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
        if (file.get() < 0) throw Error("cannot create KAIRO cache entry");
        try {
            write_all_fd(file.get(), bytes.data(), bytes.size());
            if (fsync(file.get()) != 0 || renameat(directory.get(), temp.c_str(), directory.get(), key(b).c_str()) != 0 || fsync(directory.get()) != 0)
                throw Error("cannot synchronize KAIRO cache entry");
        } catch (...) { unlinkat(directory.get(), temp.c_str(), 0); throw; }
    }
public:
    explicit BlockCache(const std::string& path) {
        if (path.empty()) return;
        directory = open_directory(path, true);
        struct stat st{};
        if (fstat(directory.get(), &st) != 0 || st.st_uid != geteuid() || (st.st_mode & 0077)) throw Error("KAIRO cache directory must be owner-only");
    }
    const Bytes& get(const Block& block, const std::function<Bytes()>& fetch, v4::SourceStats& stats) {
        auto name = key(block);
        auto hit = memory.find(name);
        if (hit != memory.end()) {
            lru.splice(lru.begin(), lru, hit->second.recency);
            stats.reused_bytes += block.size;
            return hit->second.data;
        }
        Bytes bytes;
        if (disk_read(block, bytes)) stats.reused_bytes += bytes.size();
        else {
            bytes = fetch();
            if (bytes.size() != block.size || hex(sha256(bytes.data(), bytes.size())) != block.sha256)
                throw Error("KAIRO block SHA-256 mismatch");
            disk_write(block, bytes);
        }
        while (resident + bytes.size() > CachePayload && !lru.empty()) {
            auto oldest = memory.find(lru.back());
            resident -= oldest->second.data.size(); memory.erase(oldest); lru.pop_back();
        }
        resident += bytes.size(); lru.push_front(name);
        auto item = memory.emplace(name, Item{std::move(bytes), lru.begin()});
        return item.first->second.data;
    }
};
}

class Source final : public v4::VerifiedSource {
    Manifest manifest_;
    HttpConfig http;
    std::map<std::string, std::vector<std::string>> urls;
    std::string base_url;
    std::unique_ptr<BlockCache> cache;
    std::vector<bool> verified;
    v4::SourceStats stats_;
    uint64_t start = 0, size = 0;
    const Entry* entry = nullptr;
    std::string requested_entry, entry_identity;
    bool completed = false, failed = false;
    const Bytes& block(size_t i) {
        const auto& b = manifest_.blocks.at(i);
        const auto& p = manifest_.packs[b.pack];
        const auto& bytes = cache->get(b, [&] {
            if (!base_url.empty()) return fetch_object(http, {base_url + "/packs/" + p.sha256 + ".pack"}, b.offset - p.offset, b.size, p.size, true, stats_);
            return fetch_object(http, urls.at(p.sha256), b.offset - p.offset, b.size, p.size, true, stats_);
        }, stats_);
        if (!verified[i]) {
            const auto first = std::max(start, b.offset), last = std::min(start + size, b.offset + b.size);
            if (last > first) stats_.verified_bytes += last - first;
            verified[i] = true;
        }
        return bytes;
    }
public:
    explicit Source(const Options& options) {
        check_options(options);
        const auto pin = options.get("manifest-sha256");
        if (!valid_digest(pin)) throw Error("KAIRO requires an independent lowercase manifest SHA-256 pin");
        if (options.has("base-url") == options.has("ticket")) throw Error("KAIRO requires exactly one of --base-url or --ticket");
        if (options.has("ticket") && options.has("token-file")) throw Error("KAIRO ticket mode cannot use a bearer token");
        http.allow_http = options.has("allow-http"); http.ca = options.get("ca");
        auto timeout = exact_decimal(options.get("timeout", "60"));
        if (!timeout || timeout > 3600) throw Error("KAIRO timeout must be between 1 and 3600 seconds");
        http.timeout = static_cast<unsigned>(timeout);
        std::string manifest_url;
        if (options.has("ticket")) {
            auto ticket = parse_ticket(read_local(options.get("ticket"), MaxManifest, "ticket"), pin, http.allow_http);
            manifest_url = std::move(ticket.manifest_url); urls = std::move(ticket.pack_urls);
            http.expiry_seconds = ticket.expiry_seconds; http.expiry_nanos = ticket.expiry_nanos;
        } else {
            base_url = direct_base(options.get("base-url"), http.allow_http);
            manifest_url = base_url + "/manifests/" + pin + ".json";
            if (options.has("token-file")) {
                auto token = read_local(options.get("token-file"), 16384, "token");
                http.token.assign(token.begin(), token.end());
                while (!http.token.empty() && (http.token.back() == '\r' || http.token.back() == '\n')) http.token.pop_back();
                if (http.token.empty()) throw Error("empty KAIRO bearer token");
                for (unsigned char c : http.token) if (c < 0x21 || c > 0x7e) throw Error("invalid KAIRO bearer token");
            }
        }
        auto bytes = options.has("manifest") ? read_local(options.get("manifest"), MaxManifest, "manifest") :
            fetch_object(http, {manifest_url}, 0, 0, 0, false, stats_);
        manifest_ = parse_manifest(bytes, pin);
        for (const auto& p : manifest_.packs) {
            if (base_url.empty() && !urls.count(p.sha256)) throw Error("KAIRO ticket omits a required pack");
        }
        size = manifest_.total_size;
        if (options.has("entry")) {
            requested_entry = options.get("entry");
            entry = &manifest_.entries[resolve_file_entry(manifest_, requested_entry)]; start = entry->offset; size = entry->size;
            Encoder identity;
            constexpr char domain[] = "SRP4 KAIRO entry identity v1\0";
            identity.bytes(domain, sizeof(domain) - 1);
            identity.u64(requested_entry.size()); identity.bytes(requested_entry.data(), requested_entry.size());
            identity.u64(entry->path.size()); identity.bytes(entry->path.data(), entry->path.size());
            entry_identity = hex(sha256(identity.data.data(), identity.data.size()));
        }
        verified.resize(manifest_.blocks.size());
        cache = std::make_unique<BlockCache>(options.get("cache"));
    }
    const Manifest& manifest() const { return manifest_; }
    std::string resolved_entry() const { return entry ? entry->path : ""; }
    v4::SourceInfo info() const override {
        return {size, manifest_.block_size, "kairo/1:" + manifest_.pin + (entry ? ":entry:" + entry_identity : ""), "independently-pinned-manifest-sha256"};
    }
    v4::SourceStats stats() const override { return stats_; }
    Bytes read_verified(uint64_t offset, size_t length) override {
        if (failed) throw Error("KAIRO source is unusable after a prior failure");
        try {
        if (length > MaxRead || offset > size || length > size - offset) throw Error("KAIRO verified read is out of bounds or exceeds 8 MiB");
        Bytes out(length);
        uint64_t position = start + offset;
        size_t copied = 0;
        while (copied < length) {
            // All preceding packs/blocks have full geometry, so division gives
            // the exact tape block even when a file starts inside that block.
            size_t index = static_cast<size_t>(position / manifest_.block_size);
            const auto& desc = manifest_.blocks.at(index);
            const auto& data = block(index);
            const size_t within = static_cast<size_t>(position - desc.offset);
            const size_t amount = std::min(length - copied, data.size() - within);
            std::copy_n(data.begin() + within, amount, out.begin() + copied);
            copied += amount; position += amount;
        }
        return out;
        } catch (...) { failed = true; throw; }
    }
    void complete() override {
        if (failed) throw Error("KAIRO source is unusable after a prior failure");
        try {
        if (completed) return;
        if (entry) {
            Hash hash;
            for (uint64_t pos = 0; pos < size;) {
                size_t n = static_cast<size_t>(std::min<uint64_t>(MaxRead, size - pos));
                auto data = read_verified(pos, n); hash.update(data.data(), data.size()); pos += n;
            }
            if (hex(hash.finish()) != entry->sha256) throw Error("KAIRO file SHA-256 mismatch");
        } else {
            // Pack identity is a separate full-content commitment from blocks.
            for (const auto& pack : manifest_.packs) {
                Hash hash;
                for (size_t i = pack.first_block; i < pack.first_block + pack.blocks; ++i) {
                    const auto& data = block(i); hash.update(data.data(), data.size());
                }
                if (hex(hash.finish()) != pack.sha256) throw Error("KAIRO pack SHA-256 mismatch");
            }
            for (const auto& file : manifest_.entries) if (file.kind == "file") {
                Hash hash;
                for (uint64_t pos = 0; pos < file.size;) {
                    size_t n = static_cast<size_t>(std::min<uint64_t>(MaxRead, file.size - pos));
                    auto data = read_verified(file.offset + pos, n); hash.update(data.data(), data.size()); pos += n;
                }
                if (hex(hash.finish()) != file.sha256) throw Error("KAIRO file SHA-256 mismatch");
            }
        }
        completed = true;
        } catch (...) { failed = true; throw; }
    }
};

static std::string statistics(const v4::SourceStats& s) {
    return "\"fetched_bytes\":" + std::to_string(s.fetched_bytes) + ",\"verified_bytes\":" + std::to_string(s.verified_bytes) +
        ",\"reused_bytes\":" + std::to_string(s.reused_bytes) + ",\"requests\":" + std::to_string(s.requests);
}
}

namespace sr::v4 {
std::unique_ptr<VerifiedSource> open_kairo_source(const Options& options) { return std::make_unique<kairo::Source>(options); }
}

namespace sr {
int kairo_main(const Args& args) {
    if (args.empty()) throw Error("KAIRO requires inspect, read or pull");
    const auto command = args.front();
    if (command != "inspect" && command != "read" && command != "pull") throw Error("unknown KAIRO command");
    auto options = parse_options(Args(args.begin() + 1, args.end()), {"allow-http", "json", "quiet"});
    std::set<std::string> extra = {"json", "quiet"};
    if (command == "read") extra.insert({"offset", "length", "output"});
    if (command == "pull") extra.insert({"dest", "select"});
    kairo::check_options(options, extra);
    if (command != "read" && options.has("entry")) throw Error("--entry is supported only by KAIRO read");
    Options source = options;
    for (const auto& key : extra) source.values.erase(key);
    if (command == "read" && (!options.has("entry") || !options.has("offset") || !options.has("length") || !options.has("output")))
        throw Error("KAIRO read requires --entry, --offset, --length and --output");
    if (command == "pull" && !options.has("dest")) throw Error("KAIRO pull requires --dest");
    kairo::Source reader(source);
    const auto& m = reader.manifest();
    if (command == "inspect") {
        std::ostringstream out;
        out << "{\"version\":\"kairo/1\",\"manifest_sha256\":\"" << m.pin << "\",\"trust\":\"independently-pinned-manifest-sha256\",\"block_size\":" << m.block_size
            << ",\"pack_size\":" << m.pack_size << ",\"total_size\":" << m.total_size << ",\"packs\":" << m.packs.size() << ",\"blocks\":" << m.blocks.size() << ",\"entries\":[";
        for (size_t i = 0; i < m.entries.size(); ++i) {
            const auto& e = m.entries[i];
            if (i) out << ',';
            out << "{\"path\":\"" << json_escape(e.path) << "\",\"kind\":\"" << e.kind << "\",\"mode\":" << e.mode << ",\"mod_time_ns\":" << e.mtime_ns
                << ",\"size\":" << e.size << ",\"offset\":" << e.offset << ",\"sha256\":\"" << e.sha256 << "\",\"target\":\"" << json_escape(e.target) << "\"}";
        }
        out << "]," << kairo::statistics(reader.stats()) << "}\n";
        std::cout << out.str();
    } else if (command == "read") {
        auto offset = kairo::exact_decimal(options.get("offset")), length = kairo::exact_decimal(options.get("length"));
        if (length > kairo::MaxRead) throw Error("KAIRO read length exceeds 8 MiB");
        auto bytes = reader.read_verified(offset, static_cast<size_t>(length));
        kairo::publish_bytes(options.get("output"), bytes);
        std::cout << "{\"status\":\"verified-range\",\"manifest_sha256\":\"" << m.pin << "\",\"entry\":\"" << json_escape(options.get("entry"))
                  << "\",\"resolved_entry\":\"" << json_escape(reader.resolved_entry()) << "\",\"offset\":" << offset << ",\"length\":" << length << ',' << kairo::statistics(reader.stats()) << "}\n";
    } else {
        const auto selected = options.get("select");
        kairo::publish_tree(m, options.get("dest"), selected, [&](uint64_t offset, size_t length) { return reader.read_verified(offset, length); });
        std::cout << "{\"status\":\"" << (selected.empty() ? "complete-snapshot" : "selected-artifact") << "\",\"manifest_sha256\":\"" << m.pin
                  << "\",\"selected\":\"" << json_escape(selected) << "\"," << kairo::statistics(reader.stats()) << "}\n";
    }
    return 0;
}
}
