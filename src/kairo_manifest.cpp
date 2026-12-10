// SPDX-License-Identifier: CPAL-1.0
#include "kairo_internal.hpp"
#include "strict_json.hpp"
#include <algorithm>
#include <deque>

namespace sr::kairo {
bool valid_digest(const std::string& s) {
    return s.size() == 64 && std::all_of(s.begin(), s.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
std::string parent_path(const std::string& s) {
    const auto slash = s.rfind('/');
    return slash == std::string::npos ? "." : s.substr(0, slash);
}
bool clean_path(const std::string& s) {
    if (s.empty() || s.size() >= 4096 || s.front() == '/' || s.back() == '/' || s.find('\\') != std::string::npos || s.find('\0') != std::string::npos) return false;
    size_t first = 0;
    do {
        size_t end = s.find('/', first);
        auto part = s.substr(first, end == std::string::npos ? end : end - first);
        if (part.empty() || part == "." || part == "..") return false;
        if (end == std::string::npos) break;
        first = end + 1;
    } while (first < s.size());
    return true;
}
namespace {
uint64_t nonnegative(const json::Value& value) {
    const auto n = value.as_i64();
    if (n < 0) throw Error("negative KAIRO geometry");
    return static_cast<uint64_t>(n);
}
std::vector<std::string> components(const std::string& s) {
    std::vector<std::string> out;
    size_t pos = 0;
    for (;;) {
        auto end = s.find('/', pos);
        out.push_back(s.substr(pos, end == std::string::npos ? end : end - pos));
        if (end == std::string::npos) return out;
        pos = end + 1;
    }
}
std::string join(const std::vector<std::string>& parts) {
    std::string out;
    for (const auto& part : parts) { if (!out.empty()) out += '/'; out += part; }
    return out.empty() ? "." : out;
}
class Resolver {
    const Manifest& m;
    std::set<std::string> active;
    std::map<std::string, std::string> memo;
    size_t steps = 0, memo_bytes = 0;
public:
    explicit Resolver(const Manifest& manifest) : m(manifest) {}
    std::string resolve(const std::string& name, const std::function<void(size_t)>& visited = {}) {
        std::vector<std::string> parts;
        for (const auto& component : components(name)) {
            if (++steps > 16 * MaxItems) throw Error("KAIRO symlink resolution work limit exceeded");
            if (component.empty() || component == ".") continue;
            if (component == "..") {
                if (parts.empty()) throw Error("KAIRO symlink escapes tree");
                parts.pop_back(); continue;
            }
            parts.push_back(component);
            auto path = join(parts);
            if (path.size() >= 4096) throw Error("KAIRO resolved path too long");
            auto found = m.paths.find(path);
            if (found == m.paths.end()) continue;
            if (visited) visited(found->second);
            const auto& entry = m.entries[found->second];
            if (entry.kind != "symlink") continue;
            if (active.count(path) || active.size() >= 256) throw Error("KAIRO symlink cycle or excessive chain");
            auto cached = memo.find(path);
            std::string target;
            if (cached != memo.end()) target = cached->second;
            else {
                active.insert(path);
                target = resolve(parent_path(path) + "/" + entry.target, visited);
                active.erase(path);
                size_t allocation = 128 + 2 * (path.size() + target.size());
                if (allocation > (64ULL << 20) - memo_bytes) throw Error("KAIRO symlink metadata limit exceeded");
                memo_bytes += allocation;
                memo.emplace(path, target);
            }
            parts = target == "." ? std::vector<std::string>() : components(target);
        }
        return join(parts);
    }
};
}

Manifest parse_manifest(const Bytes& bytes, const std::string& pin) {
    // Trust exact bytes before inspecting JSON, including malformed UTF-8.
    if (bytes.size() > MaxManifest || !valid_digest(pin) || hex(sha256(bytes.data(), bytes.size())) != pin)
        throw Error("KAIRO manifest SHA-256 does not match trusted pin or exceeds limit");
    const auto root = json::parse(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    root.exact_keys({"version", "block_size", "pack_size", "total_size", "entries", "packs"});
    if (root.at("version").as_string() != "kairo/1") throw Error("unsupported KAIRO manifest version");
    Manifest m;
    size_t metadata = 0;
    auto account = [&](size_t bytes) {
        if (bytes > (256ULL << 20) - metadata) throw Error("KAIRO typed metadata limit exceeded");
        metadata += bytes;
    };
    m.pin = pin;
    m.block_size = nonnegative(root.at("block_size"));
    m.pack_size = nonnegative(root.at("pack_size"));
    m.total_size = nonnegative(root.at("total_size"));
    if (m.block_size < (64ULL << 10) || m.block_size > (64ULL << 20) || m.pack_size < m.block_size ||
        m.pack_size > (1ULL << 30) || m.pack_size % m.block_size || m.total_size > MaxTape)
        throw Error("invalid KAIRO geometry or resource limit");
    uint64_t file_end = 0;
    std::string previous;
    const auto& entries = root.at("entries").as_array();
    account(entries.size() * sizeof(Entry));
    m.entries.reserve(entries.size());
    for (const auto& value : entries) {
        value.exact_keys({"path", "kind", "mode", "mod_time_ns", "size", "offset", "sha256", "target"});
        Entry e;
        e.path = value.at("path").as_string(); e.kind = value.at("kind").as_string();
        auto mode = value.at("mode").as_u64();
        if (mode > 0777) throw Error("invalid KAIRO permission mode");
        e.mode = static_cast<uint32_t>(mode); e.mtime_ns = value.at("mod_time_ns").as_i64();
        e.size = nonnegative(value.at("size")); e.offset = nonnegative(value.at("offset"));
        e.sha256 = value.at("sha256").as_string(); e.target = value.at("target").as_string();
        account(128 + 2 * (2 * e.path.size() + e.kind.size() + e.sha256.size() + e.target.size()));
        if (!clean_path(e.path) || e.path == ".kairo-receipt.json" || e.path.compare(0, 20, ".kairo-receipt.json/") == 0)
            throw Error("unsafe or reserved KAIRO path");
        if (e.path <= previous) throw Error("KAIRO entries must be unique and lexically sorted");
        previous = e.path;
        auto parent = parent_path(e.path);
        if (parent != ".") {
            auto it = m.paths.find(parent);
            if (it == m.paths.end() || m.entries[it->second].kind != "dir") throw Error("missing KAIRO directory parent");
        }
        if (e.kind == "file") {
            if (e.offset != file_end || e.size > m.total_size - file_end || !valid_digest(e.sha256) || !e.target.empty())
                throw Error("invalid KAIRO file extent or digest");
            if (!e.size && e.sha256 != hex(sha256(nullptr, 0))) throw Error("invalid KAIRO empty file digest");
            file_end += e.size;
        } else if (e.kind == "dir" || e.kind == "symlink") {
            if (e.offset || e.size || !e.sha256.empty()) throw Error("invalid KAIRO metadata-only entry");
            if (e.kind == "dir" && !e.target.empty()) throw Error("KAIRO directory has target");
            if (e.kind == "symlink" && (e.target.empty() || e.target.size() >= 4096 || e.target.front() == '/' ||
                e.target.find('\\') != std::string::npos || e.target.find('\0') != std::string::npos))
                throw Error("invalid KAIRO symlink target");
        } else throw Error("invalid KAIRO entry kind");
        m.paths.emplace(e.path, m.entries.size());
        m.entries.push_back(std::move(e));
    }
    if (file_end != m.total_size) throw Error("KAIRO files do not cover tape");
    const auto& packs = root.at("packs").as_array();
    account(packs.size() * sizeof(Pack));
    m.packs.reserve(packs.size());
    uint64_t pack_end = 0;
    for (size_t i = 0; i < packs.size(); ++i) {
        const auto& value = packs[i];
        value.exact_keys({"sha256", "offset", "size", "blocks"});
        Pack p;
        p.sha256 = value.at("sha256").as_string();
        account(2 * p.sha256.size());
        p.offset = nonnegative(value.at("offset")); p.size = nonnegative(value.at("size"));
        if (!valid_digest(p.sha256) || p.offset != pack_end || !p.size || p.size > m.pack_size ||
            p.size > m.total_size - pack_end || (i + 1 < packs.size() && p.size != m.pack_size))
            throw Error("invalid KAIRO pack geometry or digest");
        p.first_block = m.blocks.size();
        const auto& blocks = value.at("blocks").as_array();
        uint64_t end = 0;
        for (size_t j = 0; j < blocks.size(); ++j) {
            const auto& bv = blocks[j];
            bv.exact_keys({"sha256", "offset", "size"});
            Block b;
            b.sha256 = bv.at("sha256").as_string();
            account(2 * sizeof(Block) + 2 * b.sha256.size());
            auto relative = nonnegative(bv.at("offset")); b.size = nonnegative(bv.at("size"));
            if (m.blocks.size() >= MaxItems || !valid_digest(b.sha256) || relative != end || !b.size ||
                b.size > m.block_size || b.size > p.size - end || (j + 1 < blocks.size() && b.size != m.block_size))
                throw Error("invalid KAIRO block geometry or digest");
            b.offset = p.offset + relative; b.pack = i;
            end += b.size;
            m.blocks.push_back(std::move(b));
        }
        if (end != p.size) throw Error("KAIRO blocks do not cover pack");
        p.blocks = m.blocks.size() - p.first_block;
        pack_end += p.size;
        m.packs.push_back(std::move(p));
    }
    if (pack_end != m.total_size) throw Error("KAIRO packs do not cover tape");
    Resolver resolver(m);
    for (const auto& e : m.entries) if (e.kind == "symlink")
        resolver.resolve(parent_path(e.path) + "/" + e.target);
    return m;
}

std::set<size_t> select_closure(const Manifest& m, const std::string& selected) {
    std::set<size_t> included;
    if (selected.empty()) { for (size_t i = 0; i < m.entries.size(); ++i) included.insert(i); return included; }
    auto initial = m.paths.find(selected);
    if (initial == m.paths.end()) throw Error("selected KAIRO path does not exist");
    // A link needed to traverse a path is structural. Its directory target
    // must exist, but its siblings were not requested. An explicitly selected
    // link/directory (or a final directory target) can expand its subtree.
    std::deque<std::pair<size_t, uint8_t>> pending;
    std::vector<uint8_t> level(m.entries.size(), 0);
    auto add = [&](size_t i, bool expand) {
        included.insert(i);
        const uint8_t requested = expand ? 2 : 1;
        if ((expand || m.entries[i].kind == "symlink") && level[i] < requested) {
            level[i] = requested;
            pending.emplace_back(i, requested);
        }
    };
    add(initial->second, true);
    Resolver resolver(m);
    size_t work = 0;
    bool root_expanded = false;
    auto charge = [&] { if (++work > 16 * MaxItems) throw Error("KAIRO selection work limit exceeded"); };
    auto parents = [&](const std::string& path) {
        auto parent = parent_path(path);
        while (parent != ".") { charge(); add(m.paths.at(parent), false); parent = parent_path(parent); }
    };
    while (!pending.empty()) {
        charge();
        const auto job = pending.front(); pending.pop_front();
        const size_t i = job.first;
        if (level[i] != job.second) continue; // A stronger inclusion superseded this job.
        const bool expand = job.second == 2;
        const auto& e = m.entries[i];
        parents(e.path);
        if (e.kind == "dir") {
            if (root_expanded) continue;
            auto it = m.paths.upper_bound(e.path);
            const auto prefix = e.path + "/";
            while (it != m.paths.end() && it->first.compare(0, prefix.size(), prefix) == 0) {
                charge();
                // Descendant directories/files are already covered by this
                // scan; descendant links are part of the selected artifact.
                add(it->second, m.entries[it->second].kind == "symlink"); ++it;
            }
        } else if (e.kind == "symlink") {
            const auto target = resolver.resolve(parent_path(e.path) + "/" + e.target, [&](size_t n) { add(n, false); });
            if (target == ".") {
                if (expand && !root_expanded) {
                    root_expanded = true;
                    for (size_t n = 0; n < m.entries.size(); ++n) {
                        charge();
                        add(n, m.entries[n].kind == "symlink");
                    }
                }
            } else {
                auto found = m.paths.find(target);
                if (found == m.paths.end()) throw Error("selected KAIRO symlink has a dangling target");
                add(found->second, expand);
                parents(target);
            }
        }
    }
    return included;
}

size_t resolve_file_entry(const Manifest& m, const std::string& name) {
    if (!clean_path(name)) throw Error("invalid KAIRO reader entry path");
    const auto initial = components(name);
    std::deque<std::string> pending(initial.begin(), initial.end());
    std::vector<std::string> parts;
    size_t links = 0, steps = 0;
    while (!pending.empty()) {
        if (++steps > 16 * MaxItems) throw Error("KAIRO reader link resolution limit exceeded");
        if (!parts.empty()) {
            const auto current = m.paths.find(join(parts));
            if (current == m.paths.end() || m.entries[current->second].kind != "dir")
                throw Error("KAIRO reader entry traverses a missing or non-directory component");
        }
        auto component = std::move(pending.front()); pending.pop_front();
        if (component.empty() || component == ".") continue;
        if (component == "..") {
            if (parts.empty()) throw Error("KAIRO reader entry escapes tree");
            parts.pop_back(); continue;
        }
        auto candidate = parts; candidate.push_back(component);
        auto path = join(candidate);
        if (path.size() >= 4096) throw Error("KAIRO resolved reader path too long");
        auto found = m.paths.find(path);
        if (found == m.paths.end()) throw Error("KAIRO reader entry has a dangling target");
        const auto& entry = m.entries[found->second];
        if (entry.kind == "symlink") {
            if (++links > 256) throw Error("KAIRO reader symlink chain exceeds limit");
            const auto target = components(entry.target);
            for (auto it = target.rbegin(); it != target.rend(); ++it) pending.push_front(*it);
        } else parts.push_back(component);
    }
    auto final = m.paths.find(join(parts));
    if (final == m.paths.end() || m.entries[final->second].kind != "file") throw Error("KAIRO reader entry must resolve to a regular file");
    return final->second;
}
}
