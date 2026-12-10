// SPDX-License-Identifier: CPAL-1.0
#include "kairo_internal.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/openat2.h>
#include <memory>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace sr::kairo {
namespace {
std::vector<std::string> split(const std::string& path) {
    if (path.empty() || path.size() >= 4096 || path.find('\0') != std::string::npos) throw Error("invalid KAIRO local path");
    std::vector<std::string> out;
    size_t first = 0;
    for (;;) {
        auto end = path.find('/', first);
        auto part = path.substr(first, end == std::string::npos ? end : end - first);
        if (part == "..") throw Error("KAIRO local path cannot traverse '..'");
        if (!part.empty() && part != ".") out.push_back(part);
        if (end == std::string::npos) break;
        first = end + 1;
    }
    return out;
}
Fd duplicate(int fd) {
    Fd result(fcntl(fd, F_DUPFD_CLOEXEC, 3));
    if (result.get() < 0) throw Error("cannot retain KAIRO directory handle");
    return result;
}
void sync_dir(int fd) { if (fsync(fd) != 0) throw Error("cannot synchronize KAIRO directory"); }
void private_dir(int fd) {
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0077))
        throw Error("KAIRO staging directory must be owner-only");
}
void regular(int fd) {
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1)
        throw Error("unsafe KAIRO staging file");
}
bool exists(int parent, const std::string& leaf) {
    struct stat st{};
    if (fstatat(parent, leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) return true;
    if (errno == ENOENT) return false;
    throw Error("cannot inspect KAIRO destination");
}
Fd lock_destination(int parent, const std::string& leaf) {
    auto hash = hex(sha256(leaf.data(), leaf.size()));
    auto name = ".sr-kairo-" + hash.substr(0, 24) + ".lock";
    Fd lock(openat(parent, name.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600));
    if (lock.get() < 0) throw Error("cannot open KAIRO destination lock");
    regular(lock.get());
    struct stat st{};
    if (fstat(lock.get(), &st) != 0 || (st.st_mode & 0077) || flock(lock.get(), LOCK_EX | LOCK_NB) != 0)
        throw Error("KAIRO destination is locked or lock is unsafe");
    return lock;
}
void rename_no_replace(int source, const std::string& from, int destination, const std::string& to) {
    if (syscall(SYS_renameat2, source, from.c_str(), destination, to.c_str(), RENAME_NOREPLACE) != 0)
        throw Error(errno == EEXIST ? "KAIRO destination exists; refusing overwrite" : "KAIRO no-replace publication failed");
}
void check_anchor(const std::string& path, int expected) {
    auto current = anchor_path(path);
    struct stat a{}, b{};
    if (fstat(current.parent.get(), &a) != 0 || fstat(expected, &b) != 0 || a.st_dev != b.st_dev || a.st_ino != b.st_ino)
        throw Error("KAIRO destination parent changed");
}
std::string read_link(int parent, const std::string& leaf) {
    char out[4096];
    auto n = readlinkat(parent, leaf.c_str(), out, sizeof(out));
    if (n < 0 || n == static_cast<ssize_t>(sizeof(out))) throw Error("cannot inspect KAIRO staging symlink");
    return std::string(out, static_cast<size_t>(n));
}
timespec timestamp(int64_t ns) {
    timespec t{};
    t.tv_sec = ns / 1000000000; t.tv_nsec = ns % 1000000000;
    if (t.tv_nsec < 0) { --t.tv_sec; t.tv_nsec += 1000000000; }
    return t;
}
void apply_file_metadata(int fd, const Entry& entry) {
    const auto time = timestamp(entry.mtime_ns);
    const timespec times[] = {time, time};
    if (fchmod(fd, entry.mode) != 0 || futimens(fd, times) != 0 || fsync(fd) != 0)
        throw Error("cannot preserve KAIRO file metadata durably");
    struct stat st{};
    if (fstat(fd, &st) != 0 || (st.st_mode & 0777) != entry.mode || st.st_mtim.tv_sec != time.tv_sec || st.st_mtim.tv_nsec != time.tv_nsec)
        throw Error("KAIRO filesystem cannot preserve requested metadata");
}

// Stage paths are walked with pinned directory descriptors. O_PATH handles let
// recovery restore an owner's permissions without resolving a replaced path.
void restore_permissions(int parent, const std::string& leaf, bool directory) {
    Fd handle(openat(parent, leaf.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW));
    if (handle.get() < 0) throw Error("cannot inspect existing KAIRO staging object");
    struct stat st{};
    if (fstat(handle.get(), &st) != 0 || st.st_uid != geteuid() ||
        (directory ? !S_ISDIR(st.st_mode) : (!S_ISREG(st.st_mode) || st.st_nlink != 1)))
        throw Error("unsafe existing KAIRO staging object");
    const std::string handle_path = "/proc/self/fd/" + std::to_string(handle.get());
    if (chmod(handle_path.c_str(), directory ? 0700 : 0600) != 0) throw Error("cannot restore KAIRO staging permissions");
}
Fd inside_dir(int root, const std::string& path, bool create = false) {
    auto current = duplicate(root);
    if (path == ".") return current;
    for (const auto& part : split(path)) {
        if (create && mkdirat(current.get(), part.c_str(), 0700) != 0 && errno != EEXIST)
            throw Error("cannot create KAIRO staging directory");
        if (create) restore_permissions(current.get(), part, true);
        Fd next(openat(current.get(), part.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
        if (next.get() < 0) throw Error("unsafe KAIRO staging directory component");
        current = std::move(next);
    }
    return current;
}
std::string leaf_of(const std::string& path) { auto p = path.rfind('/'); return p == std::string::npos ? path : path.substr(p + 1); }

void walk_check(int directory, const std::string& prefix, const Manifest& manifest,
                const std::set<size_t>& included, std::set<size_t>& seen, bool final) {
    Fd dup(openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    struct CloseDir { void operator()(DIR* dir) const { closedir(dir); } };
    std::unique_ptr<DIR, CloseDir> stream(fdopendir(dup.release()));
    if (!stream) throw Error("cannot inspect KAIRO staging tree");
    errno = 0;
    while (auto* item = readdir(stream.get())) {
        std::string leaf(item->d_name);
        if (leaf == "." || leaf == "..") continue;
        std::string path = prefix.empty() ? leaf : prefix + "/" + leaf;
        if (path.size() >= 4096) throw Error("KAIRO staging path too long");
        struct stat st{};
        if (fstatat(directory, leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) throw Error("KAIRO staging changed during verification");
        if (path == ".kairo-receipt.json") {
            if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1) throw Error("unsafe KAIRO staging receipt");
            errno = 0;
            continue;
        }
        auto found = manifest.paths.find(path);
        if (found == manifest.paths.end() || !included.count(found->second) || st.st_uid != geteuid())
            throw Error("unexpected object in KAIRO staging tree");
        const auto& entry = manifest.entries[found->second];
        if (!seen.insert(found->second).second) throw Error("duplicate KAIRO staging entry");
        if (entry.kind == "dir") {
            if (!S_ISDIR(st.st_mode)) throw Error("KAIRO staging directory type mismatch");
            if (!final) restore_permissions(directory, leaf, true);
            auto child = inside_dir(directory, leaf);
            walk_check(child.get(), path, manifest, included, seen, final);
        } else if (entry.kind == "file") {
            if (!S_ISREG(st.st_mode) || st.st_nlink != 1) throw Error("KAIRO staging file type mismatch");
            if (final) {
                const auto time = timestamp(entry.mtime_ns);
                if (st.st_size != static_cast<int64_t>(entry.size) || (st.st_mode & 0777) != entry.mode ||
                    st.st_mtim.tv_sec != time.tv_sec || st.st_mtim.tv_nsec != time.tv_nsec)
                    throw Error("KAIRO staged file metadata mismatch");
            }
        } else {
            if (!S_ISLNK(st.st_mode) || read_link(directory, leaf) != entry.target)
                throw Error("KAIRO staging symlink mismatch");
            if (final) {
                const auto time = timestamp(entry.mtime_ns);
                if (st.st_mtim.tv_sec != time.tv_sec || st.st_mtim.tv_nsec != time.tv_nsec)
                    throw Error("KAIRO staged symlink mtime mismatch");
            }
        }
        errno = 0;
    }
    if (errno) throw Error("cannot enumerate KAIRO staging tree");
}

class PackVerifier {
    const Manifest& manifest;
    size_t index = 0;
    uint64_t consumed = 0;
    std::unique_ptr<Hash> hash;
public:
    explicit PackVerifier(const Manifest& m) : manifest(m), hash(std::make_unique<Hash>()) {}
    void feed(const Bytes& data) {
        size_t position = 0;
        while (position < data.size()) {
            if (index >= manifest.packs.size()) throw Error("KAIRO tape exceeds packs");
            const auto& pack = manifest.packs[index];
            auto amount = static_cast<size_t>(std::min<uint64_t>(data.size() - position, pack.size - consumed));
            hash->update(data.data() + position, amount); consumed += amount; position += amount;
            if (consumed == pack.size) {
                if (hex(hash->finish()) != pack.sha256) throw Error("KAIRO pack SHA-256 mismatch");
                ++index; consumed = 0; hash = std::make_unique<Hash>();
            }
        }
    }
    void finish() const { if (index != manifest.packs.size() || consumed) throw Error("KAIRO tape does not cover packs"); }
};
}

Fd open_directory(const std::string& path, bool create_leaf) {
    auto parts = split(path);
    Fd current(open(path.front() == '/' ? "/" : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (current.get() < 0) throw Error("cannot anchor KAIRO local directory");
    for (size_t i = 0; i < parts.size(); ++i) {
        if (create_leaf && i + 1 == parts.size() && mkdirat(current.get(), parts[i].c_str(), 0700) != 0 && errno != EEXIST)
            throw Error("cannot create KAIRO local directory");
        Fd next(openat(current.get(), parts[i].c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
        if (next.get() < 0) throw Error("KAIRO local directory contains an unsafe component");
        current = std::move(next);
    }
    return current;
}
AnchoredPath anchor_path(const std::string& path) {
    if (path.empty() || path.back() == '/') throw Error("KAIRO destination requires a leaf name");
    auto parts = split(path);
    if (parts.empty() || parts.back() == "." || parts.back() == "..") throw Error("invalid KAIRO local leaf");
    auto pos = path.rfind('/');
    std::string parent = pos == std::string::npos ? "." : (pos ? path.substr(0, pos) : "/");
    auto leaf = path.substr(pos == std::string::npos ? 0 : pos + 1);
    if (leaf == "." || leaf == "..") throw Error("invalid KAIRO local leaf");
    return {open_directory(parent), leaf};
}
void publish_bytes(const std::string& output, const Bytes& bytes) {
    auto path = anchor_path(output);
    auto lock = lock_destination(path.parent.get(), path.leaf);
    if (exists(path.parent.get(), path.leaf)) throw Error("KAIRO destination exists; refusing overwrite");
    auto random = random_bytes(16);
    auto temp = ".sr-kairo-range-" + hex(random.data(), random.size()) + ".part";
    Fd fd(openat(path.parent.get(), temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (fd.get() < 0) throw Error("cannot create private KAIRO range output");
    write_all_fd(fd.get(), bytes.data(), bytes.size());
    if (fsync(fd.get()) != 0) throw Error("cannot synchronize KAIRO range output");
    check_anchor(output, path.parent.get());
    rename_no_replace(path.parent.get(), temp, path.parent.get(), path.leaf);
    if (fsync(path.parent.get()) != 0) throw Error("KAIRO range published; parent durability synchronization failed");
}

void publish_tree(const Manifest& manifest, const std::string& destination,
                  const std::string& selected, const TapeReader& reader) {
    const auto included = select_closure(manifest, selected);
    auto path = anchor_path(destination);
    auto lock = lock_destination(path.parent.get(), path.leaf);
    if (exists(path.parent.get(), path.leaf)) throw Error("KAIRO destination exists; refusing overwrite");
    const auto scope = manifest.pin + "\n" + selected;
    const auto stage_name = ".sr-kairo-" + hex(sha256(path.leaf.data(), path.leaf.size())).substr(0, 24) + "-" + hex(sha256(scope.data(), scope.size())).substr(0, 24) + ".part";
    bool fresh = mkdirat(path.parent.get(), stage_name.c_str(), 0700) == 0;
    if (!fresh && errno != EEXIST) throw Error("cannot create private KAIRO staging");
    Fd stage(openat(path.parent.get(), stage_name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (stage.get() < 0) throw Error("unsafe KAIRO staging directory");
    private_dir(stage.get());
    Fd plan(openat(stage.get(), "plan", O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | (fresh ? O_CREAT | O_EXCL : 0), 0600));
    if (plan.get() < 0) throw Error("missing or unsafe KAIRO staging plan");
    regular(plan.get());
    if (fresh) {
        write_all_fd(plan.get(), scope.data(), scope.size());
        if (fsync(plan.get()) != 0) throw Error("cannot synchronize KAIRO staging plan");
        sync_dir(stage.get()); sync_dir(path.parent.get());
    } else {
        struct stat st{};
        if (fstat(plan.get(), &st) != 0 || st.st_size != static_cast<int64_t>(scope.size())) throw Error("KAIRO staging belongs to a different selection");
        std::string prior(scope.size(), '\0'); pread_all(plan.get(), prior.data(), prior.size(), 0);
        if (prior != scope) throw Error("KAIRO staging belongs to a different selection");
    }
    if (mkdirat(stage.get(), "tree", 0700) != 0 && errno != EEXIST) throw Error("cannot create KAIRO staging tree");
    auto tree = inside_dir(stage.get(), "tree"); private_dir(tree.get());
    std::set<size_t> seen;
    walk_check(tree.get(), "", manifest, included, seen, false);
    if (unlinkat(tree.get(), ".kairo-receipt.json", 0) != 0 && errno != ENOENT) throw Error("cannot replace KAIRO staging receipt");
    for (auto index : included) if (manifest.entries[index].kind == "dir") inside_dir(tree.get(), manifest.entries[index].path, true);
    PackVerifier packs(manifest);
    for (auto index : included) {
        const auto& entry = manifest.entries[index];
        if (entry.kind != "file") continue;
        auto parent = inside_dir(tree.get(), parent_path(entry.path));
        const auto leaf = leaf_of(entry.path);
        if (exists(parent.get(), leaf)) restore_permissions(parent.get(), leaf, false);
        Fd file(openat(parent.get(), leaf.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600));
        if (file.get() < 0) throw Error("cannot open private KAIRO staging file");
        regular(file.get());
        // Complete retained files are independently rehashed before recovery.
        struct stat st{};
        if (fstat(file.get(), &st) != 0) throw Error("cannot inspect KAIRO staging file");
        bool retained = st.st_size == static_cast<int64_t>(entry.size) && hex(hash_region(file.get(), 0, entry.size)) == entry.sha256;
        if (!retained && ftruncate(file.get(), 0) != 0) throw Error("cannot reset incomplete KAIRO staging file");
        Hash digest;
        for (uint64_t pos = 0; pos < entry.size;) {
            size_t amount = static_cast<size_t>(std::min<uint64_t>(MaxRead, entry.size - pos));
            Bytes bytes;
            if (retained) { bytes.resize(amount); pread_all(file.get(), bytes.data(), amount, pos); }
            else { bytes = reader(entry.offset + pos, amount); pwrite_all(file.get(), bytes.data(), bytes.size(), pos); }
            if (bytes.size() != amount) throw Error("KAIRO reader returned an incomplete range");
            digest.update(bytes.data(), bytes.size());
            if (selected.empty()) packs.feed(bytes);
            pos += amount;
        }
        if (hex(digest.finish()) != entry.sha256 || hex(hash_region(file.get(), 0, entry.size)) != entry.sha256)
            throw Error("KAIRO selected file SHA-256 mismatch");
        apply_file_metadata(file.get(), entry);
    }
    if (selected.empty()) packs.finish();
    for (auto index : included) {
        const auto& entry = manifest.entries[index];
        if (entry.kind != "symlink") continue;
        auto parent = inside_dir(tree.get(), parent_path(entry.path));
        auto leaf = leaf_of(entry.path);
        if (!exists(parent.get(), leaf) && symlinkat(entry.target.c_str(), parent.get(), leaf.c_str()) != 0) throw Error("cannot create KAIRO symlink");
        if (read_link(parent.get(), leaf) != entry.target) throw Error("KAIRO staging symlink changed");
        const auto time = timestamp(entry.mtime_ns);
        const timespec times[] = {time, time};
        if (utimensat(parent.get(), leaf.c_str(), times, AT_SYMLINK_NOFOLLOW) != 0) throw Error("cannot preserve KAIRO symlink mtime");
    }
    if (!selected.empty()) for (auto index : included) {
        const auto& entry = manifest.entries[index];
        if (entry.kind != "symlink") continue;
        open_how how{}; how.flags = O_PATH | O_CLOEXEC; how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
        Fd resolved(static_cast<int>(syscall(SYS_openat2, tree.get(), entry.path.c_str(), &how, sizeof(how))));
        if (resolved.get() < 0) throw Error("selected KAIRO symlink is not a ready in-tree artifact");
    }
    const std::string receipt = "{\"version\":\"kairo/1\",\"manifest_sha256\":\"" + manifest.pin + "\",\"scope\":\"" +
        (selected.empty() ? "complete-snapshot" : "selected-artifact") + "\",\"selected\":\"" + json_escape(selected) + "\",\"entries\":" + std::to_string(included.size()) + "}\n";
    Fd receipt_file(openat(tree.get(), ".kairo-receipt.json", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (receipt_file.get() < 0) throw Error("cannot create KAIRO readiness receipt");
    write_all_fd(receipt_file.get(), receipt.data(), receipt.size());
    if (fsync(receipt_file.get()) != 0) throw Error("cannot synchronize KAIRO readiness receipt");
    seen.clear(); walk_check(tree.get(), "", manifest, included, seen, true);
    if (seen != included) throw Error("KAIRO final tree is incomplete");
    // Descendants are finalized first; changing a parent's mode or mtime cannot
    // prevent traversal needed to finish or change its recorded timestamp.
    for (auto it = included.rbegin(); it != included.rend(); ++it) {
        const auto& entry = manifest.entries[*it];
        if (entry.kind == "dir") { auto dir = inside_dir(tree.get(), entry.path); apply_file_metadata(dir.get(), entry); }
    }
    sync_dir(tree.get()); sync_dir(stage.get());
    check_anchor(destination, path.parent.get());
    rename_no_replace(stage.get(), "tree", path.parent.get(), path.leaf);
    if (fsync(path.parent.get()) != 0 || fsync(stage.get()) != 0)
        throw Error("KAIRO tree published; parent durability synchronization failed");
    // The private recovery plan is harmless after a successful publication.
}
}
