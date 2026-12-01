// SPDX-License-Identifier: CPAL-1.0
#include "transport.hpp"
#include <curl/curl.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cctype>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <sstream>
#include <string>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>

namespace sr {
namespace {
constexpr uint64_t MaxPieces = 1048576;
constexpr size_t BufferSize = 256 * 1024;
constexpr unsigned MaxAttempts = 3;

struct CurlGlobal {
  CurlGlobal() { if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) throw Error("libcurl initialization failed"); }
  ~CurlGlobal() { curl_global_cleanup(); }
};
struct CurlEasy {
  CURL* ptr = curl_easy_init();
  CurlEasy() { if (!ptr) throw Error("cannot allocate HTTP handle"); }
  ~CurlEasy() { curl_easy_cleanup(ptr); }
};
struct CurlMulti {
  CURLM* ptr = curl_multi_init();
  CurlMulti() { if (!ptr) throw Error("cannot allocate HTTP event loop"); }
  ~CurlMulti() { curl_multi_cleanup(ptr); }
};
struct CurlHeaders {
  curl_slist* ptr = nullptr;
  ~CurlHeaders() { curl_slist_free_all(ptr); }
  void add(const std::string& value) {
    auto* next = curl_slist_append(ptr, value.c_str());
    if (!next) throw Error("cannot allocate HTTP header");
    ptr = next;
  }
};
template<class T> void option(CURL* c, CURLoption opt, T value) {
  if (curl_easy_setopt(c, opt, value) != CURLE_OK) throw Error("unsupported libcurl option");
}
void multi_check(CURLMcode result) {
  if (result != CURLM_OK) throw Error(std::string("HTTP event loop: ") + curl_multi_strerror(result));
}

std::string lower(std::string value) {
  for (char& c : value) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return value;
}
std::string trim(const std::string& value) {
  const auto first = value.find_first_not_of(" \t\r\n");
  if (first == std::string::npos) return {};
  return value.substr(first, value.find_last_not_of(" \t\r\n") - first + 1);
}
uint64_t decimal(const std::string& value) {
  if (value.empty() || value.size() > 20) throw Error("invalid HTTP numeric field");
  uint64_t result = 0;
  for (unsigned char c : value) {
    if (c < '0' || c > '9' || result > (UINT64_MAX - (c - '0')) / 10)
      throw Error("invalid HTTP numeric field");
    result = result * 10 + c - '0';
  }
  return result;
}
bool strong_etag(const std::string& value) {
  if (value.size() < 2 || value.front() != '"' || value.back() != '"') return false;
  for (size_t i = 1; i + 1 < value.size(); ++i) {
    unsigned char c = static_cast<unsigned char>(value[i]);
    if (c == '"' || c < 0x21 || c == 0x7f) return false;
  }
  return true;
}

struct ParsedURL { std::string url, scheme; };
ParsedURL checked_url(const std::string& value, const std::string& base = "") {
  std::unique_ptr<CURLU, decltype(&curl_url_cleanup)> u(curl_url(), curl_url_cleanup);
  if (!u) throw Error("cannot parse HTTP URL");
  if ((!base.empty() && curl_url_set(u.get(), CURLUPART_URL, base.c_str(), 0) != CURLUE_OK) ||
      curl_url_set(u.get(), CURLUPART_URL, value.c_str(), 0) != CURLUE_OK)
    throw Error("invalid HTTP URL");
  auto part = [&](CURLUPart which) {
    char* out = nullptr;
    const auto result = curl_url_get(u.get(), which, &out, 0);
    if (result != CURLUE_OK) return std::string();
    std::string text(out); curl_free(out); return text;
  };
  const auto scheme = lower(part(CURLUPART_SCHEME));
  if (scheme != "http" && scheme != "https") throw Error("downloads require an HTTP or HTTPS URL");
  if (!part(CURLUPART_USER).empty() || !part(CURLUPART_PASSWORD).empty())
    throw Error("credentials in download URLs are not supported");
  curl_url_set(u.get(), CURLUPART_FRAGMENT, nullptr, 0);
  return {part(CURLUPART_URL), scheme};
}

struct Config {
  std::string original_url, url, scheme, output, expected, etag;
  uint64_t chunk = 4 * 1024 * 1024, size = 0;
  unsigned max_streams = 8, streams = 0, timeout = 60;
  bool size_known = false, json = false, quiet = false;
};
struct Stats {
  uint64_t wire = 0, accepted = 0, resumed = 0, connections = 0;
  unsigned streams = 1;
  long version = 0;
};
struct Range { uint64_t first = 0, last = 0, total = 0; bool unsatisfied = false; };
Range parse_range(const std::string& value) {
  if (value.compare(0, 6, "bytes ") != 0) throw Error("unsupported or missing Content-Range");
  const auto slash = value.find('/', 6);
  if (slash == std::string::npos || value.find('/', slash + 1) != std::string::npos)
    throw Error("invalid Content-Range");
  Range r;
  r.total = decimal(value.substr(slash + 1));
  if (value.substr(6, slash - 6) == "*") { r.unsatisfied = true; return r; }
  const auto dash = value.find('-', 6);
  if (dash == std::string::npos || dash >= slash) throw Error("invalid Content-Range");
  r.first = decimal(value.substr(6, dash - 6));
  r.last = decimal(value.substr(dash + 1, slash - dash - 1));
  if (r.first > r.last || r.last >= r.total) throw Error("invalid Content-Range bounds");
  return r;
}
enum class Mode { Probe, Piece, Full };
struct Response {
  long status = 0;
  std::string etag, encoding, content_range, location;
  uint64_t length = 0;
  bool has_length = false, validated = false;
};

struct Transfer {
  CurlEasy easy;
  CurlHeaders headers;
  const Config& config;
  Stats& stats;
  Mode mode;
  Response response;
  uint64_t first = 0, last = 0, received = 0, buffer_offset = 0;
  uint64_t piece_index = 0;
  unsigned attempts = 0;
  int fd = -1;
  size_t header_bytes = 0;
  bool probe_full = false, empty = false;
  std::string failure;
  Bytes buffer, prefix;
  std::unique_ptr<Hash> hash;
  char curl_error[CURL_ERROR_SIZE]{};

  Transfer(const Config& c, Stats& s, Mode m, int destination, uint64_t begin, uint64_t end,
           const Bytes& initial = {}) : config(c), stats(s), mode(m), first(begin), last(end),
           buffer_offset(begin), fd(destination) {
    buffer.reserve(BufferSize);
    if (mode != Mode::Probe) { hash = std::make_unique<Hash>(); if (!initial.empty()) hash->update(initial.data(), initial.size()); }
    option(easy.ptr, CURLOPT_URL, c.url.c_str());
    option(easy.ptr, CURLOPT_PROTOCOLS_STR, "http,https");
    option(easy.ptr, CURLOPT_REDIR_PROTOCOLS_STR, c.scheme == "https" ? "https" : "http,https");
    option(easy.ptr, CURLOPT_FOLLOWLOCATION, 1L);
    option(easy.ptr, CURLOPT_MAXREDIRS, 8L);
    option(easy.ptr, CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L);
    option(easy.ptr, CURLOPT_NETRC, static_cast<long>(CURL_NETRC_IGNORED));
    option(easy.ptr, CURLOPT_SSL_VERIFYPEER, 1L);
    option(easy.ptr, CURLOPT_SSL_VERIFYHOST, 2L);
    option(easy.ptr, CURLOPT_SSLVERSION, static_cast<long>(CURL_SSLVERSION_TLSv1_2));
    option(easy.ptr, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_2TLS));
    option(easy.ptr, CURLOPT_HTTP_CONTENT_DECODING, 0L);
    option(easy.ptr, CURLOPT_NOSIGNAL, 1L);
    option(easy.ptr, CURLOPT_PIPEWAIT, 1L);
    option(easy.ptr, CURLOPT_CONNECTTIMEOUT, static_cast<long>(c.timeout));
    option(easy.ptr, CURLOPT_LOW_SPEED_LIMIT, 1L);
    option(easy.ptr, CURLOPT_LOW_SPEED_TIME, static_cast<long>(c.timeout));
    option(easy.ptr, CURLOPT_BUFFERSIZE, static_cast<long>(BufferSize));
    option(easy.ptr, CURLOPT_USERAGENT, "ShardRush/1");
    option(easy.ptr, CURLOPT_ERRORBUFFER, curl_error);
    headers.add("Accept-Encoding: identity");
    if (mode != Mode::Probe && !c.etag.empty()) headers.add("If-Match: " + c.etag);
    if (mode != Mode::Full) {
      const auto range = std::to_string(first) + "-" + std::to_string(last);
      option(easy.ptr, CURLOPT_RANGE, range.c_str());
    }
    option(easy.ptr, CURLOPT_HTTPHEADER, headers.ptr);
    option(easy.ptr, CURLOPT_HEADERFUNCTION, &Transfer::on_header);
    option(easy.ptr, CURLOPT_HEADERDATA, this);
    option(easy.ptr, CURLOPT_WRITEFUNCTION, &Transfer::on_body);
    option(easy.ptr, CURLOPT_WRITEDATA, this);
  }
  void flush() {
    if (buffer.empty()) return;
    pwrite_all(fd, buffer.data(), buffer.size(), buffer_offset);
    buffer_offset += buffer.size();
    buffer.clear();
  }
  void validate() {
    auto& r = response;
    if (r.status >= 300 && r.status < 400 && !r.location.empty()) {
      char* current = nullptr;
      curl_easy_getinfo(easy.ptr, CURLINFO_EFFECTIVE_URL, &current);
      auto from = checked_url(current ? current : config.url);
      auto to = checked_url(r.location, from.url);
      if (from.scheme == "https" && to.scheme != "https") throw Error("HTTPS redirect downgrade refused");
      return;
    }
    if (r.status == 412) throw Error("HTTP source changed (If-Match failed); partial data retained");
    if (mode == Mode::Probe && r.status == 200) { probe_full = true; return; }
    if (mode == Mode::Probe && r.status == 416) {
      auto range = parse_range(r.content_range);
      if (!range.unsatisfied || range.total != 0) throw Error("unexpected unsatisfied probe range");
      empty = true; r.validated = true; return;
    }
    if (r.status != (mode == Mode::Full ? 200 : 206)) return;
    if (mode != Mode::Probe) {
      char* effective = nullptr;
      curl_easy_getinfo(easy.ptr, CURLINFO_EFFECTIVE_URL, &effective);
      if (!effective || checked_url(effective).url != config.url)
        throw Error("HTTP resource URL changed after the probe; refusing to combine resource identities");
    }
    if (!r.encoding.empty() && lower(r.encoding) != "identity") throw Error("encoded HTTP bodies cannot be placed at file offsets");
    if (mode != Mode::Probe && !config.etag.empty() && r.etag != config.etag)
      throw Error("HTTP source validator changed or disappeared");
    if (mode != Mode::Full) {
      auto range = parse_range(r.content_range);
      const auto expected_end = mode == Mode::Probe ? std::min(last, range.total - 1) : last;
      if (range.unsatisfied || range.first != first || range.last != expected_end ||
          (mode == Mode::Piece && range.total != config.size))
        throw Error("HTTP Content-Range does not match the requested object extent");
      last = expected_end;
      if (r.has_length && r.length != last - first + 1) throw Error("HTTP range Content-Length mismatch");
    } else if (config.size_known && r.has_length && r.length != config.size) {
      throw Error("HTTP object size changed before sequential download");
    }
    r.validated = true;
  }
  static size_t on_header(char* data, size_t unit, size_t count, void* context) noexcept {
    auto& t = *static_cast<Transfer*>(context);
    try {
      if (unit && count > SIZE_MAX / unit) throw Error("HTTP header overflow");
      const size_t n = unit * count;
      t.header_bytes += n;
      if (t.header_bytes > 256 * 1024) throw Error("HTTP response headers too large");
      std::string line(data, n);
      if (line.compare(0, 5, "HTTP/") == 0) {
        t.response = Response{};
        t.probe_full = false;
        t.empty = false;
        const auto space = line.find(' ');
        if (space == std::string::npos || space + 4 > line.size()) throw Error("invalid HTTP status");
        t.response.status = static_cast<long>(decimal(line.substr(space + 1, 3)));
      } else if (line == "\r\n" || line == "\n") {
        t.validate();
      } else {
        const auto colon = line.find(':');
        if (colon != std::string::npos) {
          auto name = lower(line.substr(0, colon));
          auto value = trim(line.substr(colon + 1));
          auto unique = [&](std::string& target) {
            if (!target.empty() && target != value) throw Error("conflicting HTTP response headers");
            target = value;
          };
          if (name == "etag") unique(t.response.etag);
          else if (name == "content-range") unique(t.response.content_range);
          else if (name == "content-encoding") unique(t.response.encoding);
          else if (name == "location") unique(t.response.location);
          else if (name == "content-length") {
            auto length = decimal(value);
            if (t.response.has_length && t.response.length != length) throw Error("conflicting Content-Length");
            t.response.length = length; t.response.has_length = true;
          }
        }
      }
      return n;
    } catch (const std::exception& e) { t.failure = e.what(); return 0; }
    catch (...) { t.failure = "HTTP header callback failed"; return 0; }
  }
  static size_t on_body(char* data, size_t unit, size_t count, void* context) noexcept {
    auto& t = *static_cast<Transfer*>(context);
    try {
      if (unit && count > SIZE_MAX / unit) throw Error("HTTP body overflow");
      const size_t n = unit * count;
      t.stats.wire += n;
      if (t.probe_full || t.empty) return 0; // A 200 probe is intentionally stopped before any file write.
      if (!t.response.validated) return 0; // Never persist error or unvalidated response bodies.
      const auto limit = t.mode == Mode::Full ? (t.config.size_known ? t.config.size : static_cast<uint64_t>(INT64_MAX)) : t.last - t.first + 1;
      if (t.received > limit || n > limit - t.received) throw Error("HTTP body exceeds its declared object extent");
      if (t.mode == Mode::Probe) {
        t.prefix.insert(t.prefix.end(), data, data + n);
      } else {
        t.hash->update(data, n);
        size_t pos = 0;
        while (pos < n) {
          const auto take = std::min(n - pos, BufferSize - t.buffer.size());
          t.buffer.insert(t.buffer.end(), data + pos, data + pos + take);
          pos += take;
          if (t.buffer.size() == BufferSize) t.flush();
        }
        t.stats.accepted += n;
      }
      t.received += n;
      return n;
    } catch (const std::exception& e) { t.failure = e.what(); return 0; }
    catch (...) { t.failure = "HTTP write callback failed"; return 0; }
  }
  void account() {
    long count = 0;
    curl_easy_getinfo(easy.ptr, CURLINFO_NUM_CONNECTS, &count);
    if (count > 0) stats.connections += static_cast<uint64_t>(count);
    curl_easy_getinfo(easy.ptr, CURLINFO_HTTP_VERSION, &stats.version);
  }
};

bool transient_status(long status) { return status == 408 || status == 429 || status == 500 || status == 502 || status == 503 || status == 504; }
bool transient_code(CURLcode code) {
  return code == CURLE_OPERATION_TIMEDOUT || code == CURLE_COULDNT_CONNECT || code == CURLE_COULDNT_RESOLVE_HOST ||
         code == CURLE_RECV_ERROR || code == CURLE_SEND_ERROR || code == CURLE_PARTIAL_FILE ||
         code == CURLE_HTTP2 || code == CURLE_HTTP2_STREAM || code == CURLE_GOT_NOTHING;
}
std::string transfer_problem(const Transfer& t, CURLcode code) {
  if (!t.failure.empty()) return t.failure;
  if (t.mode == Mode::Probe && t.probe_full && (code == CURLE_OK || code == CURLE_WRITE_ERROR)) return {};
  if (t.mode == Mode::Probe && t.empty && (code == CURLE_OK || code == CURLE_WRITE_ERROR)) return {};
  if (t.response.status != (t.mode == Mode::Full ? 200 : 206))
    return "HTTP server returned status " + std::to_string(t.response.status);
  if (code != CURLE_OK) return std::string("HTTP transfer failed: ") + curl_easy_strerror(code);
  if (!t.response.validated) return "HTTP response was not validated";
  const uint64_t expected = t.mode == Mode::Full ? (t.config.size_known ? t.config.size : t.received) : t.last - t.first + 1;
  if (t.received != expected) return "HTTP response body is truncated";
  return {};
}
double retry_delay(const Transfer& t, unsigned attempt) {
  curl_off_t suggested = 0;
  curl_easy_getinfo(t.easy.ptr, CURLINFO_RETRY_AFTER, &suggested);
  if (suggested > 60) throw Error("HTTP server requests a long Retry-After delay; partial data retained for a later retry");
  const double jitter = static_cast<double>((t.piece_index * 37 + attempt * 17) % 101) / 1000.0;
  return std::max(static_cast<double>(std::max<curl_off_t>(0, suggested)), static_cast<double>(1u << (attempt - 1)) + jitter);
}
CURLcode perform_one(CurlMulti& multi, Transfer& t) {
  multi_check(curl_multi_add_handle(multi.ptr, t.easy.ptr));
  try {
    int running = 0;
    do {
      multi_check(curl_multi_perform(multi.ptr, &running));
      if (running) multi_check(curl_multi_poll(multi.ptr, nullptr, 0, 100, nullptr));
    } while (running);
    int left = 0;
    CURLMsg* message;
    CURLcode result = CURLE_FAILED_INIT;
    while ((message = curl_multi_info_read(multi.ptr, &left)))
      if (message->msg == CURLMSG_DONE && message->easy_handle == t.easy.ptr) result = message->data.result;
    multi_check(curl_multi_remove_handle(multi.ptr, t.easy.ptr));
    t.account();
    return result;
  } catch (...) { curl_multi_remove_handle(multi.ptr, t.easy.ptr); throw; }
}
std::unique_ptr<Transfer> single(CurlMulti& multi, Config& config, Stats& stats, Mode mode, int fd) {
  for (unsigned attempt = 1; ; ++attempt) {
    if (mode == Mode::Full && ftruncate(fd, 0) != 0) throw Error(errno_text("reset partial download"));
    auto t = std::make_unique<Transfer>(config, stats, mode, fd, 0, std::min<uint64_t>(config.chunk, 64 * 1024) - 1);
    auto code = perform_one(multi, *t);
    auto error = transfer_problem(*t, code);
    if (error.empty()) { if (mode == Mode::Full) t->flush(); return t; }
    if (!t->failure.empty() || attempt >= MaxAttempts || (!transient_status(t->response.status) && !transient_code(code)))
      throw Error(error);
    const double until = monotonic_seconds() + retry_delay(*t, attempt);
    while (monotonic_seconds() < until) {
      const auto millis = static_cast<int>(std::min(100.0, (until - monotonic_seconds()) * 1000.0));
      if (millis > 0) multi_check(curl_multi_poll(multi.ptr, nullptr, 0, millis, nullptr));
    }
  }
}

struct Piece { bool done = false; Digest digest{}; };
struct Partial {
  const Config& config;
  std::string path, state;
  Fd file;
  std::vector<Piece> pieces;
  Digest identity{};
  uint64_t dirty = 0;
  double last_save = 0;
  bool journal_ready = false;

  explicit Partial(const Config& c) : config(c), path(c.output + ".sr-http.part"), state(c.output + ".sr-http.state") {
    struct stat st{};
    if (lstat(c.output.c_str(), &st) == 0) throw Error("output already exists; refusing to overwrite it");
    if (errno != ENOENT) throw Error(errno_text("inspect output"));
    file.reset(open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (file.get() < 0) throw Error(errno_text("open partial download"));
    if (fstat(file.get(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_uid != getuid())
      throw Error("partial download must be an owned regular file with one link");
    if (flock(file.get(), LOCK_EX | LOCK_NB) != 0) throw Error("another download is using this output");
  }
  uint64_t length(size_t index) const { return std::min(config.chunk, config.size - static_cast<uint64_t>(index) * config.chunk); }
  void prepare(bool ranged, Stats& stats) {
    Encoder binding;
    binding.string(config.original_url); binding.string(config.url); binding.string(config.etag); binding.string(config.expected);
    binding.u64(config.size); binding.u64(config.chunk); binding.u8(ranged ? 1 : 0);
    identity = sha256(binding.data.data(), binding.data.size());
    const uint64_t count = ranged ? config.size / config.chunk + (config.size % config.chunk != 0) : 0;
    if (count > MaxPieces) throw Error("file needs too many HTTP pieces; use a larger --chunk-size");
    pieces.resize(static_cast<size_t>(count));
    Fd saved(open(state.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    struct stat st{};
    if (saved.get() >= 0) {
      if (fstat(saved.get(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid() ||
          st.st_size < 96 || static_cast<uint64_t>(st.st_size) > MaxPieces * 33 + 1024)
        throw Error("invalid HTTP resume state");
      Bytes bytes(static_cast<size_t>(st.st_size));
      pread_all(saved.get(), bytes.data(), bytes.size(), 0);
      auto checksum = sha256(bytes.data(), bytes.size() - 32);
      if (!std::equal(checksum.begin(), checksum.end(), bytes.end() - 32)) throw Error("HTTP resume state checksum failed");
      bytes.resize(bytes.size() - 32);
      Decoder in(bytes);
      const auto magic = in.bytes(8);
      if (std::string(magic.begin(), magic.end()) != "SRHTTP2\n") throw Error("unsupported HTTP resume state");
      const auto size = in.u64(), chunk = in.u64();
      const auto old_identity = in.bytes(32);
      const auto old_count = in.u64();
      if (size != config.size || chunk != config.chunk || old_count != count ||
          !std::equal(identity.begin(), identity.end(), old_identity.begin()))
        throw Error("HTTP source identity or chunk size changed; use a new output or explicitly remove its partial files");
      if (fstat(file.get(), &st) != 0) throw Error(errno_text("inspect partial data"));
      for (size_t i = 0; i < pieces.size(); ++i) {
        const auto done = in.u8();
        if (done > 1) throw Error("invalid HTTP resume bitmap");
        auto digest = in.bytes(32);
        if (done && static_cast<uint64_t>(st.st_size) >= static_cast<uint64_t>(i) * config.chunk + length(i)) {
          auto actual = hash_region(file.get(), static_cast<uint64_t>(i) * config.chunk, length(i));
          if (std::equal(actual.begin(), actual.end(), digest.begin())) {
            pieces[i].done = true; pieces[i].digest = actual; stats.resumed += length(i);
          }
        }
      }
      in.end();
    } else {
      if (errno != ENOENT) throw Error(errno_text("open HTTP resume state"));
      if (fstat(file.get(), &st) != 0) throw Error(errno_text("inspect partial data"));
      if (st.st_size != 0) throw Error("nonempty partial download has no identity journal; refusing to reuse it");
    }
    const auto allocation = config.size_known ? config.size : 0;
    if (allocation > static_cast<uint64_t>(INT64_MAX)) throw Error("HTTP file exceeds supported offset range");
    if (ftruncate(file.get(), static_cast<off_t>(allocation)) != 0) throw Error(errno_text("size partial download"));
    journal_ready = true;
    checkpoint(true);
  }
  void checkpoint(bool force = false) {
    if (!journal_ready || (!force && dirty < 16 * 1024 * 1024 && monotonic_seconds() - last_save < 1.0)) return;
    if (fdatasync(file.get()) != 0) throw Error(errno_text("synchronize partial download"));
    Encoder out;
    out.bytes("SRHTTP2\n", 8); out.u64(config.size); out.u64(config.chunk);
    out.bytes(identity.data(), identity.size()); out.u64(pieces.size());
    for (const auto& piece : pieces) { out.u8(piece.done ? 1 : 0); out.bytes(piece.digest.data(), piece.digest.size()); }
    const auto checksum = sha256(out.data.data(), out.data.size());
    out.bytes(checksum.data(), checksum.size());
    const auto temp = state + ".tmp." + std::to_string(getpid()) + "." + hex(random_bytes(6).data(), 6);
    Fd target(open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (target.get() < 0) throw Error(errno_text("create HTTP checkpoint"));
    try {
      write_all_fd(target.get(), out.data.data(), out.data.size());
      if (fdatasync(target.get()) != 0) throw Error(errno_text("synchronize HTTP checkpoint"));
      if (rename(temp.c_str(), state.c_str()) != 0) throw Error(errno_text("publish HTTP checkpoint"));
      sync_parent(state);
    } catch (...) { unlink(temp.c_str()); throw; }
    dirty = 0; last_save = monotonic_seconds();
  }
  void finish() {
    if (fdatasync(file.get()) != 0) throw Error(errno_text("synchronize completed download"));
    struct stat open_stat{}, path_stat{};
    if (fstat(file.get(), &open_stat) != 0 || lstat(path.c_str(), &path_stat) != 0 ||
        open_stat.st_ino != path_stat.st_ino || open_stat.st_dev != path_stat.st_dev || !S_ISREG(path_stat.st_mode))
      throw Error("partial download path changed before publication");
    if (link(path.c_str(), config.output.c_str()) != 0) throw Error(errno_text("publish download without overwrite"));
    sync_parent(config.output);
    if (unlink(path.c_str()) != 0) throw Error(errno_text("remove published partial name"));
    if (unlink(state.c_str()) != 0 && errno != ENOENT) throw Error(errno_text("remove completed checkpoint"));
    sync_parent(config.output);
  }
};

struct Work { size_t index; unsigned attempts; double ready; };
void ranges(CurlMulti& multi, Config& config, Stats& stats, Partial& partial, const Bytes& prefix) {
  std::deque<Work> pending;
  std::unordered_map<CURL*, std::unique_ptr<Transfer>> active;
  uint64_t done_bytes = stats.resumed;
  if (!partial.pieces.empty() && !partial.pieces[0].done && !prefix.empty()) {
    pwrite_all(partial.file.get(), prefix.data(), prefix.size(), 0);
    if (prefix.size() == partial.length(0)) {
      partial.pieces[0].done = true; partial.pieces[0].digest = sha256(prefix.data(), prefix.size());
      partial.dirty += prefix.size(); done_bytes += prefix.size();
    }
  }
  for (size_t i = 0; i < partial.pieces.size(); ++i) if (!partial.pieces[i].done) pending.push_back({i, 0, 0});
  unsigned desired = config.streams ? config.streams : 1;
  bool tune = !config.streams;
  double sample_time = monotonic_seconds(), previous_rate = 0, origin_ready = 0;
  uint64_t sample_bytes = stats.accepted;
  auto cancel = [&]() { for (auto& item : active) curl_multi_remove_handle(multi.ptr, item.first); active.clear(); };
  try {
    while (!pending.empty() || !active.empty()) {
      const auto now = monotonic_seconds();
      for (auto it = pending.begin(); it != pending.end() && active.size() < desired && now >= origin_ready; ) {
        if (it->ready > now) { ++it; continue; }
        const Work work = *it;
        it = pending.erase(it);
        const auto start = static_cast<uint64_t>(work.index) * config.chunk;
        const auto first = start + (work.index == 0 ? prefix.size() : 0);
        auto t = std::make_unique<Transfer>(config, stats, Mode::Piece, partial.file.get(), first,
                                          start + partial.length(work.index) - 1, work.index == 0 ? prefix : Bytes{});
        t->piece_index = work.index; t->attempts = work.attempts + 1;
        auto* handle = t->easy.ptr;
        multi_check(curl_multi_add_handle(multi.ptr, handle));
        active.emplace(handle, std::move(t));
        stats.streams = std::max(stats.streams, static_cast<unsigned>(active.size()));
      }
      int running = 0;
      multi_check(curl_multi_perform(multi.ptr, &running));
      int left = 0;
      while (auto* message = curl_multi_info_read(multi.ptr, &left)) {
        if (message->msg != CURLMSG_DONE) continue;
        const CURLcode result = message->data.result; // CURLMsg storage is invalidated by handle removal.
        auto found = active.find(message->easy_handle);
        if (found == active.end()) throw Error("unexpected HTTP completion");
        auto t = std::move(found->second); active.erase(found);
        multi_check(curl_multi_remove_handle(multi.ptr, t->easy.ptr));
        t->account();
        const auto problem = transfer_problem(*t, result);
        if (!problem.empty()) {
          if (!t->failure.empty() || t->attempts >= MaxAttempts ||
              (!transient_status(t->response.status) && !transient_code(result))) throw Error(problem);
          const auto delay = retry_delay(*t, t->attempts);
          origin_ready = std::max(origin_ready, monotonic_seconds() + delay);
          pending.push_front({static_cast<size_t>(t->piece_index), t->attempts, origin_ready});
          if (t->response.status == 429 || t->response.status == 503) { desired = std::max(1u, desired / 2); tune = false; }
        } else {
          t->flush();
          auto& piece = partial.pieces[static_cast<size_t>(t->piece_index)];
          piece.digest = t->hash->finish(); piece.done = true;
          const auto size = partial.length(static_cast<size_t>(t->piece_index));
          partial.dirty += size; done_bytes += size;
          partial.checkpoint();
        }
      }
      const auto elapsed = monotonic_seconds() - sample_time;
      if (tune && elapsed >= 0.5 && !pending.empty()) {
        const double rate = static_cast<double>(stats.accepted - sample_bytes) / elapsed;
        if (previous_rate == 0 || rate > previous_rate * 1.08) desired = std::min(config.max_streams, desired + 1);
        else { if (rate < previous_rate * 0.85) desired = std::max(1u, desired / 2); tune = false; }
        previous_rate = rate; sample_bytes = stats.accepted; sample_time = monotonic_seconds();
      }
      // Do not insert a poll delay between ready requests on a fast connection.
      const auto ready_now = monotonic_seconds();
      const bool can_start = active.size() < desired && ready_now >= origin_ready &&
          std::any_of(pending.begin(), pending.end(), [&](const Work& work) { return work.ready <= ready_now; });
      if (!can_start && (!active.empty() || !pending.empty())) multi_check(curl_multi_poll(multi.ptr, nullptr, 0, 100, nullptr));
    }
    if (done_bytes != config.size) throw Error("HTTP scheduler finished with missing bytes");
    partial.checkpoint(true);
  } catch (...) {
    cancel();
    // Retain only completed pieces; never claim an interrupted range is resumable.
    partial.checkpoint(true);
    throw;
  }
}

Config configuration(const Args& args) {
  auto options = parse_options(args, {"json", "quiet"});
  const std::set<std::string> allowed = {"output", "streams", "max-streams", "chunk-size", "sha256", "timeout", "json", "quiet"};
  for (const auto& item : options.values) if (!allowed.count(item.first)) throw Error("unknown download option --" + item.first);
  if (options.positional.size() != 1 || !options.has("output"))
    throw Error("usage: shardrush download URL --output FILE [--streams auto|N] [--sha256 HEX]");
  Config c;
  auto url = checked_url(options.positional.front());
  c.original_url = c.url = url.url; c.scheme = url.scheme;
  c.output = options.get("output");
  if (c.output.empty() || c.output.back() == '/') throw Error("--output must name a file");
  const auto max_streams = options.number("max-streams", 8);
  if (!max_streams || max_streams > 32) throw Error("--max-streams must be between 1 and 32");
  c.max_streams = static_cast<unsigned>(max_streams);
  auto streams = options.get("streams", "auto");
  if (streams != "auto") {
    auto value = decimal(streams);
    if (!value || value > c.max_streams) throw Error("--streams must be auto or 1 through --max-streams");
    c.streams = static_cast<unsigned>(value);
  }
  c.chunk = parse_size(options.get("chunk-size", "4MiB"));
  if (c.chunk < 16 * 1024 || c.chunk > 64 * 1024 * 1024) throw Error("--chunk-size must be between 16 KiB and 64 MiB");
  auto timeout = options.number("timeout", 60);
  if (!timeout || timeout > 3600) throw Error("--timeout must be between 1 and 3600 seconds");
  c.timeout = static_cast<unsigned>(timeout);
  c.expected = lower(options.get("sha256"));
  if (!c.expected.empty() && (c.expected.size() != 64 || unhex(c.expected).size() != 32)) throw Error("--sha256 requires 64 hexadecimal characters");
  c.json = options.has("json"); c.quiet = options.has("quiet");
  return c;
}
} // namespace

int download_main(const Args& args) {
  static CurlGlobal curl;
  auto config = configuration(args);
  const auto start = monotonic_seconds();
  Stats stats;
  Partial partial(config);
  CurlMulti multi;
  multi_check(curl_multi_setopt(multi.ptr, CURLMOPT_MAX_HOST_CONNECTIONS, static_cast<long>(config.max_streams)));
  multi_check(curl_multi_setopt(multi.ptr, CURLMOPT_MAX_TOTAL_CONNECTIONS, static_cast<long>(config.max_streams)));
  auto probe = single(multi, config, stats, Mode::Probe, -1);
  char* effective = nullptr;
  curl_easy_getinfo(probe->easy.ptr, CURLINFO_EFFECTIVE_URL, &effective);
  auto destination = checked_url(effective ? effective : config.url);
  config.url = destination.url; config.scheme = destination.scheme;
  if (strong_etag(probe->response.etag)) config.etag = probe->response.etag;
  if (probe->empty) { config.size = 0; config.size_known = true; }
  else if (!probe->probe_full) { config.size = parse_range(probe->response.content_range).total; config.size_known = true; }
  else if (probe->response.has_length) { config.size = probe->response.length; config.size_known = true; }
  const bool ranged = !probe->probe_full && (!config.etag.empty() || !config.expected.empty() || probe->empty);
  partial.prepare(ranged, stats);
  if (ranged) {
    ranges(multi, config, stats, partial, probe->prefix);
  } else {
    if (!config.quiet) std::cerr << "Using a sequential HTTP transfer: server has no safe range identity or ignores ranges.\n";
    auto full = single(multi, config, stats, Mode::Full, partial.file.get());
    config.size = full->received; config.size_known = true;
    if (ftruncate(partial.file.get(), static_cast<off_t>(config.size)) != 0) throw Error(errno_text("finish sequential download size"));
  }
  if (fdatasync(partial.file.get()) != 0) throw Error(errno_text("synchronize download before final hash"));
  const auto digest = hex(hash_region(partial.file.get(), 0, config.size));
  if (!config.expected.empty() && digest != config.expected) throw Error("download SHA-256 does not match --sha256; output was not published");
  partial.finish();
  const double seconds = std::max(0.000001, monotonic_seconds() - start);
  const double speed = static_cast<double>(config.size - stats.resumed) / (1024.0 * 1024.0 * seconds);
  if (config.json) {
    std::cout << std::setprecision(9) << "{\"direction\":\"download\",\"bytes\":" << config.size
              << ",\"wire_bytes\":" << stats.wire << ",\"resumed_bytes\":" << stats.resumed
              << ",\"seconds\":" << seconds << ",\"mib_per_second\":" << speed
              << ",\"streams\":" << stats.streams << ",\"sha256\":\"" << digest
              << "\",\"ranged\":" << (ranged ? "true" : "false") << ",\"connections_created\":" << stats.connections << "}\n";
  } else if (!config.quiet) {
    std::cout << "Downloaded " << config.size << " bytes in " << std::fixed << std::setprecision(3) << seconds
              << " s (" << speed << " MiB/s), " << stats.streams << " active request(s) peak\nSHA-256 " << digest << '\n';
  }
  return 0;
}
} // namespace sr
