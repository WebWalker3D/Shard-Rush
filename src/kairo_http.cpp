// SPDX-License-Identifier: CPAL-1.0
#include "kairo_internal.hpp"
#include "strict_json.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cstring>
#include <curl/curl.h>
#include <ctime>
#include <fcntl.h>
#include <limits>
#include <memory>
#include <sys/stat.h>
#include <unistd.h>

namespace sr::kairo {
namespace {
struct CurlGlobal {
    CurlGlobal() { if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) throw Error("KAIRO HTTP initialization failed"); }
    ~CurlGlobal() { curl_global_cleanup(); }
};
void curl_ready() { static CurlGlobal global; }
std::string lower(std::string value) {
    for (char& c : value) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return value;
}
std::string trim(const std::string& value) {
    auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    return value.substr(first, value.find_last_not_of(" \t\r\n") - first + 1);
}
uint64_t decimal(const std::string& value) {
    uint64_t n = 0;
    if (value.empty() || value.size() > 20) throw Error("invalid KAIRO HTTP integer");
    for (unsigned char c : value) {
        if (c < '0' || c > '9' || n > (UINT64_MAX - (c - '0')) / 10) throw Error("invalid KAIRO HTTP integer");
        n = n * 10 + c - '0';
    }
    return n;
}
struct URL {
    std::unique_ptr<CURLU, decltype(&curl_url_cleanup)> handle{curl_url(), curl_url_cleanup};
    std::string part(CURLUPart p) const {
        char* out = nullptr;
        if (curl_url_get(handle.get(), p, &out, 0) != CURLUE_OK) return {};
        std::string value(out); curl_free(out); return value;
    }
    explicit URL(const std::string& text, bool allow_http) {
        if (!handle || text.empty() || text.size() > 4096) throw Error("invalid KAIRO object URL");
        for (unsigned char c : text) if (c <= 0x20 || c == 0x7f) throw Error("invalid KAIRO object URL");
        if (curl_url_set(handle.get(), CURLUPART_URL, text.c_str(), 0) != CURLUE_OK)
            throw Error("invalid KAIRO object URL");
        const auto scheme = part(CURLUPART_SCHEME), host = part(CURLUPART_HOST);
        const auto separator = text.find("://");
        if (separator == std::string::npos) throw Error("invalid KAIRO object URL");
        const auto authority_end = text.find_first_of("/?#", separator + 3);
        auto authority = text.substr(separator + 3, authority_end == std::string::npos ? authority_end : authority_end - separator - 3);
        if (host.empty() || !part(CURLUPART_USER).empty() || !part(CURLUPART_PASSWORD).empty() ||
            text.find('#') != std::string::npos || authority.find('@') != std::string::npos)
            throw Error("invalid KAIRO object URL");
        if (scheme == "https") return;
        if (scheme != "http") throw Error("KAIRO object URL requires HTTP or HTTPS");
        // Inspect literal source spelling: libcurl otherwise normalizes legacy
        // integers/octal/shorthand IPv4 names into a loopback dotted quad.
        std::string literal = authority;
        if (!literal.empty() && literal.front() == '[') {
            const auto bracket = literal.find(']');
            if (bracket == std::string::npos) throw Error("invalid KAIRO object URL");
            literal = literal.substr(1, bracket - 1);
        } else {
            const auto colon = literal.find(':');
            if (colon != std::string::npos) literal.resize(colon);
        }
        bool loopback = literal == "localhost";
        in_addr v4{};
        if (inet_pton(AF_INET, literal.c_str(), &v4) == 1) loopback = (ntohl(v4.s_addr) >> 24) == 127;
        in6_addr v6{};
        if (inet_pton(AF_INET6, literal.c_str(), &v6) == 1)
            loopback = IN6_IS_ADDR_LOOPBACK(&v6) || (IN6_IS_ADDR_V4MAPPED(&v6) && v6.s6_addr[12] == 127);
        if (!allow_http && !loopback) throw Error("KAIRO HTTP outside literal loopback requires --allow-http");
    }
};
void check_expiry(int64_t seconds, uint32_t nanos) {
    if (!seconds) return;
    timespec now{};
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) throw Error("cannot check KAIRO ticket expiry");
    if (now.tv_sec > seconds || (now.tv_sec == seconds && static_cast<uint64_t>(now.tv_nsec) >= nanos))
        throw Error("KAIRO ticket expired");
}
std::pair<int64_t, uint32_t> expiry(const std::string& s) {
    auto fail = []() -> void { throw Error("invalid KAIRO ticket RFC3339 expiry"); };
    auto digits = [&](size_t p, size_t n) -> int {
        if (p + n > s.size()) fail();
        int v = 0;
        for (size_t i = p; i < p + n; ++i) { if (s[i] < '0' || s[i] > '9') fail(); v = v * 10 + s[i] - '0'; }
        return v;
    };
    if (s.size() < 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':') fail();
    int y = digits(0, 4), mo = digits(5, 2), day = digits(8, 2), hour = digits(11, 2), minute = digits(14, 2), sec = digits(17, 2);
    bool leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    static const int days[] = {31,28,31,30,31,30,31,31,30,31,30,31};
    if (mo < 1 || mo > 12 || day < 1 || day > days[mo - 1] + (mo == 2 && leap) || hour > 23 || minute > 59 || sec > 59) fail();
    size_t p = 19;
    uint32_t nanos = 0;
    if (s[p] == '.') {
        ++p; size_t count = 0;
        while (p < s.size() && s[p] >= '0' && s[p] <= '9') {
            if (count < 9) nanos = nanos * 10 + s[p] - '0';
            ++p; ++count;
        }
        if (!count) fail();
        while (count++ < 9) nanos *= 10;
    }
    int offset = 0;
    if (p < s.size() && s[p] == 'Z') ++p;
    else if (p + 6 == s.size() && (s[p] == '+' || s[p] == '-') && s[p + 3] == ':') {
        int hh = digits(p + 1, 2), mm = digits(p + 4, 2);
        if (hh > 23 || mm > 59) fail();
        offset = (hh * 3600 + mm * 60) * (s[p] == '+' ? 1 : -1); p += 6;
    } else fail();
    if (p != s.size()) fail();
    tm t{}; t.tm_year = y - 1900; t.tm_mon = mo - 1; t.tm_mday = day; t.tm_hour = hour; t.tm_min = minute; t.tm_sec = sec;
    int64_t seconds = static_cast<int64_t>(timegm(&t)) - offset;
    if (seconds <= 0) throw Error("KAIRO ticket expired");
    check_expiry(seconds, nanos);
    return {seconds, nanos};
}

template<typename T> void option(CURL* handle, CURLoption key, T value) {
    if (curl_easy_setopt(handle, key, value) != CURLE_OK) throw Error("unsupported KAIRO HTTP option");
}
struct Transfer {
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> easy{curl_easy_init(), curl_easy_cleanup};
    curl_slist* headers = nullptr;
    v4::SourceStats& stats;
    Bytes bytes;
    uint64_t start, size, total, content_length = 0;
    bool ranged, has_length = false, done_headers = false;
    int status = 0;
    size_t header_bytes = 0;
    std::set<std::string> fields;
    std::string range, failure;
    Transfer(const HttpConfig& config, const std::string& url, uint64_t offset, uint64_t length, uint64_t object_size, bool is_range, v4::SourceStats& statistics)
        : stats(statistics), start(offset), size(length), total(object_size), ranged(is_range) {
        if (!easy) throw Error("cannot allocate KAIRO HTTP handle");
        auto add = [&](const std::string& h) {
            auto* next = curl_slist_append(headers, h.c_str());
            if (!next) throw Error("cannot allocate KAIRO HTTP header");
            headers = next;
        };
        add("Accept-Encoding: identity"); add("Connection: close");
        if (!config.token.empty()) add("Authorization: Bearer " + config.token);
        option(easy.get(), CURLOPT_URL, url.c_str());
        option(easy.get(), CURLOPT_PROTOCOLS_STR, "http,https");
        option(easy.get(), CURLOPT_FOLLOWLOCATION, 0L);
        option(easy.get(), CURLOPT_MAXREDIRS, 0L);
        option(easy.get(), CURLOPT_NETRC, static_cast<long>(CURL_NETRC_IGNORED));
        option(easy.get(), CURLOPT_SSL_VERIFYPEER, 1L); option(easy.get(), CURLOPT_SSL_VERIFYHOST, 2L);
        option(easy.get(), CURLOPT_SSLVERSION, static_cast<long>(CURL_SSLVERSION_TLSv1_2));
        if (!config.ca.empty()) option(easy.get(), CURLOPT_CAINFO, config.ca.c_str());
        option(easy.get(), CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_1_1));
        option(easy.get(), CURLOPT_HTTP_CONTENT_DECODING, 0L);
        option(easy.get(), CURLOPT_HTTP_TRANSFER_DECODING, 0L);
        // Independently enforce Content-Length while reading to the server's
        // requested close, so bytes after the declared body are rejected too.
        option(easy.get(), CURLOPT_IGNORE_CONTENT_LENGTH, 1L);
        option(easy.get(), CURLOPT_FORBID_REUSE, 1L);
        option(easy.get(), CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L);
        option(easy.get(), CURLOPT_NOSIGNAL, 1L);
        option(easy.get(), CURLOPT_CONNECTTIMEOUT, static_cast<long>(config.timeout));
        option(easy.get(), CURLOPT_TIMEOUT, static_cast<long>(config.timeout));
        option(easy.get(), CURLOPT_HTTPHEADER, headers);
        option(easy.get(), CURLOPT_HEADERFUNCTION, &Transfer::header);
        option(easy.get(), CURLOPT_HEADERDATA, this);
        option(easy.get(), CURLOPT_WRITEFUNCTION, &Transfer::body);
        option(easy.get(), CURLOPT_WRITEDATA, this);
        if (ranged) {
            auto extent = std::to_string(start) + "-" + std::to_string(start + size - 1);
            option(easy.get(), CURLOPT_RANGE, extent.c_str());
        }
    }
    ~Transfer() { curl_slist_free_all(headers); }
    void validate() {
        if (status != (ranged ? 206 : 200)) throw Error("KAIRO HTTP status rejected");
        if (!has_length || content_length > (ranged ? size : MaxManifest) || (ranged && content_length != size))
            throw Error("KAIRO HTTP Content-Length rejected");
        const auto expected = "bytes " + std::to_string(start) + "-" + std::to_string(start + size - 1) + "/" + std::to_string(total);
        if ((ranged && range != expected) || (!ranged && !range.empty())) throw Error("KAIRO HTTP Content-Range rejected");
        bytes.reserve(static_cast<size_t>(content_length));
        done_headers = true;
    }
    static size_t header(char* data, size_t width, size_t count, void* opaque) {
        auto& t = *static_cast<Transfer*>(opaque);
        if (count && width > SIZE_MAX / count) return 0;
        const size_t n = width * count;
        try {
            if (n > 65536 - t.header_bytes) throw Error("KAIRO HTTP header limit exceeded");
            t.header_bytes += n;
            std::string line(data, n);
            if (line.compare(0, 5, "HTTP/") == 0) {
                if (t.done_headers) throw Error("unexpected KAIRO HTTP response sequence");
                const auto space = line.find(' ');
                if (space == std::string::npos || space + 4 >= line.size()) throw Error("invalid KAIRO HTTP status");
                t.status = static_cast<int>(decimal(line.substr(space + 1, 3)));
                t.has_length = false; t.content_length = 0; t.range.clear(); t.fields.clear();
            } else if (line == "\r\n" || line == "\n") {
                if (t.status >= 200) t.validate();
            } else {
                if (t.done_headers || line.empty() || line.front() == ' ' || line.front() == '\t') throw Error("invalid KAIRO HTTP header framing");
                auto colon = line.find(':');
                if (colon == std::string::npos) throw Error("invalid KAIRO HTTP header");
                auto name = lower(line.substr(0, colon)), value = trim(line.substr(colon + 1));
                if (name == "content-length" || name == "content-range" || name == "content-encoding" || name == "transfer-encoding") {
                    if (!t.fields.insert(name).second) throw Error("duplicate KAIRO HTTP framing header");
                    if (name == "content-length") { t.content_length = decimal(value); t.has_length = true; }
                    else if (name == "content-range") t.range = value;
                    else if (name == "transfer-encoding" || value != "identity") throw Error("KAIRO HTTP encoding rejected");
                }
            }
            return n;
        } catch (const std::exception& e) { t.failure = e.what(); return 0; }
    }
    static size_t body(char* data, size_t width, size_t count, void* opaque) {
        auto& t = *static_cast<Transfer*>(opaque);
        if (count && width > SIZE_MAX / count) return 0;
        size_t n = width * count;
        t.stats.fetched_bytes += n;
        try {
            if (!t.done_headers || n > t.content_length - t.bytes.size()) throw Error("KAIRO HTTP body exceeds declared length");
            t.bytes.insert(t.bytes.end(), reinterpret_cast<uint8_t*>(data), reinterpret_cast<uint8_t*>(data) + n);
            return n;
        } catch (const std::exception& e) { t.failure = e.what(); return 0; }
    }
    Bytes run() {
        ++stats.requests;
        const auto code = curl_easy_perform(easy.get());
        if (!failure.empty()) throw Error(failure);
        if (code != CURLE_OK) {
            if (code == CURLE_COULDNT_CONNECT || code == CURLE_COULDNT_RESOLVE_HOST || code == CURLE_OPERATION_TIMEDOUT ||
                code == CURLE_RECV_ERROR || code == CURLE_SEND_ERROR || code == CURLE_PARTIAL_FILE || code == CURLE_GOT_NOTHING)
                throw NetworkError("KAIRO object request transport failed");
            throw Error("KAIRO object request failed (TLS or protocol)");
        }
        if (!done_headers || bytes.size() != content_length) throw Error("KAIRO HTTP response truncated");
        return std::move(bytes);
    }
};
}

void validate_url(const std::string& url, bool allow_http) { curl_ready(); URL checked(url, allow_http); }
std::string direct_base(const std::string& value, bool allow_http) {
    curl_ready(); URL url(value, allow_http);
    if (value.find('?') != std::string::npos) throw Error("KAIRO base URL cannot contain a query");
    std::string out = value;
    while (!out.empty() && out.back() == '/') out.pop_back();
    return out;
}
Bytes fetch_object(const HttpConfig& config, const std::vector<std::string>& urls,
                   uint64_t start, uint64_t size, uint64_t total, bool ranged, v4::SourceStats& stats) {
    if (urls.empty() || urls.size() > 32 || (ranged && (!size || start > total || size > total - start)))
        throw Error("invalid KAIRO object request");
    for (const auto& url : urls) validate_url(url, config.allow_http);
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        check_expiry(config.expiry_seconds, config.expiry_nanos);
        try { return Transfer(config, urls[attempt % urls.size()], start, size, total, ranged, stats).run(); }
        catch (const NetworkError&) { if (attempt == 2) throw; }
    }
    throw Error("KAIRO object request failed");
}
Bytes read_local(const std::string& path, size_t max, const char* kind) {
    auto anchored = anchor_path(path);
    Fd file(openat(anchored.parent.get(), anchored.leaf.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    struct stat st{};
    if (file.get() < 0 || fstat(file.get(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || static_cast<uint64_t>(st.st_size) > max)
        throw Error(std::string("cannot read bounded KAIRO ") + kind);
    Bytes out(static_cast<size_t>(st.st_size));
    pread_all(file.get(), out.data(), out.size(), 0);
    uint8_t extra;
    if (pread(file.get(), &extra, 1, out.size()) != 0) throw Error(std::string("KAIRO ") + kind + " changed while reading");
    return out;
}
Ticket parse_ticket(const Bytes& bytes, const std::string& pin, bool allow_http) {
    if (!valid_digest(pin)) throw Error("KAIRO requires an independent lowercase manifest pin");
    const auto root = json::parse(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    root.exact_keys({"version", "manifest_sha256", "manifest_url", "pack_urls", "expires_at"});
    if (root.at("version").as_string() != "kairo/1" || root.at("manifest_sha256").as_string() != pin)
        throw Error("KAIRO ticket identity does not match independent pin");
    Ticket out;
    out.manifest_url = root.at("manifest_url").as_string(); validate_url(out.manifest_url, allow_http);
    auto expiration = expiry(root.at("expires_at").as_string());
    out.expiry_seconds = expiration.first; out.expiry_nanos = expiration.second;
    for (const auto& item : root.at("pack_urls").as_object()) {
        if (!valid_digest(item.first)) throw Error("invalid KAIRO ticket pack digest");
        const auto& urls = item.second.as_array();
        if (urls.empty() || urls.size() > 32) throw Error("invalid KAIRO ticket pack sources");
        auto& target = out.pack_urls[item.first];
        for (const auto& url : urls) { validate_url(url.as_string(), allow_http); target.push_back(url.as_string()); }
    }
    return out;
}
}
