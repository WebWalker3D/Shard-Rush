// SPDX-License-Identifier: CPAL-1.0
#include "strict_json.hpp"
#include <algorithm>
#include <limits>

namespace sr::json {
namespace {
[[noreturn]] void bad(const char* message) { throw Error(message); }
void valid_utf8(std::string_view s) {
    for (size_t i = 0; i < s.size();) {
        unsigned char a = s[i++];
        if (a < 0x80) continue;
        unsigned n;
        uint32_t cp, minimum;
        if (a >= 0xc2 && a <= 0xdf) { n = 1; cp = a & 31; minimum = 0x80; }
        else if (a >= 0xe0 && a <= 0xef) { n = 2; cp = a & 15; minimum = 0x800; }
        else if (a >= 0xf0 && a <= 0xf4) { n = 3; cp = a & 7; minimum = 0x10000; }
        else bad("JSON is not valid UTF-8");
        if (s.size() - i < n) bad("JSON is not valid UTF-8");
        while (n--) {
            unsigned char b = s[i++];
            if ((b & 0xc0) != 0x80) bad("JSON is not valid UTF-8");
            cp = (cp << 6) | (b & 63);
        }
        if (cp < minimum || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
            bad("JSON is not valid UTF-8");
    }
}

class Parser {
    std::string_view s;
    const Limits& limits;
    size_t pos = 0, allocated = 0;
    void account(size_t n) {
        if (n > limits.allocation_bytes - allocated) bad("JSON allocation limit exceeded");
        allocated += n;
    }
    void ws() { while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n')) ++pos; }
    bool take(char c) { if (pos < s.size() && s[pos] == c) { ++pos; return true; } return false; }
    void require(char c) { if (!take(c)) bad("invalid JSON syntax"); }
    uint32_t hex4() {
        if (s.size() - pos < 4) bad("incomplete JSON Unicode escape");
        uint32_t cp = 0;
        for (unsigned n = 0; n < 4; ++n) {
            unsigned char c = s[pos++];
            cp <<= 4;
            if (c >= '0' && c <= '9') cp |= c - '0';
            else if (c >= 'a' && c <= 'f') cp |= c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') cp |= c - 'A' + 10;
            else bad("invalid JSON Unicode escape");
        }
        return cp;
    }
    static void utf8(std::string& out, uint32_t cp) {
        if (cp < 0x80) out += static_cast<char>(cp);
        else if (cp < 0x800) {
            out += static_cast<char>(0xc0 | (cp >> 6)); out += static_cast<char>(0x80 | (cp & 63));
        } else if (cp < 0x10000) {
            out += static_cast<char>(0xe0 | (cp >> 12)); out += static_cast<char>(0x80 | ((cp >> 6) & 63)); out += static_cast<char>(0x80 | (cp & 63));
        } else {
            out += static_cast<char>(0xf0 | (cp >> 18)); out += static_cast<char>(0x80 | ((cp >> 12) & 63));
            out += static_cast<char>(0x80 | ((cp >> 6) & 63)); out += static_cast<char>(0x80 | (cp & 63));
        }
    }
    std::string string(size_t max) {
        require('"');
        std::string out;
        for (;;) {
            if (pos == s.size()) bad("unterminated JSON string");
            unsigned char c = s[pos++];
            if (c == '"') break;
            if (c < 32) bad("unescaped JSON control character");
            if (c != '\\') out += static_cast<char>(c);
            else {
                if (pos == s.size()) bad("incomplete JSON escape");
                c = s[pos++];
                switch (c) {
                case '"': case '\\': case '/': out += static_cast<char>(c); break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'u': {
                    uint32_t cp = hex4();
                    if (cp >= 0xd800 && cp <= 0xdbff) {
                        require('\\'); require('u');
                        uint32_t low = hex4();
                        if (low < 0xdc00 || low > 0xdfff) bad("unpaired JSON surrogate");
                        cp = 0x10000 + ((cp - 0xd800) << 10) + low - 0xdc00;
                    } else if (cp >= 0xdc00 && cp <= 0xdfff) bad("unpaired JSON surrogate");
                    utf8(out, cp); break;
                }
                default: bad("invalid JSON escape");
                }
            }
            if (out.size() > max) bad("JSON string limit exceeded");
        }
        account(out.size() * 2 + 32);
        return out;
    }
    Value number() {
        Value::Integer number;
        number.negative = take('-');
        if (pos == s.size() || s[pos] < '0' || s[pos] > '9') bad("invalid JSON integer");
        bool zero = s[pos] == '0';
        size_t count = 0;
        while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') {
            unsigned digit = s[pos++] - '0';
            if ((zero && count) || number.magnitude > (UINT64_MAX - digit) / 10)
                bad("JSON integer overflow or leading zero");
            number.magnitude = number.magnitude * 10 + digit;
            ++count;
        }
        if (pos < s.size() && (s[pos] == '.' || s[pos] == 'e' || s[pos] == 'E'))
            bad("JSON integer syntax required");
        return Value(number);
    }
    Value value(size_t depth) {
        if (depth > limits.depth) bad("JSON nesting limit exceeded");
        ws();
        if (pos == s.size()) bad("missing JSON value");
        account(sizeof(Value) * 2 + 64);
        if (s[pos] == '"') return Value(string(limits.string_bytes));
        if (take('{')) {
            Value::Object out;
            ws();
            if (take('}')) return Value(std::move(out));
            for (;;) {
                if (out.size() >= limits.object_items) bad("JSON object limit exceeded");
                auto key = string(limits.key_bytes);
                if (out.find(key) != out.end()) bad("duplicate decoded JSON key");
                ws(); require(':');
                auto item = value(depth + 1);
                account(96);
                out.emplace(std::move(key), std::move(item));
                ws();
                if (take('}')) break;
                require(','); ws();
            }
            return Value(std::move(out));
        }
        if (take('[')) {
            Value::Array out;
            ws();
            if (take(']')) return Value(std::move(out));
            for (;;) {
                if (out.size() >= limits.array_items) bad("JSON array limit exceeded");
                out.push_back(value(depth + 1));
                ws();
                if (take(']')) break;
                require(',');
            }
            return Value(std::move(out));
        }
        for (auto literal : {std::string_view("true"), std::string_view("false"), std::string_view("null")}) {
            if (s.substr(pos, literal.size()) == literal) {
                pos += literal.size();
                return literal == "null" ? Value() : Value(literal == "true");
            }
        }
        return number();
    }
public:
    Parser(std::string_view input, const Limits& bounds) : s(input), limits(bounds) {}
    Value run() {
        if (s.size() > limits.bytes) bad("JSON byte limit exceeded");
        valid_utf8(s);
        auto result = value(0);
        ws();
        if (pos != s.size()) bad("trailing JSON input");
        return result;
    }
};
}

bool Value::as_bool() const { if (auto* p = std::get_if<bool>(&value_)) return *p; bad("JSON boolean required"); }
uint64_t Value::as_u64() const {
    const auto* p = std::get_if<Integer>(&value_);
    if (!p || (p->negative && p->magnitude)) bad("JSON unsigned integer required");
    return p->magnitude;
}
int64_t Value::as_i64() const {
    const auto* p = std::get_if<Integer>(&value_);
    if (!p) bad("JSON signed integer required");
    const uint64_t limit = uint64_t(INT64_MAX) + (p->negative ? 1 : 0);
    if (p->magnitude > limit) bad("JSON signed integer overflow");
    if (p->negative && p->magnitude == uint64_t(INT64_MAX) + 1) return INT64_MIN;
    return p->negative ? -static_cast<int64_t>(p->magnitude) : static_cast<int64_t>(p->magnitude);
}
const std::string& Value::as_string() const { if (auto* p = std::get_if<std::string>(&value_)) return *p; bad("JSON string required"); }
const Value::Array& Value::as_array() const { if (auto* p = std::get_if<Array>(&value_)) return *p; bad("JSON array required"); }
const Value::Object& Value::as_object() const { if (auto* p = std::get_if<Object>(&value_)) return *p; bad("JSON object required"); }
const Value& Value::at(const std::string& key) const {
    const auto& object = as_object();
    auto it = object.find(key);
    if (it == object.end()) bad("required JSON field missing");
    return it->second;
}
bool Value::contains(const std::string& key) const { return as_object().find(key) != as_object().end(); }
void Value::exact_keys(std::initializer_list<std::string_view> names) const {
    const auto& object = as_object();
    if (object.size() != names.size()) bad("unknown or missing JSON field");
    for (const auto& name : names) if (object.find(std::string(name)) == object.end()) bad("unknown or missing JSON field");
}
Value parse(std::string_view input, const Limits& limits) { return Parser(input, limits).run(); }
}
