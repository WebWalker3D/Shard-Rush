// SPDX-License-Identifier: CPAL-1.0
#include "strict_json.hpp"
#include <functional>
#include <iostream>
#include <limits>

using sr::json::parse;
static void require(bool condition) { if (!condition) throw std::runtime_error("strict JSON assertion failed"); }
static void rejects(const std::function<void()>& fn) {
    try { fn(); } catch (const sr::json::Error&) { return; }
    throw std::runtime_error("strict JSON accepted invalid input");
}
int main() {
    try {
        auto value = parse(R"({"n":18446744073709551615,"min":-9223372036854775808,"s":"\ud83d\ude80","b":true,"a":[null,0]})");
        value.exact_keys({"n", "min", "s", "b", "a"});
        require(value.at("n").as_u64() == UINT64_MAX);
        require(value.at("min").as_i64() == INT64_MIN);
        require(value.at("s").as_string() == "\xf0\x9f\x9a\x80");
        require(value.at("b").as_bool());
        require(value.at("a").as_array()[0].is_null());
        rejects([&] { value.at("n").as_i64(); });
        rejects([&] { value.at("min").as_u64(); });
        rejects([&] { value.exact_keys({"n"}); });
        for (const auto* input : {"", "[]x", "[1,]", "{\"a\":1,}", "01", "+1", "1.0", "1e0", "--1", "18446744073709551616",
                                  "-18446744073709551616", "{\"a\":1,\"\\u0061\":2}", "\"\\ud800\"", "\"\\udc00\"", "[true false]"})
            rejects([&] { parse(input); });
        for (auto input : {std::string("\"\xc0\x80\""), std::string("\"\xed\xa0\x80\""), std::string("\"\xf4\x90\x80\x80\"")})
            rejects([&] { parse(input); });
        sr::json::Limits limits;
        limits.bytes = 3; rejects([&] { parse("true", limits); });
        limits = {}; limits.depth = 1; rejects([&] { parse("[[0]]", limits); });
        limits = {}; limits.string_bytes = 2; rejects([&] { parse("\"abc\"", limits); });
        limits = {}; limits.key_bytes = 2; rejects([&] { parse("{\"abc\":0}", limits); });
        limits = {}; limits.array_items = 2; rejects([&] { parse("[0,1,2]", limits); });
        limits = {}; limits.object_items = 1; rejects([&] { parse("{\"a\":0,\"b\":1}", limits); });
        limits = {}; limits.allocation_bytes = 1; rejects([&] { parse("{}", limits); });
        std::cout << "strict JSON tests passed\n";
        return 0;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
