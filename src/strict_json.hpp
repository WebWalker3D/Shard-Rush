// SPDX-License-Identifier: CPAL-1.0
#pragma once
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>
#include <utility>

namespace sr::json {
struct Error : std::runtime_error { using std::runtime_error::runtime_error; };
struct Limits {
    size_t bytes = 64ULL * 1024 * 1024;
    size_t depth = 16;
    size_t string_bytes = 4096;
    size_t key_bytes = 128;
    size_t array_items = 1000000;
    size_t object_items = 1000000;
    // Conservative allocation accounting, including container/node overhead.
    size_t allocation_bytes = 512ULL * 1024 * 1024;
};

// No floating point conversion occurs. Every accepted JSON number has integer
// syntax and a magnitude <= UINT64_MAX. Signed access additionally checks INT64.
class Value {
public:
    struct Integer { bool negative = false; uint64_t magnitude = 0; };
    using Array = std::vector<Value>;
    using Object = std::map<std::string, Value>;
    enum class Kind { Null, Boolean, Integer, String, Array, Object };
    using Storage = std::variant<std::monostate, bool, Integer, std::string, Array, Object>;
    Value() = default;
    explicit Value(Storage value) : value_(std::move(value)) {}
    explicit Value(bool value) : value_(std::in_place_type<bool>, value) {}
    explicit Value(Integer value) : value_(std::in_place_type<Integer>, value) {}
    explicit Value(std::string value) : value_(std::in_place_type<std::string>, std::move(value)) {}
    explicit Value(Array value) : value_(std::in_place_type<Array>, std::move(value)) {}
    explicit Value(Object value) : value_(std::in_place_type<Object>, std::move(value)) {}
    Kind kind() const noexcept { return static_cast<Kind>(value_.index()); }
    bool is_null() const noexcept { return kind() == Kind::Null; }
    bool as_bool() const;
    uint64_t as_u64() const;
    int64_t as_i64() const;
    const std::string& as_string() const;
    const Array& as_array() const;
    const Object& as_object() const;
    const Value& at(const std::string& key) const;
    bool contains(const std::string& key) const;
    // Require every named field, and reject all unlisted fields.
    void exact_keys(std::initializer_list<std::string_view> names) const;
private:
    Storage value_;
};

// Rejects invalid UTF-8, duplicate decoded keys, unpaired surrogate escapes,
// trailing input, fractional/exponent numbers and all exceeded Limits.
// Errors contain no input fragments, so credentials are never echoed.
Value parse(std::string_view input, const Limits& limits = {});
}
