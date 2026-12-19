#pragma once
// The strict JSON reader and atomic writer of trusted-devices.json, shared
// with the controller's hosts.json (viewer/host_directory.cpp). Platform
// free: the atomic replace has one backend per platform in host/src.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace rwn::host::json_file {

// The reason is fixed text; file contents are never echoed.
[[noreturn]] inline void reject(const std::string_view subject, const char* reason) {
    throw std::runtime_error(std::string(subject) + " rejected: " + reason);
}

// Decodes one well-formed UTF-8 sequence at `position` (Unicode 15, table
// 3-7) and advances past it. Overlong forms, UTF-16 surrogates, values above
// U+10FFFF, stray continuation bytes and truncated sequences give nullopt.
[[nodiscard]] inline std::optional<std::uint32_t> decode_utf8(const std::string_view text,
                                                              std::size_t& position) noexcept {
    const auto at = [&](const std::size_t index) {
        return static_cast<std::uint32_t>(static_cast<unsigned char>(text[index]));
    };
    const auto lead = at(position);
    if (lead < 0x80U) {
        ++position;
        return lead;
    }
    std::size_t length{};
    std::uint32_t code_point{};
    std::uint32_t second_lower = 0x80U;
    std::uint32_t second_upper = 0xbfU;
    if (lead >= 0xc2U && lead <= 0xdfU) {
        length = 2;
        code_point = lead & 0x1fU;
    } else if (lead >= 0xe0U && lead <= 0xefU) {
        length = 3;
        code_point = lead & 0x0fU;
        if (lead == 0xe0U) second_lower = 0xa0U;  // overlong
        if (lead == 0xedU) second_upper = 0x9fU;  // surrogates
    } else if (lead >= 0xf0U && lead <= 0xf4U) {
        length = 4;
        code_point = lead & 0x07U;
        if (lead == 0xf0U) second_lower = 0x90U;  // overlong
        if (lead == 0xf4U) second_upper = 0x8fU;  // above U+10FFFF
    } else {
        return std::nullopt;
    }
    if (text.size() - position < length) return std::nullopt;
    for (std::size_t index = 1; index < length; ++index) {
        const auto next = at(position + index);
        const auto lower = index == 1 ? second_lower : 0x80U;
        const auto upper = index == 1 ? second_upper : 0xbfU;
        if (next < lower || next > upper) return std::nullopt;
        code_point = (code_point << 6U) | (next & 0x3fU);
    }
    position += length;
    return code_point;
}

[[nodiscard]] inline bool valid_utf8(const std::string_view text) noexcept {
    for (std::size_t position = 0; position < text.size();)
        if (!decode_utf8(text, position)) return false;
    return true;
}

inline void append_utf8(std::string& out, const std::uint32_t code_point) {
    const auto byte = [](const std::uint32_t value) { return static_cast<char>(value & 0xffU); };
    if (code_point < 0x80U) {
        out.push_back(byte(code_point));
    } else if (code_point < 0x800U) {
        out.push_back(byte(0xc0U | (code_point >> 6U)));
        out.push_back(byte(0x80U | (code_point & 0x3fU)));
    } else if (code_point < 0x10000U) {
        out.push_back(byte(0xe0U | (code_point >> 12U)));
        out.push_back(byte(0x80U | ((code_point >> 6U) & 0x3fU)));
        out.push_back(byte(0x80U | (code_point & 0x3fU)));
    } else {
        out.push_back(byte(0xf0U | (code_point >> 18U)));
        out.push_back(byte(0x80U | ((code_point >> 12U) & 0x3fU)));
        out.push_back(byte(0x80U | ((code_point >> 6U) & 0x3fU)));
        out.push_back(byte(0x80U | (code_point & 0x3fU)));
    }
}

struct Member {
    std::string_view name;
    bool required;
};

// Strict reader for exactly the JSON these files use (RFC 8259 grammar, no
// extensions). Values are read by the schema, so a value of the wrong type,
// including any nesting the schema does not have, is rejected where it
// starts; nothing is skipped and recursion depth is fixed by the schema.
// Every rejection throws std::runtime_error naming `subject`.
class Reader {
public:
    // Longest member name either schema uses is shorter; anything longer
    // is unknown and rejected without buffering it.
    static constexpr std::size_t maximum_member_name_bytes = 32;

    Reader(const std::string_view text, const std::string_view subject) noexcept
        : text_(text), subject_(subject) {}

    // Reads an object whose members must all be listed in `members`. Unknown,
    // duplicate and missing required members are rejected. `read_value` is
    // called with the member name and must consume exactly that value.
    template <std::size_t Count, typename ReadValue>
    void object(const std::array<Member, Count>& members, ReadValue&& read_value) {
        expect('{');
        std::array<bool, Count> seen{};
        if (!consume('}')) {
            do {
                const auto name = string(maximum_member_name_bytes);
                const auto found = std::ranges::find(members, std::string_view(name), &Member::name);
                if (found == members.end()) fail("unknown member");
                const auto index = static_cast<std::size_t>(found - members.begin());
                if (seen[index]) fail("duplicate member");
                seen[index] = true;
                expect(':');
                read_value(found->name);
            } while (consume(','));
            expect('}');
        }
        for (std::size_t index = 0; index < Count; ++index)
            if (members[index].required && !seen[index]) fail("missing member");
    }

    // Reads an array of at most `maximum` elements; the limit is checked
    // before each element is read.
    template <typename ReadElement>
    void array(const std::size_t maximum, ReadElement&& read_element) {
        expect('[');
        if (consume(']')) return;
        std::size_t count = 0;
        do {
            if (++count > maximum) fail("too many elements");
            read_element();
        } while (consume(','));
        expect(']');
    }

    // Reads a string and returns its unescaped UTF-8 bytes, at most `maximum`
    // of them. Raw control characters and unpaired surrogate escapes are
    // rejected. Raw bytes were validated as UTF-8 for the whole file, and
    // escapes only produce scalar values, so the result is well-formed.
    [[nodiscard]] std::string string(const std::size_t maximum) {
        expect('"');
        std::string value;
        while (true) {
            const auto byte = static_cast<unsigned char>(next());
            if (byte == '"') return value;
            if (byte < 0x20U) fail("control character in string");
            if (byte != '\\') {
                value.push_back(static_cast<char>(byte));
            } else {
                switch (next()) {
                case '"': value.push_back('"'); break;
                case '\\': value.push_back('\\'); break;
                case '/': value.push_back('/'); break;
                case 'b': value.push_back('\b'); break;
                case 'f': value.push_back('\f'); break;
                case 'n': value.push_back('\n'); break;
                case 'r': value.push_back('\r'); break;
                case 't': value.push_back('\t'); break;
                case 'u': append_utf8(value, escaped_code_point()); break;
                default: fail("invalid escape");
                }
            }
            if (value.size() > maximum) fail("string too long");
        }
    }

    [[nodiscard]] bool boolean() {
        skip_whitespace();
        for (const auto& [literal, value] : {std::pair{std::string_view("true"), true},
                                            std::pair{std::string_view("false"), false}}) {
            if (text_.substr(position_).starts_with(literal)) {
                position_ += literal.size();
                return value;
            }
        }
        fail("expected a boolean");
    }

    // A non-negative integer without sign, leading zero, fraction or
    // exponent, at most `maximum`.
    [[nodiscard]] std::uint64_t unsigned_integer(const std::uint64_t maximum) {
        skip_whitespace();
        if (position_ == text_.size() || !digit(text_[position_])) fail("expected a non-negative integer");
        if (text_[position_] == '0' && position_ + 1 < text_.size() && digit(text_[position_ + 1]))
            fail("leading zero");
        std::uint64_t value = 0;
        while (position_ < text_.size() && digit(text_[position_])) {
            const auto next_digit = static_cast<std::uint64_t>(text_[position_] - '0');
            if (value > maximum / 10U || maximum - value * 10U < next_digit) fail("number out of range");
            value = value * 10U + next_digit;
            ++position_;
        }
        if (position_ < text_.size() &&
            (text_[position_] == '.' || text_[position_] == 'e' || text_[position_] == 'E'))
            fail("number is not an integer");
        return value;
    }

    // Only JSON whitespace may follow the root value.
    void finish() {
        skip_whitespace();
        if (position_ != text_.size()) fail("trailing data");
    }

    [[noreturn]] void fail(const char* reason) const { reject(subject_, reason); }

private:
    [[nodiscard]] static bool digit(const char value) noexcept { return value >= '0' && value <= '9'; }

    void skip_whitespace() noexcept {
        while (position_ < text_.size() && (text_[position_] == ' ' || text_[position_] == '\t' ||
                                            text_[position_] == '\n' || text_[position_] == '\r'))
            ++position_;
    }

    [[nodiscard]] char next() {
        if (position_ == text_.size()) fail("unexpected end");
        return text_[position_++];
    }

    void expect(const char token) {
        skip_whitespace();
        if (next() != token) fail("unexpected token");
    }

    [[nodiscard]] bool consume(const char token) noexcept {
        skip_whitespace();
        if (position_ == text_.size() || text_[position_] != token) return false;
        ++position_;
        return true;
    }

    [[nodiscard]] std::uint32_t hex4() {
        std::uint32_t value = 0;
        for (int index = 0; index < 4; ++index) {
            const auto character = next();
            std::uint32_t nibble{};
            if (character >= '0' && character <= '9') nibble = static_cast<std::uint32_t>(character - '0');
            else if (character >= 'a' && character <= 'f') nibble = static_cast<std::uint32_t>(character - 'a' + 10);
            else if (character >= 'A' && character <= 'F') nibble = static_cast<std::uint32_t>(character - 'A' + 10);
            else fail("invalid unicode escape");
            value = (value << 4U) | nibble;
        }
        return value;
    }

    // After "\u": one BMP scalar value, or a high surrogate that must be
    // followed immediately by "\u" and a low surrogate.
    [[nodiscard]] std::uint32_t escaped_code_point() {
        const auto first = hex4();
        if (first >= 0xdc00U && first <= 0xdfffU) fail("unpaired surrogate");
        if (first < 0xd800U || first > 0xdbffU) return first;
        if (next() != '\\' || next() != 'u') fail("unpaired surrogate");
        const auto second = hex4();
        if (second < 0xdc00U || second > 0xdfffU) fail("unpaired surrogate");
        return 0x10000U + ((first - 0xd800U) << 10U) + (second - 0xdc00U);
    }

    std::string_view text_;
    std::string_view subject_;
    std::size_t position_{};
};

// A JSON string of already-validated UTF-8: quotes and backslashes escaped,
// control bytes as \u00XX.
inline void append_string(std::string& out, const std::string_view value) {
    out.push_back('"');
    for (const char character : value) {
        const auto byte = static_cast<unsigned char>(character);
        if (character == '"' || character == '\\') {
            out.push_back('\\');
            out.push_back(character);
        } else if (byte < 0x20U) {
            constexpr char digits[] = "0123456789abcdef";
            out += "\\u00";
            out.push_back(digits[byte >> 4U]);
            out.push_back(digits[byte & 0x0fU]);
        } else {
            out.push_back(character);
        }
    }
    out.push_back('"');
}

// The whole of the regular file at `path`, at most `maximum` bytes; nullopt
// when it does not exist. Anything else (not a regular file, larger,
// unreadable) throws std::runtime_error naming `subject`. The size is
// checked before reading, and at most one byte past the cap is read, so a
// file that grows after the check is still refused.
[[nodiscard]] std::optional<std::string> read_bounded(const std::filesystem::path& path, std::size_t maximum,
                                                      std::string_view subject);

// Writes `bytes` to a uniquely named temporary file next to `path`, flushes
// it to stable storage and atomically replaces `path` with it. A crash
// leaves the old file or the new one; on failure the temporary file is
// removed and std::runtime_error is thrown.
void replace(const std::filesystem::path& path, std::string_view bytes);
// The same, for a file other than trusted-devices.json: a failure throws
// std::runtime_error naming `subject` instead of the trusted devices file.
void replace(const std::filesystem::path& path, std::string_view bytes, std::string_view subject);

}  // namespace rwn::host::json_file
