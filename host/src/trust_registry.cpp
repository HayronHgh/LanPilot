#include "rwn/host/trust_registry.hpp"

#include "atomic_file.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <fstream>
#include <ios>
#include <optional>
#include <random>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace rwn::host {
namespace {

constexpr std::size_t pairing_id_characters = transport::PairingTag{}.size() * 2U;
// Longest member name in the schema is "always_accept"; anything longer is
// unknown and rejected without buffering it.
constexpr std::size_t maximum_member_name_bytes = 32;
constexpr std::uint64_t maximum_version_value = 0xffff;
constexpr std::uint64_t document_version = 1;

[[noreturn]] void invalid_file(const char* reason) {
    // The reason is fixed text; file contents are never echoed.
    throw std::runtime_error(std::string("trusted devices file rejected: ") + reason);
}

// Decodes one well-formed UTF-8 sequence at `position` (Unicode 15, table
// 3-7) and advances past it. Overlong forms, UTF-16 surrogates, values above
// U+10FFFF, stray continuation bytes and truncated sequences give nullopt.
[[nodiscard]] std::optional<std::uint32_t> decode_utf8(const std::string_view text,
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

[[nodiscard]] bool valid_utf8(const std::string_view text) noexcept {
    for (std::size_t position = 0; position < text.size();)
        if (!decode_utf8(text, position)) return false;
    return true;
}

void append_utf8(std::string& out, const std::uint32_t code_point) {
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

// C0, DEL and C1 controls, plus the Unicode bidirectional marks, embeddings,
// overrides and isolates and the line/paragraph separators: these could hide
// or reorder text of the name shown in a consent prompt.
[[nodiscard]] bool control_character(const std::uint32_t code_point) noexcept {
    return code_point < 0x20U || (code_point >= 0x7fU && code_point <= 0x9fU) ||
           code_point == 0x061cU || code_point == 0x200eU || code_point == 0x200fU ||
           (code_point >= 0x2028U && code_point <= 0x202eU) ||
           (code_point >= 0x2066U && code_point <= 0x2069U);
}

[[nodiscard]] bool valid_paired_at(const std::chrono::sys_seconds paired_at) noexcept {
    const auto seconds = paired_at.time_since_epoch().count();
    return seconds >= 0 && seconds <= maximum_paired_at_seconds;
}

struct Member {
    std::string_view name;
    bool required;
};

// Strict reader for exactly the JSON this file uses (RFC 8259 grammar, no
// extensions). Values are read by the schema, so a value of the wrong type,
// including any nesting the schema does not have, is rejected where it
// starts; nothing is skipped and recursion depth is fixed by the schema.
class JsonReader {
public:
    explicit JsonReader(const std::string_view text) noexcept : text_(text) {}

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
                if (found == members.end()) invalid_file("unknown member");
                const auto index = static_cast<std::size_t>(found - members.begin());
                if (seen[index]) invalid_file("duplicate member");
                seen[index] = true;
                expect(':');
                read_value(found->name);
            } while (consume(','));
            expect('}');
        }
        for (std::size_t index = 0; index < Count; ++index)
            if (members[index].required && !seen[index]) invalid_file("missing member");
    }

    // Reads an array of at most `maximum` elements; the limit is checked
    // before each element is read.
    template <typename ReadElement>
    void array(const std::size_t maximum, ReadElement&& read_element) {
        expect('[');
        if (consume(']')) return;
        std::size_t count = 0;
        do {
            if (++count > maximum) invalid_file("too many elements");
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
            if (byte < 0x20U) invalid_file("control character in string");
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
                default: invalid_file("invalid escape");
                }
            }
            if (value.size() > maximum) invalid_file("string too long");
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
        invalid_file("expected a boolean");
    }

    // A non-negative integer without sign, leading zero, fraction or
    // exponent, at most `maximum`.
    [[nodiscard]] std::uint64_t unsigned_integer(const std::uint64_t maximum) {
        skip_whitespace();
        if (position_ == text_.size() || !digit(text_[position_]))
            invalid_file("expected a non-negative integer");
        if (text_[position_] == '0' && position_ + 1 < text_.size() && digit(text_[position_ + 1]))
            invalid_file("leading zero");
        std::uint64_t value = 0;
        while (position_ < text_.size() && digit(text_[position_])) {
            const auto next_digit = static_cast<std::uint64_t>(text_[position_] - '0');
            if (value > maximum / 10U || maximum - value * 10U < next_digit)
                invalid_file("number out of range");
            value = value * 10U + next_digit;
            ++position_;
        }
        if (position_ < text_.size() &&
            (text_[position_] == '.' || text_[position_] == 'e' || text_[position_] == 'E'))
            invalid_file("number is not an integer");
        return value;
    }

    // Only JSON whitespace may follow the root value.
    void finish() {
        skip_whitespace();
        if (position_ != text_.size()) invalid_file("trailing data");
    }

private:
    [[nodiscard]] static bool digit(const char value) noexcept { return value >= '0' && value <= '9'; }

    void skip_whitespace() noexcept {
        while (position_ < text_.size() && (text_[position_] == ' ' || text_[position_] == '\t' ||
                                            text_[position_] == '\n' || text_[position_] == '\r'))
            ++position_;
    }

    [[nodiscard]] char next() {
        if (position_ == text_.size()) invalid_file("unexpected end");
        return text_[position_++];
    }

    void expect(const char token) {
        skip_whitespace();
        if (next() != token) invalid_file("unexpected token");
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
            else invalid_file("invalid unicode escape");
            value = (value << 4U) | nibble;
        }
        return value;
    }

    // After "\u": one BMP scalar value, or a high surrogate that must be
    // followed immediately by "\u" and a low surrogate.
    [[nodiscard]] std::uint32_t escaped_code_point() {
        const auto first = hex4();
        if (first >= 0xdc00U && first <= 0xdfffU) invalid_file("unpaired surrogate");
        if (first < 0xd800U || first > 0xdbffU) return first;
        if (next() != '\\' || next() != 'u') invalid_file("unpaired surrogate");
        const auto second = hex4();
        if (second < 0xdc00U || second > 0xdfffU) invalid_file("unpaired surrogate");
        return 0x10000U + ((first - 0xd800U) << 10U) + (second - 0xdc00U);
    }

    std::string_view text_;
    std::size_t position_{};
};

// Version 1 members. Later plans add top-level members (for example
// "audio"): list them here and read them in parse_document. "hosting" is
// optional; a file without it (written before the service existed) hosts.
constexpr std::array document_members{
    Member{"version", true},
    Member{"hosting", false},
    Member{"devices", true},
};
constexpr std::array device_members{
    Member{"id", true},           Member{"name", true},        Member{"always_accept", true},
    Member{"allow_input", true},  Member{"allow_audio", true}, Member{"paired_at", true},
};

[[nodiscard]] transport::PairingTag parse_pairing_id(const std::string_view id) {
    if (id.size() != pairing_id_characters) invalid_file("device id length");
    const auto nibble = [](const char character) -> std::uint32_t {
        if (character >= '0' && character <= '9') return static_cast<std::uint32_t>(character - '0');
        if (character >= 'a' && character <= 'f') return static_cast<std::uint32_t>(character - 'a' + 10);
        invalid_file("device id is not lowercase hexadecimal");
    };
    transport::PairingTag tag{};
    for (std::size_t index = 0; index < tag.size(); ++index)
        tag[index] = static_cast<std::byte>((nibble(id[index * 2U]) << 4U) | nibble(id[index * 2U + 1U]));
    return tag;
}

[[nodiscard]] TrustedDevice read_device(JsonReader& reader) {
    TrustedDevice device;
    reader.object(device_members, [&](const std::string_view member) {
        if (member == "id") {
            device.tag = parse_pairing_id(reader.string(pairing_id_characters));
        } else if (member == "name") {
            device.name = reader.string(maximum_device_name_bytes);
            if (!valid_device_name(device.name)) invalid_file("invalid device name");
        } else if (member == "always_accept") {
            device.always_accept = reader.boolean();
        } else if (member == "allow_input") {
            device.allow_input = reader.boolean();
        } else if (member == "allow_audio") {
            device.allow_audio = reader.boolean();
        } else {  // paired_at
            device.paired_at = std::chrono::sys_seconds{std::chrono::seconds{
                static_cast<std::int64_t>(reader.unsigned_integer(
                    static_cast<std::uint64_t>(maximum_paired_at_seconds)))}};
        }
    });
    return device;
}

struct Document {
    bool hosting{true};
    std::vector<TrustedDevice> devices;
};

[[nodiscard]] Document parse_document(const std::string_view text) {
    if (!valid_utf8(text)) invalid_file("not valid UTF-8");
    JsonReader reader(text);
    Document document;
    auto& devices = document.devices;
    reader.object(document_members, [&](const std::string_view member) {
        if (member == "version") {
            if (reader.unsigned_integer(maximum_version_value) != document_version)
                invalid_file("unsupported version");
        } else if (member == "hosting") {
            document.hosting = reader.boolean();
        } else {  // devices
            reader.array(maximum_trusted_devices, [&] {
                auto device = read_device(reader);
                if (std::ranges::any_of(devices, [&](const TrustedDevice& known) {
                        return known.tag == device.tag;
                    }))
                    invalid_file("duplicate device id");
                devices.push_back(std::move(device));
            });
        }
    });
    reader.finish();
    return document;
}

void append_json_string(std::string& out, const std::string_view value) {
    out.push_back('"');
    for (const char character : value) {
        const auto byte = static_cast<unsigned char>(character);
        if (character == '"' || character == '\\') {
            out.push_back('\\');
            out.push_back(character);
        } else if (byte < 0x20U) {
            // Unreachable for validated names; kept so output is always JSON.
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

// Compact, with no trailing whitespace, so that any truncation removes at
// least the closing brace and the file no longer parses.
[[nodiscard]] std::string serialize(const bool hosting, const std::vector<TrustedDevice>& devices) {
    // "hosting" is written only when off, so a hosting registry keeps the
    // version 1 bytes exactly.
    std::string out = hosting ? R"({"version":1,"devices":[)" : R"({"version":1,"hosting":false,"devices":[)";
    for (std::size_t index = 0; index < devices.size(); ++index) {
        const auto& device = devices[index];
        if (index != 0) out.push_back(',');
        out += R"({"id":")";
        out += transport::pairing_id(device.tag);
        out += R"(","name":)";
        append_json_string(out, device.name);
        out += R"(,"always_accept":)";
        out += device.always_accept ? "true" : "false";
        out += R"(,"allow_input":)";
        out += device.allow_input ? "true" : "false";
        out += R"(,"allow_audio":)";
        out += device.allow_audio ? "true" : "false";
        out += R"(,"paired_at":)";
        out += std::to_string(device.paired_at.time_since_epoch().count());
        out.push_back('}');
    }
    out += "]}";
    return out;
}

// Unique staging name next to the destination; CREATE_NEW/O_EXCL in the
// backend refuses an existing name, so a collision fails instead of
// writing through someone else's file.
[[nodiscard]] std::filesystem::path staging_path(const std::filesystem::path& destination) {
    static std::atomic<std::uint64_t> sequence{};
    std::random_device entropy;
    const auto value = (static_cast<std::uint64_t>(entropy()) << 32U) ^ entropy() ^
                       (sequence.fetch_add(1, std::memory_order_relaxed) * 0x9e3779b97f4a7c15ULL);
    constexpr char digits[] = "0123456789abcdef";
    std::string suffix = ".";
    for (unsigned shift = 64; shift != 0;) {
        shift -= 4U;
        suffix.push_back(digits[(value >> shift) & 0x0fU]);
    }
    suffix += ".tmp";
    auto staging = destination;
    staging += suffix;
    return staging;
}

}  // namespace

bool valid_device_name(const std::string_view name) noexcept {
    if (name.empty() || name.size() > maximum_device_name_bytes) return false;
    for (std::size_t position = 0; position < name.size();) {
        const auto code_point = decode_utf8(name, position);
        if (!code_point || control_character(*code_point)) return false;
    }
    return true;
}

TrustRegistry TrustRegistry::load(const std::filesystem::path& path) {
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    if (status.type() == std::filesystem::file_type::not_found) return {};
    if (error) invalid_file("status unavailable");
    if (status.type() != std::filesystem::file_type::regular) invalid_file("not a regular file");
    // Check the size before reading anything, then read at most one byte
    // past the cap so a file that grows after the check is still refused.
    const auto size = std::filesystem::file_size(path, error);
    if (error) invalid_file("size unavailable");
    if (size > maximum_trusted_devices_file_bytes) invalid_file("larger than 64 KiB");
    std::ifstream input(path, std::ios::binary);
    if (!input.is_open()) invalid_file("cannot be opened");
    std::string text(maximum_trusted_devices_file_bytes + 1U, '\0');
    input.read(text.data(), static_cast<std::streamsize>(text.size()));
    if (input.bad()) invalid_file("cannot be read");
    const auto count = static_cast<std::size_t>(input.gcount());
    if (count > maximum_trusted_devices_file_bytes) invalid_file("larger than 64 KiB");
    text.resize(count);

    TrustRegistry registry;
    auto document = parse_document(text);
    registry.hosting_ = document.hosting;
    registry.devices_ = std::move(document.devices);
    return registry;
}

void TrustRegistry::save(const std::filesystem::path& path) const {
    // upsert and load already enforce these; re-check so a file this
    // function writes is always one load accepts.
    if (devices_.size() > maximum_trusted_devices)
        throw std::runtime_error("trusted devices exceed the device limit");
    for (const auto& device : devices_)
        if (!valid_device_name(device.name) || !valid_paired_at(device.paired_at))
            throw std::runtime_error("trusted device record is invalid");
    const auto text = serialize(hosting_, devices_);
    if (text.size() > maximum_trusted_devices_file_bytes)
        throw std::runtime_error("trusted devices file would exceed 64 KiB");
    detail::replace_file_atomically(staging_path(path), path, text);
}

const TrustedDevice* TrustRegistry::find_by_tag(const transport::PairingTag& tag) const {
    const auto found = std::ranges::find(devices_, tag, &TrustedDevice::tag);
    return found == devices_.end() ? nullptr : &*found;
}

void TrustRegistry::upsert(TrustedDevice device) {
    if (!valid_device_name(device.name))
        throw std::invalid_argument("device name must be 1..64 bytes of UTF-8 without control characters");
    if (!valid_paired_at(device.paired_at))
        throw std::invalid_argument("device pairing time is out of range");
    const auto found = std::ranges::find(devices_, device.tag, &TrustedDevice::tag);
    if (found != devices_.end()) {
        *found = std::move(device);
        return;
    }
    if (devices_.size() >= maximum_trusted_devices)
        throw std::length_error("trusted device limit reached");
    devices_.push_back(std::move(device));
}

bool TrustRegistry::remove(const transport::PairingTag& tag) {
    const auto found = std::ranges::find(devices_, tag, &TrustedDevice::tag);
    if (found == devices_.end()) return false;
    devices_.erase(found);
    return true;
}

const std::vector<TrustedDevice>& TrustRegistry::devices() const { return devices_; }

bool TrustRegistry::hosting() const { return hosting_; }

void TrustRegistry::set_hosting(const bool hosting) { hosting_ = hosting; }

}  // namespace rwn::host
