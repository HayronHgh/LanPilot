#include "rwn/host/trust_registry.hpp"

#include "rwn/host/json_file.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <utility>

namespace rwn::host {
namespace {

using json_file::Member;
using JsonReader = json_file::Reader;
using json_file::decode_utf8;
using json_file::valid_utf8;

constexpr std::string_view file_subject = "trusted devices file";

constexpr std::size_t pairing_id_characters = transport::PairingTag{}.size() * 2U;
constexpr std::uint64_t maximum_version_value = 0xffff;
constexpr std::uint64_t document_version = 1;

[[noreturn]] void invalid_file(const char* reason) {
    // The reason is fixed text; file contents are never echoed.
    json_file::reject(file_subject, reason);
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

// Version 1 members. Later plans add top-level members: list them here and
// read them in parse_document. "hosting" and "audio" are optional; a file
// without them (written before the service or the sound switch existed)
// hosts and shares sound as each device says.
constexpr std::array document_members{
    Member{"version", true},
    Member{"hosting", false},
    Member{"audio", false},
    Member{"devices", true},
};
constexpr std::array device_members{
    Member{"id", true},           Member{"name", true},        Member{"always_accept", true},
    Member{"allow_input", true},  Member{"allow_audio", true}, Member{"paired_at", true},
    Member{"allow_clipboard", false},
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
        } else if (member == "allow_clipboard") {
            device.allow_clipboard = reader.boolean();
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
    bool audio{true};
    std::vector<TrustedDevice> devices;
};

// The devices array: at most 64 strict device objects with unique ids.
void read_devices(JsonReader& reader, std::vector<TrustedDevice>& devices) {
    reader.array(maximum_trusted_devices, [&] {
        auto device = read_device(reader);
        if (std::ranges::any_of(devices, [&](const TrustedDevice& known) { return known.tag == device.tag; }))
            invalid_file("duplicate device id");
        devices.push_back(std::move(device));
    });
}

[[nodiscard]] Document parse_document(const std::string_view text) {
    if (!valid_utf8(text)) invalid_file("not valid UTF-8");
    JsonReader reader(text, file_subject);
    Document document;
    auto& devices = document.devices;
    reader.object(document_members, [&](const std::string_view member) {
        if (member == "version") {
            if (reader.unsigned_integer(maximum_version_value) != document_version)
                invalid_file("unsupported version");
        } else if (member == "hosting") {
            document.hosting = reader.boolean();
        } else if (member == "audio") {
            document.audio = reader.boolean();
        } else {  // devices
            read_devices(reader, devices);
        }
    });
    reader.finish();
    return document;
}

// Compact, with no trailing whitespace, so that any truncation removes at
// least the closing brace and the file no longer parses.
[[nodiscard]] std::string serialize(const bool hosting, const bool audio, const std::vector<TrustedDevice>& devices) {
    // "hosting" and "audio" are written only when off, so a registry with
    // both on keeps the version 1 bytes exactly.
    std::string out = R"({"version":1,)";
    if (!hosting) out += R"("hosting":false,)";
    if (!audio) out += R"("audio":false,)";
    out += R"("devices":[)";
    for (std::size_t index = 0; index < devices.size(); ++index) {
        const auto& device = devices[index];
        if (index != 0) out.push_back(',');
        out += R"({"id":")";
        out += transport::pairing_id(device.tag);
        out += R"(","name":)";
        json_file::append_string(out, device.name);
        out += R"(,"always_accept":)";
        out += device.always_accept ? "true" : "false";
        out += R"(,"allow_input":)";
        out += device.allow_input ? "true" : "false";
        out += R"(,"allow_audio":)";
        out += device.allow_audio ? "true" : "false";
        if (!device.allow_clipboard) out += R"(,"allow_clipboard":false)";
        out += R"(,"paired_at":)";
        out += std::to_string(device.paired_at.time_since_epoch().count());
        out.push_back('}');
    }
    out += "]}";
    return out;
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
    // Size checked before reading; at most one byte past the cap is read.
    const auto text = json_file::read_bounded(path, maximum_trusted_devices_file_bytes, file_subject);
    if (!text) return {};
    TrustRegistry registry;
    auto document = parse_document(*text);
    registry.hosting_ = document.hosting;
    registry.audio_ = document.audio;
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
    const auto text = serialize(hosting_, audio_, devices_);
    if (text.size() > maximum_trusted_devices_file_bytes)
        throw std::runtime_error("trusted devices file would exceed 64 KiB");
    json_file::replace(path, text);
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

bool TrustRegistry::audio() const { return audio_; }

void TrustRegistry::set_audio(const bool audio) { audio_ = audio; }

std::vector<TrustedDevice> TrustRegistry::granted_devices() const {
    auto granted = devices_;
    if (!audio_)
        for (auto& device : granted) device.allow_audio = false;
    return granted;
}

std::vector<TrustedDevice> parse_trusted_device_list(const std::string_view text) {
    constexpr std::string_view subject = "trusted device list";
    if (text.size() > maximum_trusted_devices_file_bytes) json_file::reject(subject, "larger than 64 KiB");
    if (!valid_utf8(text)) json_file::reject(subject, "not valid UTF-8");
    JsonReader reader(text, subject);
    std::vector<TrustedDevice> devices;
    read_devices(reader, devices);
    reader.finish();
    return devices;
}

}  // namespace rwn::host
