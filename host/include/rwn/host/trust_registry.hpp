#pragma once

#include "rwn/transport/pairing_selector.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace rwn::host {

// Fixed caps for trusted-devices.json. Every value read from the file is
// checked against them before it is used or stored.
inline constexpr std::size_t maximum_trusted_devices = 64;
inline constexpr std::size_t maximum_trusted_devices_file_bytes = 64U * 1024U;
inline constexpr std::size_t maximum_device_name_bytes = 64;
// paired_at is a non-negative whole number of seconds since the Unix epoch,
// at most 9999-12-31T23:59:59Z. Larger values cannot come from a real clock
// and are treated as corruption.
inline constexpr std::int64_t maximum_paired_at_seconds = 253402300799;

struct TrustedDevice {
    transport::PairingTag tag{};    // pairing id = pairing_id(tag)
    std::string name;               // 1..64 UTF-8 bytes, no control chars
    bool always_accept{};           // default false
    bool allow_input{true};
    bool allow_audio{false};
    // Copied text, both ways; applies only while allow_input is on. A file
    // written before it existed shares it. Written only when false.
    bool allow_clipboard{true};
    std::chrono::sys_seconds paired_at{};

    friend bool operator==(const TrustedDevice&, const TrustedDevice&) = default;
};

// True when `name` is 1..64 bytes of well-formed UTF-8 without control
// characters (C0, DEL, C1) and without Unicode bidirectional or line
// separator format characters, which could disguise the name shown in a
// consent prompt.
[[nodiscard]] bool valid_device_name(std::string_view name) noexcept;

// The management pipe's `list` reply (HostServiceCore::manage): a JSON array
// of device objects in the file's device schema. Read as strictly as the
// file: at most 64 KiB and 64 devices, every member exactly once, unique
// ids, valid names, nothing after the array. Throws std::runtime_error.
[[nodiscard]] std::vector<TrustedDevice> parse_trusted_device_list(std::string_view text);

// The host's list of paired controllers, whether it hosts at all and whether
// it shares sound, persisted as
// {"version":1,["hosting":false,]["audio":false,]"devices":[{"id":"<24 lowercase hex>",
//  "name":"...","always_accept":false,"allow_input":true,"allow_audio":false,
//  "paired_at":1766140800}]}
//
// Loading fails closed: anything other than a missing file or a complete,
// schema-exact document throws, and the caller must then trust no device.
class TrustRegistry {
public:
    TrustRegistry() = default;

    // Missing file -> empty registry. A file that is not a regular file, is
    // larger than 64 KiB, is not strict JSON or does not match the schema
    // throws std::runtime_error.
    [[nodiscard]] static TrustRegistry load(const std::filesystem::path& path);
    // Writes a temporary file in the same directory, flushes it to stable
    // storage and atomically replaces `path` (MoveFileExW with
    // REPLACE_EXISTING|WRITE_THROUGH on Windows, rename plus directory fsync
    // elsewhere). A crash leaves either the old or the new file. Throws
    // std::runtime_error on failure, after removing the temporary file.
    void save(const std::filesystem::path& path) const;

    [[nodiscard]] const TrustedDevice* find_by_tag(const transport::PairingTag& tag) const;
    // Replaces the device with the same tag, or appends a new one. Throws
    // std::invalid_argument for a bad name or paired_at and std::length_error
    // when a 65th device would be added; the registry is unchanged then.
    void upsert(TrustedDevice device);
    bool remove(const transport::PairingTag& tag);
    [[nodiscard]] const std::vector<TrustedDevice>& devices() const;
    // Whether the LanPilotHost service runs the helper (and advertises).
    // A file without "hosting" hosts; save() writes it only when false.
    [[nodiscard]] bool hosting() const;
    void set_hosting(bool hosting);
    // The global 分享系統聲音 switch: a device's allow_audio applies only
    // while it is on. A file without "audio" (written before the switch
    // existed) shares sound as each device's allow_audio says, as before:
    // true. save() writes it only when false, so such a file keeps its bytes.
    [[nodiscard]] bool audio() const;
    void set_audio(bool audio);
    // The devices as the host grants them: as stored, except that
    // allow_audio is false for every device while audio() is off. The
    // stored choices are kept, so turning sound back on restores them.
    [[nodiscard]] std::vector<TrustedDevice> granted_devices() const;

private:
    std::vector<TrustedDevice> devices_;
    bool hosting_{true};
    bool audio_{true};
};

}  // namespace rwn::host
