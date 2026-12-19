#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace rwn::host {

// Messages on \\.\pipe\LanPilot.Consent.<session-id> between the SYSTEM
// helper (server) and the user's tray (client). One pipe message is exactly
// one frame:
//
//   "LPC1" | u8 kind | u16 payload length (big-endian) | payload
//
// and a whole frame is at most 512 bytes. Decoding is strict: the magic, a
// known kind, a length field equal to the bytes that follow, every field in
// range, only defined flag bits, and no trailing data. Anything else throws
// std::invalid_argument, and the reader must drop the connection.
//
// Payloads (integers big-endian, names 1..64 bytes, valid_device_name()):
//   request (1): u64 id (non-zero) | u8 flags (bit 0 wants_input, bit 1
//                pairing) | u8 name length | name | u8 comparison length |
//                comparison (79 bytes when pairing, 0 bytes otherwise)
//   reply   (2): u64 id | u8 flags (bit 0 accept, bit 1 always_accept)
//                always_accept requires accept. id 0 is the tray's
//                Disconnect button and must refuse with no always_accept.
//   notice  (3): u8 flags (bit 0 started) | u8 name length | name
inline constexpr std::size_t consent_frame_header_bytes = 7;
inline constexpr std::size_t maximum_consent_frame_bytes = 512;
// A consent prompt that gets no answer is a reject after this long. The
// tray's countdown and the helper's wait both use it.
inline constexpr std::chrono::seconds consent_prompt_timeout{30};
// The same for a pairing comparison (pairing=true): the length of a pairing
// attempt, after which the source cools down like after a reject.
inline constexpr std::chrono::seconds pairing_prompt_timeout{120};

// The pairing comparison: the full 256-bit binding that both devices show,
// as 16 groups of 2 binding bytes. Each group is 4 lower-case hex digits and
// groups are separated by one space, so the text is exactly 79 bytes:
//   "0001 0203 0405 0607 0809 0a0b 0c0d 0e0f 1011 1213 1415 1617 1819 1a1b 1c1d 1e1f"
// Nothing is shortened. The controller pairing window for a Windows peer
// shows this same text, so the two screens can be compared side by side.
using PairingBinding = std::array<std::uint8_t, 32>;
inline constexpr std::size_t pairing_comparison_groups = 16;
inline constexpr std::size_t pairing_comparison_group_bytes = 2;
inline constexpr std::size_t pairing_comparison_text_bytes =
    pairing_comparison_groups * pairing_comparison_group_bytes * 2U + pairing_comparison_groups - 1U;

[[nodiscard]] std::string format_pairing_comparison(const PairingBinding& binding);
// Exactly the format above, and not all zero (a zero binding is never valid).
[[nodiscard]] bool valid_pairing_comparison(std::string_view text) noexcept;

enum class ConsentMessageKind : std::uint8_t { request = 1, reply = 2, session_notice = 3 };

struct ConsentRequest {
    std::uint64_t id{};          // non-zero; 0 is reserved for Disconnect
    std::string device_name;     // valid_device_name()
    bool wants_input{};          // keyboard and mouse, or view only
    bool pairing{};              // a pairing approval, not a session
    std::string comparison;      // valid_pairing_comparison() iff pairing, else empty

    friend bool operator==(const ConsentRequest&, const ConsentRequest&) = default;
};

struct ConsentReply {
    std::uint64_t id{};          // the request's id, or 0 for Disconnect
    bool accept{};
    bool always_accept{};

    friend bool operator==(const ConsentReply&, const ConsentReply&) = default;
};

// Drives the "being controlled" bar: started=true shows it for device_name,
// started=false hides it.
struct SessionNotice {
    std::string device_name;     // valid_device_name()
    bool started{};

    friend bool operator==(const SessionNotice&, const SessionNotice&) = default;
};

using ConsentMessage = std::variant<ConsentRequest, ConsentReply, SessionNotice>;

// Encoding validates the same rules as decoding and throws
// std::invalid_argument for a message that could not be decoded.
[[nodiscard]] std::vector<std::byte> encode_consent_message(const ConsentRequest& request);
[[nodiscard]] std::vector<std::byte> encode_consent_message(const ConsentReply& reply);
[[nodiscard]] std::vector<std::byte> encode_consent_message(const SessionNotice& notice);

// Each throws std::invalid_argument for a malformed frame or a frame of
// another kind.
[[nodiscard]] ConsentRequest decode_consent_request(std::span<const std::byte> frame);
[[nodiscard]] ConsentReply decode_consent_reply(std::span<const std::byte> frame);
[[nodiscard]] SessionNotice decode_session_notice(std::span<const std::byte> frame);
[[nodiscard]] ConsentMessage decode_consent_message(std::span<const std::byte> frame);

}  // namespace rwn::host
