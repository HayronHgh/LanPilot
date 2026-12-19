#pragma once

#include <array>
#include <cstddef>
#include <optional>
#include <span>
#include <string>

namespace rwn::transport {

// Pre-TLS pairing selector sent by a controller to a Windows host: ASCII
// "LPH1" followed by the pairing tag. It only chooses which pairing's
// credentials the host presents; it carries no trust. A tampered selector
// makes the host present another pairing's certificate, which the
// controller's pin rejects.
inline constexpr std::size_t pairing_selector_bytes = 16;
using PairingTag = std::array<std::byte, 12>;

// First 12 bytes of SHA-256 over the pairing root certificate DER.
[[nodiscard]] PairingTag pairing_tag(std::span<const std::byte> root_der);
[[nodiscard]] std::array<std::byte, pairing_selector_bytes> encode_pairing_selector(
    const PairingTag& tag);
// nullopt when the magic is not "LPH1".
[[nodiscard]] std::optional<PairingTag> decode_pairing_selector(
    std::span<const std::byte, pairing_selector_bytes> selector);
// 24 lowercase hexadecimal characters.
[[nodiscard]] std::string pairing_id(const PairingTag& tag);

}  // namespace rwn::transport
