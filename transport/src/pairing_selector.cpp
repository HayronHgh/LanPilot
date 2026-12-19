#include "rwn/transport/pairing_selector.hpp"

#include "rwn/core/content_hash.hpp"

#include <algorithm>
#include <stdexcept>

namespace rwn::transport {
namespace {

constexpr std::array<std::byte, 4> selector_magic{
    std::byte{'L'}, std::byte{'P'}, std::byte{'H'}, std::byte{'1'}};
static_assert(selector_magic.size() + PairingTag{}.size() == pairing_selector_bytes);

// Pairing roots are bounded like every other application trust root.
constexpr std::size_t maximum_root_der_bytes = 64U * 1024U;

}  // namespace

PairingTag pairing_tag(const std::span<const std::byte> root_der) {
    if (root_der.empty() || root_der.size() > maximum_root_der_bytes)
        throw std::invalid_argument("pairing root certificate is empty or exceeds bounds");
    const auto digest = core::sha256(root_der);
    PairingTag tag{};
    std::copy_n(digest.begin(), tag.size(), tag.begin());
    return tag;
}

std::array<std::byte, pairing_selector_bytes> encode_pairing_selector(const PairingTag& tag) {
    std::array<std::byte, pairing_selector_bytes> selector{};
    const auto after_magic = std::ranges::copy(selector_magic, selector.begin()).out;
    std::ranges::copy(tag, after_magic);
    return selector;
}

std::optional<PairingTag> decode_pairing_selector(
    const std::span<const std::byte, pairing_selector_bytes> selector) {
    if (!std::ranges::equal(selector.first<selector_magic.size()>(), selector_magic))
        return std::nullopt;
    PairingTag tag{};
    std::ranges::copy(selector.last<PairingTag{}.size()>(), tag.begin());
    return tag;
}

std::string pairing_id(const PairingTag& tag) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(tag.size() * 2U);
    for (const auto value : tag) {
        const auto byte = std::to_integer<unsigned int>(value);
        result.push_back(digits[(byte >> 4U) & 0x0fU]);
        result.push_back(digits[byte & 0x0fU]);
    }
    return result;
}

}  // namespace rwn::transport
