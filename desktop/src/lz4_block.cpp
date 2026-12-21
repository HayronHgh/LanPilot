#include "rwn/desktop/lz4_block.hpp"

#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <stdexcept>

namespace rwn::desktop {
namespace {

constexpr std::size_t minimum_match = 4;
// No match may start in the last 12 bytes, and the last 5 are literals.
constexpr std::size_t match_start_limit = 12;
constexpr std::size_t last_literals = 5;
constexpr unsigned hash_bits = 12;
constexpr std::size_t maximum_offset = 65535;

[[nodiscard]] std::uint32_t read32(const std::byte* bytes) noexcept {
    std::uint32_t value;
    std::memcpy(&value, bytes, sizeof value);
    return value;
}

[[nodiscard]] std::uint64_t read64(const std::byte* bytes) noexcept {
    std::uint64_t value;
    std::memcpy(&value, bytes, sizeof value);
    return value;
}

[[nodiscard]] std::uint32_t hash(const std::uint32_t sequence) noexcept {
    return (sequence * 2654435761U) >> (32U - hash_bits);
}

void put_length(std::vector<std::byte>& out, std::size_t length) {
    while (length >= 255U) {
        out.push_back(std::byte{255});
        length -= 255U;
    }
    out.push_back(static_cast<std::byte>(length));
}

// One sequence: literals [anchor, anchor + literals), then a match of
// `match_length` at `offset` (none when match_length is 0: the last one).
void put_sequence(std::vector<std::byte>& out, const std::byte* literals, const std::size_t literal_length,
                  const std::size_t offset, const std::size_t match_length) {
    const auto literal_nibble = static_cast<unsigned>(std::min<std::size_t>(literal_length, 15U));
    const auto match_code = match_length == 0 ? 0U : match_length - minimum_match;
    const auto match_nibble = static_cast<unsigned>(std::min<std::size_t>(match_code, 15U));
    out.push_back(static_cast<std::byte>((literal_nibble << 4U) | match_nibble));
    if (literal_length >= 15U) put_length(out, literal_length - 15U);
    out.insert(out.end(), literals, literals + literal_length);
    if (match_length == 0) return;
    out.push_back(static_cast<std::byte>(offset & 0xFFU));
    out.push_back(static_cast<std::byte>(offset >> 8U));
    if (match_code >= 15U) put_length(out, match_code - 15U);
}

// Bytes equal at `a` and `b`, up to `limit` (b < a; reads stay below limit
// from a).
[[nodiscard]] std::size_t common_length(const std::byte* a, const std::byte* b, const std::size_t limit) noexcept {
    std::size_t length = 0;
    while (length + 8U <= limit) {
        const auto difference = read64(a + length) ^ read64(b + length);
        if (difference != 0) {
            if constexpr (std::endian::native == std::endian::little)
                return length + static_cast<std::size_t>(std::countr_zero(difference)) / 8U;
            else
                return length + static_cast<std::size_t>(std::countl_zero(difference)) / 8U;
        }
        length += 8U;
    }
    while (length < limit && a[length] == b[length]) ++length;
    return length;
}

[[noreturn]] void invalid() { throw std::invalid_argument("invalid LZ4 block"); }

}  // namespace

std::vector<std::byte> lz4_compress_block(const std::span<const std::byte> input) {
    const auto size = input.size();
    std::vector<std::byte> out;
    out.reserve(size + size / 255U + 16U);
    const auto* const base = input.data();
    std::size_t anchor = 0;
    if (size > match_start_limit) {
        // Positions + 1 (0 = empty).
        std::array<std::uint32_t, std::size_t{1} << hash_bits> table{};
        const auto start_limit = size - match_start_limit;
        const auto end_limit = size - last_literals;
        std::size_t position = 0;
        std::size_t misses = 0;
        while (position < start_limit) {
            const auto sequence = read32(base + position);
            auto& slot = table[hash(sequence)];
            const auto candidate = static_cast<std::size_t>(slot);
            slot = static_cast<std::uint32_t>(position + 1U);
            if (candidate != 0 && position - (candidate - 1U) <= maximum_offset &&
                read32(base + candidate - 1U) == sequence) {
                auto match = candidate - 1U;
                // Back over equal bytes into the pending literals.
                while (position > anchor && match > 0 && base[position - 1U] == base[match - 1U]) {
                    --position;
                    --match;
                }
                const auto length = minimum_match +
                                    common_length(base + position + minimum_match, base + match + minimum_match,
                                                  end_limit - position - minimum_match);
                put_sequence(out, base + anchor, position - anchor, position - match, length);
                position += length;
                anchor = position;
                misses = 0;
                // The position just before the match end, for the next search.
                if (position - 2U < start_limit)
                    table[hash(read32(base + position - 2U))] = static_cast<std::uint32_t>(position - 1U);
                continue;
            }
            // Skip faster through incompressible data.
            position += 1U + (misses++ >> 6U);
        }
    }
    put_sequence(out, base + anchor, size - anchor, 0, 0);
    return out;
}

std::vector<std::byte> lz4_decompress_block(const std::span<const std::byte> compressed, const std::size_t raw_size) {
    if (raw_size > lz4_maximum_raw_size || compressed.empty()) invalid();
    std::vector<std::byte> out(raw_size);
    const auto in_size = compressed.size();
    std::size_t in = 0;
    std::size_t produced = 0;
    const auto read_length = [&](std::size_t length) {
        if (length != 15U) return length;
        for (;;) {
            if (in >= in_size) invalid();
            const auto extra = static_cast<std::size_t>(compressed[in++]);
            length += extra;
            if (length > raw_size) invalid();
            if (extra != 255U) return length;
        }
    };
    for (;;) {
        if (in >= in_size) invalid();
        const auto token = static_cast<unsigned>(compressed[in++]);
        const auto literals = read_length(token >> 4U);
        if (literals > in_size - in || literals > raw_size - produced) invalid();
        if (literals != 0) std::memcpy(out.data() + produced, compressed.data() + in, literals);
        in += literals;
        produced += literals;
        if (in == in_size) break;
        if (in_size - in < 2U) invalid();
        const auto offset = static_cast<std::size_t>(compressed[in]) |
                            (static_cast<std::size_t>(compressed[in + 1U]) << 8U);
        in += 2U;
        if (offset == 0 || offset > produced) invalid();
        const auto length = read_length(token & 15U);
        if (length > raw_size - produced || minimum_match > raw_size - produced - length) invalid();
        const auto match_length = length + minimum_match;
        auto* const destination = out.data() + produced;
        const auto* const source = destination - offset;
        if (offset >= match_length) {
            std::memcpy(destination, source, match_length);
        } else {
            for (std::size_t i = 0; i < match_length; ++i) destination[i] = source[i];
        }
        produced += match_length;
    }
    if (produced != raw_size) invalid();
    return out;
}

}  // namespace rwn::desktop
