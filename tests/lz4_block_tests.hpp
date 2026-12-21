#pragma once
// The LZ4 block codec the progressive exact patches travel in: round trips,
// flat blocks compress, and every malformed block a hostile host could send
// is rejected before it reads or writes out of bounds.
#include "rwn/desktop/lz4_block.hpp"
#include "test_support.hpp"

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace lz4_block_tests {

using rwn::desktop::lz4_compress_block;
using rwn::desktop::lz4_decompress_block;

inline std::vector<std::byte> bytes(std::initializer_list<int> values) {
    std::vector<std::byte> result;
    for (const auto value : values) result.push_back(static_cast<std::byte>(value));
    return result;
}

// Deterministic noise (xorshift).
inline std::vector<std::byte> noise(const std::size_t size, std::uint32_t seed) {
    std::vector<std::byte> result(size);
    for (auto& value : result) {
        seed ^= seed << 13U;
        seed ^= seed >> 17U;
        seed ^= seed << 5U;
        value = static_cast<std::byte>(seed);
    }
    return result;
}

// A 64x64 BGRA block that looks like dark text on white: runs of white with
// short runs of a few grey levels.
inline std::vector<std::byte> text_block() {
    std::vector<std::byte> result(64U * 64U * 4U);
    for (std::size_t y = 0; y < 64; ++y)
        for (std::size_t x = 0; x < 64; ++x) {
            const bool ink = (y % 16U) > 3U && (y % 16U) < 13U && ((x * 7U + y * 3U) % 11U) < 3U;
            const auto level = static_cast<std::byte>(ink ? 40U + (x % 3U) * 30U : 255U);
            auto* pixel = &result[(y * 64U + x) * 4U];
            pixel[0] = pixel[1] = pixel[2] = level;
            pixel[3] = std::byte{255};
        }
    return result;
}

inline void round_trip(const std::vector<std::byte>& input) {
    const auto compressed = lz4_compress_block(input);
    RWN_CHECK(lz4_decompress_block(compressed, input.size()) == input);
}

inline void round_trips() {
    round_trip({});
    round_trip(bytes({7}));
    round_trip(bytes({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}));
    round_trip(std::vector<std::byte>(64U * 1024U));
    round_trip(noise(16U * 1024U, 0x1234567U));
    round_trip(text_block());
    round_trip(noise(64U * 64U * 4U, 99U));
    // Repeats at every offset length, including overlapping matches.
    std::vector<std::byte> periodic;
    for (std::size_t period = 1; period < 40; ++period)
        for (std::size_t i = 0; i < 300; ++i) periodic.push_back(static_cast<std::byte>(i % period));
    round_trip(periodic);
}

inline void compresses_flat_blocks() {
    std::vector<std::byte> flat(64U * 64U * 4U);
    for (std::size_t i = 0; i < flat.size(); ++i)
        flat[i] = i % 4U == 3U ? std::byte{255} : std::byte{0x30};
    RWN_CHECK(lz4_compress_block(flat).size() <= 100U);
    RWN_CHECK(lz4_compress_block(text_block()).size() < 64U * 64U * 4U / 4U);
}

inline void rejects(const std::vector<std::byte>& block, const std::size_t raw_size, const char* what) {
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(lz4_decompress_block(block, raw_size)); }, what);
}

inline void rejects_malformed_blocks() {
    // A valid block for reference: 4 literals then a match of 8 at offset 4,
    // then 5 final literals.  token 0x44: 4 literals, match 4+4.
    const auto valid = bytes({0x44, 'a', 'b', 'c', 'd', 4, 0, 0x50, 'v', 'w', 'x', 'y', 'z'});
    RWN_CHECK(lz4_decompress_block(valid, 17U).size() == 17U);
    rejects({}, 1U, "empty block for one byte");
    rejects(bytes({0x40, 'a', 'b'}), 4U, "literal length past the input");
    rejects(bytes({0x44, 'a', 'b', 'c', 'd'}), 17U, "truncated after the literals");
    rejects(bytes({0x44, 'a', 'b', 'c', 'd', 4}), 17U, "truncated offset");
    rejects(bytes({0x44, 'a', 'b', 'c', 'd', 0, 0, 0x50, 'v', 'w', 'x', 'y', 'z'}), 17U, "offset zero");
    rejects(bytes({0x44, 'a', 'b', 'c', 'd', 5, 0, 0x50, 'v', 'w', 'x', 'y', 'z'}), 17U,
            "offset before the output start");
    rejects(valid, 16U, "match running past the declared size");
    rejects(valid, 18U, "output shorter than the declared size");
    auto trailing = valid;
    trailing.push_back(std::byte{0});
    rejects(trailing, 17U, "trailing bytes after the last sequence");
    // A literal length extension that never ends.
    rejects(bytes({0xF0, 0xFF, 0xFF}), 100000U, "unterminated literal length");
    // A huge declared size with a tiny block.
    rejects(bytes({0x10, 'a'}), std::size_t{1} << 40U, "declared size out of range");
}

}  // namespace lz4_block_tests
