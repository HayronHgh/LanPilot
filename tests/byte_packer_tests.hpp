#pragma once

#include "rwn/desktop/byte_packer.hpp"
#include "rwn/desktop/lz4_block.hpp"
#include "test_support.hpp"

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace byte_packer_tests {

using rwn::desktop::pack_bytes;
using rwn::desktop::unpack_bytes;

struct Random {
    std::uint32_t state;
    std::uint32_t next() { return state = state * 1664525U + 1013904223U, state >> 8U; }
};

// Skewed bytes with repeats, as palette numbers of a page of text are.
inline std::vector<std::byte> text_like(const std::size_t size, const std::uint32_t seed = 7) {
    Random random{seed};
    std::vector<std::byte> bytes;
    while (bytes.size() < size) {
        if (random.next() % 3U == 0U && bytes.size() > 400U) {
            const auto from = bytes.size() - 1U - random.next() % 300U;
            for (auto n = 6U + random.next() % 30U, i = 0U; i < n; ++i) bytes.push_back(bytes[from + i]);
        } else {
            for (auto n = random.next() % 20U; n > 0; --n) bytes.push_back(std::byte{0});
            for (auto n = 1U + random.next() % 6U; n > 0; --n) {
                const auto a = random.next() % 40U;
                bytes.push_back(static_cast<std::byte>(a * a / 40U));
            }
        }
    }
    bytes.resize(size);
    return bytes;
}

inline std::vector<std::byte> noise(const std::size_t size, const std::uint32_t seed = 11) {
    Random random{seed};
    std::vector<std::byte> bytes(size);
    for (auto& byte : bytes) byte = static_cast<std::byte>(random.next());
    return bytes;
}

inline void round_trips() {
    for (const std::size_t size : {0U, 1U, 2U, 13U, 64U, 4096U, 65536U, 262144U}) {
        for (const auto& raw : {std::vector<std::byte>(size, std::byte{9}), text_like(size), noise(size)}) {
            const auto packed = pack_bytes(raw);
            RWN_CHECK(packed.size() <= raw.size() + 1U);
            RWN_CHECK(unpack_bytes(packed, raw.size()) == raw);
        }
    }
}

inline void text_packs_below_lz4() {
    const auto raw = text_like(65536);
    const auto packed = pack_bytes(raw).size();
    RWN_CHECK(packed * 100U < rwn::desktop::lz4_compress_block(raw).size() * 80U);
    RWN_CHECK(pack_bytes(std::vector<std::byte>(65536, std::byte{3})).size() < 300U);
}

inline void one_symbol_and_skewed_streams_round_trip() {
    // Fibonacci counts ask for codes longer than 12 bits.
    std::vector<std::byte> raw;
    std::size_t a = 1, b = 1;
    for (unsigned symbol = 0; symbol < 22U; ++symbol) {
        raw.insert(raw.end(), a, static_cast<std::byte>(symbol * 11U));
        b += std::exchange(a, b);
    }
    Random random{5};
    for (auto i = raw.size(); i > 1; --i) std::swap(raw[i - 1U], raw[random.next() % i]);
    RWN_CHECK(unpack_bytes(pack_bytes(raw), raw.size()) == raw);
}

inline void damaged_bytes_are_rejected_or_sized() {
    const auto raw = text_like(6000);
    const auto packed = pack_bytes(raw);
    const auto survives = [&](const std::vector<std::byte>& bytes) {
        try {
            return unpack_bytes(bytes, raw.size()).size() == raw.size();
        } catch (const std::invalid_argument&) {
            return true;
        }
    };
    for (std::size_t size = 0; size < packed.size(); ++size) {
        bool threw{};
        try {
            static_cast<void>(unpack_bytes(std::span(packed).first(size), raw.size()));
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        RWN_CHECK(threw);
    }
    Random random{99};
    for (int i = 0; i < 2000; ++i) {
        auto damaged = packed;
        damaged[random.next() % damaged.size()] ^= static_cast<std::byte>(1U << (random.next() % 8U));
        RWN_CHECK(survives(damaged));
    }
    auto longer = packed;
    longer.push_back(std::byte{0});
    rwn::test::require_throws<std::invalid_argument>([&] { static_cast<void>(unpack_bytes(longer, raw.size())); },
                                                     "bytes left over");
    rwn::test::require_throws<std::invalid_argument>([&] { static_cast<void>(unpack_bytes(packed, raw.size() + 1U)); },
                                                     "another size");
}

}  // namespace byte_packer_tests
