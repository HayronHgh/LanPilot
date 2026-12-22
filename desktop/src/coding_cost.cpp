#include "rwn/desktop/coding_cost.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstring>

#if defined(__SSE2__) || defined(_M_X64)
#include <emmintrin.h>
#define RWN_COST_SSE2 1
#elif defined(__ARM_NEON) || defined(_M_ARM64)
#include <arm_neon.h>
#define RWN_COST_NEON 1
#endif

namespace rwn::desktop {
namespace {

constexpr std::uint32_t tile_side = 16U;

// 16 * log2(n + 1), rounded, for 0..256 colours.
constexpr std::array<std::uint8_t, 257> colour_bits = [] {
    std::array<std::uint8_t, 257> table{};
    for (std::uint32_t n = 0; n <= 256U; ++n) {
        // (n + 1)^16 by squaring a 32.32 mantissa: its exponent is the answer.
        std::uint64_t mantissa = static_cast<std::uint64_t>(n + 1U) << 32U;
        std::uint32_t whole = 0;
        while (mantissa >= std::uint64_t{2} << 32U) {
            mantissa >>= 1U;
            ++whole;
        }
        std::uint32_t fraction = 0;
        for (int bit = 0; bit < 5; ++bit) {
            const auto half = mantissa >> 16U;
            mantissa = half * half;
            fraction <<= 1U;
            if (mantissa >= std::uint64_t{2} << 32U) {
                mantissa >>= 1U;
                fraction |= 1U;
            }
        }
        table[n] = static_cast<std::uint8_t>(whole * 16U + (fraction + 1U) / 2U);
    }
    return table;
}();
static_assert(colour_bits[0] == 0U && colour_bits[1] == 16U && colour_bits[255] == 128U);

[[nodiscard]] std::uint32_t pixel(const std::byte* at) noexcept {
    std::uint32_t value;
    std::memcpy(&value, at, 4U);
    return value;
}

// Bit x: pixel x of `a` equals pixel x of `b`.
[[nodiscard]] std::uint32_t equal_scalar(const std::byte* a, const std::byte* b, const std::uint32_t width) noexcept {
    std::uint32_t mask = 0;
    for (std::uint32_t x = 0; x < width; ++x) mask |= (pixel(a + x * 4U) == pixel(b + x * 4U) ? 1U : 0U) << x;
    return mask;
}

template <bool vector>
[[nodiscard]] std::uint32_t equal(const std::byte* a, const std::byte* b, const std::uint32_t width) noexcept {
#if defined(RWN_COST_SSE2)
    if constexpr (vector) {
        if (width == tile_side) {
            std::uint32_t mask = 0;
            for (std::uint32_t x = 0; x < tile_side; x += 4U) {
                const auto left = _mm_loadu_si128(reinterpret_cast<const __m128i*>(a + x * 4U));
                const auto right = _mm_loadu_si128(reinterpret_cast<const __m128i*>(b + x * 4U));
                mask |= static_cast<std::uint32_t>(_mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(left, right)))) << x;
            }
            return mask;
        }
    }
#elif defined(RWN_COST_NEON)
    if constexpr (vector) {
        if (width == tile_side) {
            static constexpr std::uint32_t weights[4]{1U, 2U, 4U, 8U};
            const auto weight = vld1q_u32(weights);
            std::uint32_t mask = 0;
            for (std::uint32_t x = 0; x < tile_side; x += 4U) {
                const auto left = vreinterpretq_u32_u8(vld1q_u8(reinterpret_cast<const std::uint8_t*>(a + x * 4U)));
                const auto right = vreinterpretq_u32_u8(vld1q_u8(reinterpret_cast<const std::uint8_t*>(b + x * 4U)));
                mask |= vaddvq_u32(vandq_u32(vceqq_u32(left, right), weight)) << x;
            }
            return mask;
        }
    }
#endif
    return equal_scalar(a, b, width);
}

template <bool vector>
[[nodiscard]] std::uint32_t estimate(const RawFrame& frame, const DirtyTileRect& rect) noexcept {
    std::uint32_t cost = 0;
    for (std::uint32_t top = 0; top < rect.height; top += tile_side) {
        for (std::uint32_t left = 0; left < rect.width; left += tile_side) {
            const auto width = std::min(tile_side, rect.width - left);
            const auto height = std::min(tile_side, rect.height - top);
            const auto all = (1U << width) - 1U;
            std::uint32_t differ = 0;
            // Colours, by hash, of pixels unlike the one on their left.
            std::array<std::uint64_t, 4> seen{};
            for (std::uint32_t y = 0; y < height; ++y) {
                const auto* const row = frame.bgra.data() +
                                        static_cast<std::size_t>(rect.y + top + y) * frame.row_stride +
                                        static_cast<std::size_t>(rect.x + left) * 4U;
                // The row moved right by one pixel, its first one kept: nothing
                // left of the tile is read.
                std::array<std::byte, tile_side * 4U> shifted;
                std::memcpy(shifted.data(), row, 4U);
                std::memcpy(shifted.data() + 4U, row, (width - 1U) * 4U);
                auto edges = ~equal<vector>(row, shifted.data(), width) & all;
                differ += static_cast<std::uint32_t>(std::popcount(edges));
                if (y + 1U < height)
                    differ += static_cast<std::uint32_t>(
                        std::popcount(~equal<vector>(row, row + frame.row_stride, width) & all));
                for (edges |= 1U; edges != 0U; edges &= edges - 1U) {
                    const auto hash = pixel(row + static_cast<std::size_t>(std::countr_zero(edges)) * 4U) * 2654435761U >> 24U;
                    seen[hash >> 6U] |= std::uint64_t{1} << (hash & 63U);
                }
            }
            if (differ == 0U) continue;
            std::uint32_t colours = 0;
            for (const auto bits : seen) colours += static_cast<std::uint32_t>(std::popcount(bits));
            const auto pairs = (width - 1U) * height + width * (height - 1U);
            // Pixels unlike their neighbours, log2(colours + 1) bits each.
            cost += width * height * differ * colour_bits[colours] / (pairs * 128U);
        }
    }
    return cost;
}

}  // namespace

std::uint32_t estimate_coding_cost(const RawFrame& frame, const DirtyTileRect& rect) noexcept {
    return estimate<true>(frame, rect);
}

std::uint32_t estimate_coding_cost_scalar(const RawFrame& frame, const DirtyTileRect& rect) noexcept {
    return estimate<false>(frame, rect);
}

}  // namespace rwn::desktop
