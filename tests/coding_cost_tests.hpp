#pragma once

#include "rwn/desktop/coding_cost.hpp"
#include "test_support.hpp"

#include <cstdint>
#include <cstring>

namespace coding_cost_tests {

using namespace rwn::desktop;

template <typename Colour>
RawFrame frame_of(const std::uint32_t width, const std::uint32_t height, Colour&& colour) {
    RawFrame frame{.frame_id = 1, .captured_at_us = 1, .width = width, .height = height, .row_stride = width * 4U + 8U,
                   .bgra = std::vector<std::byte>((width * 4U + 8U) * height)};
    for (std::uint32_t y = 0; y < height; ++y)
        for (std::uint32_t x = 0; x < width; ++x) {
            const std::uint32_t pixel = 0xFF000000U | static_cast<std::uint32_t>(colour(x, y));
            std::memcpy(frame.bgra.data() + y * frame.row_stride + x * 4U, &pixel, 4U);
        }
    return frame;
}

inline std::uint32_t mix(std::uint32_t v) {
    v = (v ^ v >> 15U) * 2246822519U;
    return (v ^ v >> 13U) * 3266489917U >> 8U;
}

inline void flat_is_free() {
    const auto flat = frame_of(128, 128, [](auto, auto) { return 0x1E1E1EU; });
    RWN_CHECK(estimate_coding_cost(flat, {0, 0, 64, 64}) == 0U);
    RWN_CHECK(estimate_coding_cost(flat, {13, 5, 7, 3}) == 0U);
}

inline void text_is_cheap_and_photographs_are_not() {
    // Strokes 2 px wide in rows of "text", a few shades at their edges.
    const auto text = frame_of(64, 64, [](const auto x, const auto y) {
        if (y % 22U > 13U) return 0xFFFFFFU;
        const auto cell = mix(x / 8U * 31U + y / 22U);
        const auto stroke = (x + cell) % 8U;
        return stroke == 0U ? 0x9A9A9AU : stroke <= 2U ? 0x202124U : stroke == 3U ? 0xB0A0C0U : 0xFFFFFFU;
    });
    const auto photo = frame_of(64, 64, [](const auto x, const auto y) {
        return (100U + x + mix(x * 977U + y) % 9U) << 16U | (90U + y + mix(x + y * 577U) % 9U) << 8U | (60U + (x + y) / 2U);
    });
    const auto cheap = estimate_coding_cost(text, {0, 0, 64, 64});
    const auto dear = estimate_coding_cost(photo, {0, 0, 64, 64});
    RWN_CHECK(cheap > 0U && cheap <= expensive_block_cost);
    RWN_CHECK(dear > expensive_block_cost * 2U);
}

inline void vector_and_scalar_agree() {
    std::uint32_t seed = 1;
    const auto next = [&] { return seed = seed * 1664525U + 1013904223U, seed >> 8U; };
    for (unsigned i = 0; i < 500U; ++i) {
        const auto colours = 1U + next() % (i % 2U == 0U ? 4U : 3000U);
        const auto salt = next();
        const auto frame = frame_of(100, 80, [&](const auto x, const auto y) { return mix(x / 3U + y * 100U + salt) % colours * 65793U; });
        const DirtyTileRect rect{next() % 36U, next() % 16U, 1U + next() % 64U, 1U + next() % 64U};
        RWN_CHECK(estimate_coding_cost(frame, rect) == estimate_coding_cost_scalar(frame, rect));
    }
}

}  // namespace coding_cost_tests
