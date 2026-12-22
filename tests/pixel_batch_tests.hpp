#pragma once

#include "rwn/desktop/pixel_batch.hpp"
#include "test_support.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

namespace pixel_batch_tests {

using namespace rwn::desktop;

// `count` blocks along a 1920x1080 surface's bottom rows, `colours` colours.
inline std::pair<std::vector<DirtyTileRect>, std::vector<std::byte>> blocks(const std::uint32_t count,
                                                                           const std::uint32_t colours,
                                                                           const std::uint32_t alpha = 255) {
    std::vector<DirtyTileRect> rects;
    std::vector<std::byte> bgra;
    std::uint32_t n = 0;
    for (std::uint32_t i = 0; i < count; ++i) {
        rects.push_back({i * 64U, 1024U, 64U, 56U});
        for (std::uint32_t p = 0; p < 64U * 56U; ++p, ++n) {
            const auto colour = (n % colours) * 257U;
            for (const auto byte : {colour & 255U, colour >> 8U & 255U, colour >> 16U & 255U, alpha})
                bgra.push_back(static_cast<std::byte>(byte));
        }
    }
    return {rects, bgra};
}

inline void round_trips() {
    for (const auto [count, colours, alpha] :
         {std::array{1U, 1U, 255U}, std::array{1U, 5U, 255U}, std::array{16U, 256U, 255U}, std::array{16U, 257U, 255U},
          std::array{16U, 57344U, 255U}, std::array{2U, 9U, 128U}}) {
        const auto [rects, bgra] = blocks(count, colours, alpha);
        const auto batch = make_visual_pixel_batch(1920, 1080, rects, bgra);
        RWN_CHECK((batch.colours == 0) == (alpha != 255U));
        const auto payload = encode_visual_pixel_batch(batch);
        const auto back = decode_visual_pixel_batch(payload);
        RWN_CHECK(back == batch);
        RWN_CHECK(decode_visual_pixel_batch_pixels(back) == bgra);
    }
}

inline void bad_geometry_is_rejected() {
    const auto [rects, bgra] = blocks(16, 3);
    const auto good = make_visual_pixel_batch(1920, 1080, rects, bgra);
    const auto rejected = [](VisualPixelBatch batch) {
        rwn::test::require_throws<std::invalid_argument>([&] { static_cast<void>(encode_visual_pixel_batch(batch)); },
                                                         "a bad batch");
    };
    auto bad = good;
    bad.rects.clear();
    rejected(bad);
    bad = good;
    bad.rects.push_back({0, 0, 1, 1});
    rejected(bad);
    bad = good;
    bad.rects[3].width = 65;
    rejected(bad);
    bad = good;
    bad.rects[3].y = 1025;
    rejected(bad);
    bad = good;
    bad.packed.clear();
    rejected(bad);
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(make_visual_pixel_batch(1920, 1080, rects, std::span(bgra).first(8))); },
        "pixels that do not fill the rectangles");
}

inline void damaged_batches_are_rejected() {
    const auto [rects, bgra] = blocks(2, 200);
    const auto good = make_visual_pixel_batch(1920, 1080, rects, bgra);
    // A number past a smaller palette.
    auto fewer = good;
    fewer.colours = 100;
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(decode_visual_pixel_batch_pixels(fewer)); }, "another palette size");
    const auto payload = encode_visual_pixel_batch(good);
    for (std::size_t size = 0; size < payload.size(); size += 7U)
        rwn::test::require_throws<std::invalid_argument>(
            [&] { static_cast<void>(decode_visual_pixel_batch_pixels(decode_visual_pixel_batch(std::span(payload).first(size)))); },
            "a cut batch");
    std::uint32_t random = 3;
    for (int i = 0; i < 1000; ++i) {
        random = random * 1664525U + 1013904223U;
        auto damaged = payload;
        damaged[(random >> 8U) % damaged.size()] ^= static_cast<std::byte>(1U << (random & 7U));
        try {
            const auto batch = decode_visual_pixel_batch(damaged);
            std::size_t pixels = 0;
            for (const auto& rect : batch.rects) pixels += static_cast<std::size_t>(rect.width) * rect.height;
            RWN_CHECK(decode_visual_pixel_batch_pixels(batch).size() == pixels * 4U);
        } catch (const std::invalid_argument&) {
        }
    }
}

inline void batches_need_coded() {
    const auto progressive = visual_capability_h265 | visual_capability_progressive;
    RWN_CHECK(!visual_message_allowed(VisualRuntimeMode::hybrid, VisualMessageType::pixel_batch, progressive));
    RWN_CHECK(!visual_message_allowed(VisualRuntimeMode::hybrid, VisualMessageType::pixel_batch, visual_capability_coded));
    RWN_CHECK(visual_message_allowed(VisualRuntimeMode::hybrid, VisualMessageType::pixel_batch,
                                     progressive | visual_capability_coded));
    const std::optional offer = VisualCapabilityOffer{visual_capabilities_known};
    RWN_CHECK((negotiate_visual_capabilities(offer, visual_answer_for(true, true, true, true, true)) &
               visual_capability_coded) != 0U);
    RWN_CHECK((negotiate_visual_capabilities(offer, visual_capability_h265 | visual_capability_coded) &
               visual_capability_coded) == 0U);
    RWN_CHECK((visual_answer_for(true, true, true, true) & visual_capability_coded) == 0U);
    const auto [rects, bgra] = blocks(1, 4);
    const auto payload = encode_visual_pixel_batch(make_visual_pixel_batch(1920, 1080, rects, bgra));
    validate_visual_message_payload({.type = VisualMessageType::pixel_batch, .flags = 0,
                                     .payload_size = static_cast<std::uint32_t>(payload.size()), .session_generation = 1,
                                     .representation_epoch = 1, .visual_sequence = 1, .frame_id = 1, .captured_at_us = 1},
                                    payload);
}

}  // namespace pixel_batch_tests
