#pragma once
// The host's mirror of the Viewer's retained exact picture: which 64 px
// blocks to restore, which to patch and in what order, and that patching
// them all makes the mirror the capture byte for byte.
#include "rwn/core/content_hash.hpp"
#include "rwn/desktop/progressive_patcher.hpp"
#include "test_support.hpp"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <vector>

namespace progressive_patcher_tests {

using namespace rwn::desktop;

// Noise everywhere (incompressible), so every block costs about the same.
inline RawFrame noise_frame(const std::uint32_t width, const std::uint32_t height, std::uint32_t seed = 7) {
    RawFrame frame{.frame_id = 1, .captured_at_us = 1, .width = width, .height = height, .row_stride = width * 4U,
                   .bgra = std::vector<std::byte>(static_cast<std::size_t>(width) * height * 4U)};
    for (auto& value : frame.bgra) {
        seed ^= seed << 13U;
        seed ^= seed >> 17U;
        seed ^= seed << 5U;
        value = static_cast<std::byte>(seed);
    }
    return frame;
}

inline void fill(RawFrame& frame, const std::uint32_t x, const std::uint32_t y, const std::uint32_t w,
                 const std::uint32_t h, const std::byte value) {
    for (auto row = y; row < y + h; ++row)
        std::fill_n(frame.bgra.begin() + static_cast<std::ptrdiff_t>(row * frame.row_stride + x * 4U), w * 4U, value);
}

inline std::shared_ptr<const RawFrame> shared(RawFrame frame) {
    return std::make_shared<const RawFrame>(std::move(frame));
}

// Takes every patch; returns them in order.
inline std::vector<VisualLz4Rect> drain(ProgressivePatcher& patcher) {
    std::vector<VisualLz4Rect> patches;
    while (auto patch = patcher.take_patch()) patches.push_back(std::move(*patch));
    return patches;
}

inline std::size_t area(const std::vector<DirtyTileRect>& rects) {
    std::size_t total{};
    for (const auto& rect : rects) total += static_cast<std::size_t>(rect.width) * rect.height;
    return total;
}

inline void no_mirror_patches_every_block() {
    ProgressivePatcher patcher;
    RWN_CHECK(!patcher.has_mirror());
    const auto latest = shared(noise_frame(1920, 1080));
    patcher.plan(latest, 5);
    RWN_CHECK(patcher.has_mirror() && patcher.planned_frame_id() == 5U && !patcher.complete());
    RWN_CHECK(patcher.take_restores().empty());
    const auto patches = drain(patcher);
    RWN_CHECK(patches.size() == 30U * 17U);
    RWN_CHECK(patcher.complete());
    RWN_CHECK(patcher.mirror_digest() == rwn::core::sha256(latest->bgra));
    // Each patch carries the capture's pixels.
    const auto& last = patches.back();
    const auto pixels = decode_visual_lz4_pixels(last);
    for (std::uint32_t row = 0; row < last.height; ++row)
        RWN_CHECK(std::equal(pixels.begin() + row * last.width * 4U, pixels.begin() + (row + 1U) * last.width * 4U,
                             latest->bgra.begin() + (last.y + row) * latest->row_stride + last.x * 4U));
}

inline void edge_blocks_are_clipped() {
    ProgressivePatcher patcher;
    patcher.plan(shared(noise_frame(1920, 1080)), 1);
    bool saw_bottom{};
    for (const auto& patch : drain(patcher)) {
        RWN_CHECK(patch.x % 64U == 0 && patch.y % 64U == 0 && patch.width == 64U);
        RWN_CHECK(patch.height == (patch.y == 1024U ? 56U : 64U));
        saw_bottom = saw_bottom || patch.y == 1024U;
    }
    RWN_CHECK(saw_bottom);
}

// After video covered the screen, an unchanged picture costs nothing: every
// block is restored from the retained exact picture.
inline void an_unchanged_mirror_only_restores() {
    ProgressivePatcher patcher;
    const auto latest = shared(noise_frame(320, 240));
    patcher.plan(latest, 1);
    static_cast<void>(drain(patcher));
    RWN_CHECK(patcher.complete());
    patcher.video_shown();
    RWN_CHECK(!patcher.complete());
    patcher.plan(latest, 2);
    RWN_CHECK(!patcher.take_patch());
    const auto restores = patcher.take_restores();
    RWN_CHECK(area(restores) == 320U * 240U);
    RWN_CHECK(patcher.complete() && patcher.planned_frame_id() == 2U);
    // Without video in between there is nothing to restore either.
    patcher.plan(latest, 3);
    RWN_CHECK(patcher.take_restores().empty() && !patcher.take_patch() && patcher.complete());
}

inline void patches_only_what_differs() {
    ProgressivePatcher patcher;
    auto frame = noise_frame(320, 240);
    patcher.plan(shared(frame), 1);
    static_cast<void>(drain(patcher));
    patcher.video_shown();
    fill(frame, 70, 70, 10, 10, std::byte{0x11});
    patcher.plan(shared(frame), 2);
    const auto patches = drain(patcher);
    RWN_CHECK(patches.size() == 1U && patches[0].x == 64U && patches[0].y == 64U);
    RWN_CHECK(area(patcher.take_restores()) == 320U * 240U - 64U * 64U);
    RWN_CHECK(patcher.complete() && patcher.mirror_digest() == rwn::core::sha256(frame.bgra));
}

// Blocks that changed since the last plan come first; then the cheapest.
inline void urgent_blocks_come_first_then_smallest() {
    ProgressivePatcher patcher;
    auto frame = noise_frame(256, 128);  // 4 x 2 blocks
    fill(frame, 128, 64, 64, 64, std::byte{0x40});  // block (2, 1) flat
    fill(frame, 0, 64, 64, 64, std::byte{0x20});    // block (0, 1) flat
    patcher.plan(shared(frame), 1);
    auto first = patcher.take_patch();
    auto second = patcher.take_patch();
    RWN_CHECK(first && second);
    // The two flat blocks, top to bottom then left to right on a tie.
    RWN_CHECK(first->x == 0U && first->y == 64U && second->x == 128U && second->y == 64U);
    // A change to a noise block not yet sent, and to one already sent.
    fill(frame, 192, 0, 8, 8, std::byte{0x01});
    fill(frame, 0, 64, 8, 8, std::byte{0x02});
    patcher.plan(shared(frame), 2);
    const auto patches = drain(patcher);
    RWN_CHECK(patches.size() == 7U);
    RWN_CHECK((patches[0].x == 0U && patches[0].y == 64U) || (patches[0].x == 192U && patches[0].y == 0U));
    RWN_CHECK((patches[1].x == 0U && patches[1].y == 64U) || (patches[1].x == 192U && patches[1].y == 0U));
    RWN_CHECK(patcher.complete() && patcher.mirror_digest() == rwn::core::sha256(frame.bgra));
}

inline void size_change_invalidates_the_mirror() {
    ProgressivePatcher patcher;
    patcher.plan(shared(noise_frame(320, 240)), 1);
    static_cast<void>(drain(patcher));
    const auto larger = shared(noise_frame(640, 480));
    patcher.plan(larger, 2);
    RWN_CHECK(patcher.take_restores().empty());
    RWN_CHECK(drain(patcher).size() == 10U * 8U);
    RWN_CHECK(patcher.mirror_digest() == rwn::core::sha256(larger->bgra));
    patcher.invalidate();
    RWN_CHECK(!patcher.has_mirror());
    patcher.plan(larger, 3);
    RWN_CHECK(drain(patcher).size() == 10U * 8U);
}

inline void judge_matches_the_selector() {
    ProgressivePatcher patcher;
    auto frame = noise_frame(1920, 1080);
    patcher.plan(shared(frame), 1);
    RWN_CHECK(patcher.judge(frame, 10'000, 8, 128U * 1024U) == HybridRectDecision::unchanged);
    auto small = frame;
    fill(small, 100, 100, 10, 10, std::byte{0});
    RWN_CHECK(patcher.judge(small, 10'000, 8, 128U * 1024U) == HybridRectDecision::selected);
    auto large = frame;
    fill(large, 0, 0, 1920, 400, std::byte{0});
    RWN_CHECK(patcher.judge(large, 10'000, 8, 128U * 1024U) == HybridRectDecision::ratio_exceeded);
    auto scattered = frame;
    for (std::uint32_t i = 0; i < 9; ++i) fill(scattered, 40U + i * 200U, 500, 4, 4, std::byte{0});
    RWN_CHECK(patcher.judge(scattered, 10'000, 8, 128U * 1024U) == HybridRectDecision::rectangle_count_exceeded);
    auto expensive = frame;
    // 3 noise-changed blocks: about 48 KiB of LZ4, over a 32 KiB limit.
    for (std::uint32_t i = 0; i < 3; ++i) {
        const auto changed = noise_frame(64, 64, 99U + i);
        for (std::uint32_t row = 0; row < 64; ++row)
            std::copy_n(changed.bgra.begin() + row * 256U, 256U,
                        expensive.bgra.begin() + (row * frame.row_stride + i * 64U * 4U));
    }
    RWN_CHECK(patcher.judge(expensive, 10'000, 8, 32U * 1024U) == HybridRectDecision::byte_limit_exceeded);
    RWN_CHECK(patcher.judge(noise_frame(640, 480), 10'000, 8, 128U * 1024U) == HybridRectDecision::ratio_exceeded);
}

}  // namespace progressive_patcher_tests
