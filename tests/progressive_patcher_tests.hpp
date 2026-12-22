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
    // Video covered the block: it is patched whole.
    RWN_CHECK(patches.size() == 1U && patches[0].x == 64U && patches[0].y == 64U && patches[0].width == 64U);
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
    auto reduced = frame;
    fill(reduced, 100, 100, 10, 10, std::byte{0});
    RWN_CHECK(patcher.judge(reduced, 10'000, 8, 128U * 1024U) == HybridRectDecision::selected);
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


// ---- Phase 2: tight patches, copies, coarse blocks --------------------------

// `frame` moved up `rows` px; the rows it exposes at the bottom are new.
inline RawFrame scrolled_up(const RawFrame& frame, const std::uint32_t rows, const std::uint32_t seed) {
    auto next = frame;
    for (std::uint32_t y = 0; y + rows < frame.height; ++y)
        std::copy_n(frame.bgra.begin() + (y + rows) * frame.row_stride, frame.width * 4U,
                    next.bgra.begin() + y * frame.row_stride);
    const auto fresh = noise_frame(frame.width, rows, seed);
    std::copy(fresh.bgra.begin(), fresh.bgra.end(), next.bgra.begin() + (frame.height - rows) * frame.row_stride);
    return next;
}

inline void patches_are_the_changed_pixels_only() {
    ProgressivePatcher patcher;
    auto frame = noise_frame(320, 240);
    patcher.plan(shared(frame), 1);
    static_cast<void>(drain(patcher));
    RWN_CHECK(patcher.mirror_known());
    fill(frame, 70, 10, 3, 2, std::byte{0x33});
    patcher.plan(shared(frame), 2);
    const auto patches = drain(patcher);
    RWN_CHECK(patches.size() == 1U && patches[0].x == 70U && patches[0].y == 10U && patches[0].width == 3U &&
              patches[0].height == 2U);
    RWN_CHECK(patcher.complete() && patcher.mirror_digest() == rwn::core::sha256(frame.bgra));
}

inline void copy_moves_the_mirror_like_the_viewer() {
    ProgressivePatcher patcher;
    const auto frame = noise_frame(320, 240);
    patcher.plan(shared(frame), 1);
    static_cast<void>(drain(patcher));
    patcher.video_shown();
    // Up 6 px: source and destination overlap almost entirely.
    patcher.apply_copy({.src_x = 0, .src_y = 6, .dst_x = 0, .dst_y = 0, .width = 320, .height = 234});
    auto expected = frame;
    for (std::uint32_t y = 0; y < 234; ++y)
        std::copy_n(frame.bgra.begin() + (y + 6U) * frame.row_stride, 320U * 4U,
                    expected.bgra.begin() + y * frame.row_stride);
    RWN_CHECK(patcher.mirror() == expected.bgra);
    // The same, down and to the right.
    patcher.apply_copy({.src_x = 0, .src_y = 0, .dst_x = 5, .dst_y = 2, .width = 300, .height = 200});
    auto moved = expected;
    for (std::uint32_t y = 200; y-- > 0;)
        std::copy_n(expected.bgra.begin() + y * 1280U, 300U * 4U, moved.bgra.begin() + (y + 2U) * 1280U + 20U);
    RWN_CHECK(patcher.mirror() == moved.bgra);
    // Blocks wholly inside the first copy's destination are shown; the rest
    // are restored.
    patcher.plan(shared(moved), 2);
    RWN_CHECK(!patcher.take_patch());
    RWN_CHECK(area(patcher.take_restores()) == 320U * 240U - 5U * 3U * 64U * 64U);
    RWN_CHECK(patcher.complete());
}

inline void copy_then_plan_leaves_the_edge() {
    ProgressivePatcher patcher;
    const auto frame = noise_frame(320, 240);
    patcher.plan(shared(frame), 1);
    static_cast<void>(drain(patcher));
    const auto next = scrolled_up(frame, 6, 41);
    patcher.apply_copy({.src_x = 0, .src_y = 6, .dst_x = 0, .dst_y = 0, .width = 320, .height = 234});
    patcher.plan(shared(next), 2);
    const auto residual = patcher.residual();
    RWN_CHECK(residual.pixels == 320U * 6U && residual.bytes > 0U);
    const auto patches = drain(patcher);
    RWN_CHECK(patches.size() == 5U);
    for (const auto& patch : patches) RWN_CHECK(patch.y == 234U && patch.height == 6U && patch.width == 64U);
    RWN_CHECK(patcher.complete() && patcher.mirror() == next.bgra);
}


// Blocks shown coarse wait for quiet: the next move's residual is only
// what that move left.
inline void coarse_blocks_leave_the_residual() {
    ProgressivePatcher patcher;
    const auto frame = noise_frame(320, 240);
    patcher.plan(shared(frame), 1);
    static_cast<void>(drain(patcher));
    const auto next = scrolled_up(frame, 6, 43);
    patcher.apply_copy({.src_x = 0, .src_y = 6, .dst_x = 0, .dst_y = 0, .width = 320, .height = 234});
    patcher.plan(shared(next), 2);
    RWN_CHECK(patcher.residual().pixels == 320U * 6U);
    patcher.defer_urgent();
    while (patcher.take_coarse()) {
    }
    RWN_CHECK(patcher.residual().pixels == 0U && patcher.residual().bytes == 0U);
    // Another 6 rows: those rows only (the coarse rows moved up are shown
    // coarse where they went).
    const auto again = scrolled_up(next, 6, 44);
    patcher.apply_copy({.src_x = 0, .src_y = 6, .dst_x = 0, .dst_y = 0, .width = 320, .height = 234});
    patcher.plan(shared(again), 3);
    RWN_CHECK(patcher.residual().pixels <= 320U * 64U);
    patcher.release_deferred();
    static_cast<void>(drain(patcher));
    static_cast<void>(patcher.take_restores());
    RWN_CHECK(patcher.complete() && patcher.mirror() == again.bgra);
}

// A copy whose source touches a block waiting for quiet defers only the
// blocks its stale pixels land in.
inline void copies_defer_only_where_stale_pixels_land() {
    ProgressivePatcher patcher;
    const auto frame = noise_frame(320, 240);
    patcher.plan(shared(frame), 1);
    static_cast<void>(drain(patcher));
    // Rows 234..240 new, shown coarse: their block row (192..240) waits.
    const auto next = scrolled_up(frame, 6, 43);
    patcher.apply_copy({.src_x = 0, .src_y = 6, .dst_x = 0, .dst_y = 0, .width = 320, .height = 234});
    patcher.plan(shared(next), 2);
    patcher.defer_urgent();
    while (patcher.take_coarse()) {
    }
    // The lower part (rows 100..240) moves left 3 px; 3 new columns.
    auto again = next;
    const auto fresh = noise_frame(3, 140, 45);
    for (std::uint32_t y = 100; y < 240; ++y) {
        std::copy_n(next.bgra.begin() + y * next.row_stride + 3U * 4U, 317U * 4U,
                    again.bgra.begin() + y * again.row_stride);
        std::copy_n(fresh.bgra.begin() + (y - 100U) * fresh.row_stride, 3U * 4U,
                    again.bgra.begin() + y * again.row_stride + 317U * 4U);
    }
    patcher.apply_copy({.src_x = 3, .src_y = 100, .dst_x = 0, .dst_y = 100, .width = 317, .height = 140});
    patcher.plan(shared(again), 3);
    // The new columns above row 192 are this move's: they are its residual.
    RWN_CHECK(patcher.residual().pixels == 3U * 92U);
    patcher.release_deferred();
    static_cast<void>(drain(patcher));
    static_cast<void>(patcher.take_restores());
    RWN_CHECK(patcher.complete() && patcher.mirror() == again.bgra);
}

// A coarse picture covers its whole rectangle, right pixels included: the
// block is not shown exactly until restored or patched, even once it no
// longer differs.
inline void coarse_blocks_are_not_shown() {
    ProgressivePatcher patcher;
    const auto frame = noise_frame(320, 240);
    patcher.plan(shared(frame), 1);
    static_cast<void>(drain(patcher));
    static_cast<void>(patcher.take_restores());
    RWN_CHECK(patcher.complete());
    auto changed = frame;
    for (const auto& [x, y] : {std::pair{2U, 2U}, std::pair{40U, 40U}})
        changed.bgra[(y * changed.row_stride) + x * 4U] ^= std::byte{0x55};
    patcher.plan(shared(changed), 2);
    patcher.defer_urgent();
    std::size_t coarse{};
    while (patcher.take_coarse()) ++coarse;
    RWN_CHECK(coarse == 1U);
    // Back as it was: nothing differs, but the coarse picture is on screen.
    patcher.plan(shared(frame), 3);
    RWN_CHECK(!patcher.complete());
    const auto restores = patcher.take_restores();
    static_cast<void>(drain(patcher));
    RWN_CHECK(!restores.empty() && patcher.complete());
}
inline void deferred_blocks_go_coarse_then_exact() {
    ProgressivePatcher patcher;
    const auto frame = noise_frame(320, 240);
    patcher.plan(shared(frame), 1);
    static_cast<void>(drain(patcher));
    const auto next = scrolled_up(frame, 6, 43);
    patcher.apply_copy({.src_x = 0, .src_y = 6, .dst_x = 0, .dst_y = 0, .width = 320, .height = 234});
    patcher.plan(shared(next), 2);
    patcher.defer_urgent();
    RWN_CHECK(patcher.has_deferred());
    RWN_CHECK(!patcher.take_patch() && !patcher.complete());
    std::size_t coarse{};
    while (const auto rect = patcher.take_coarse()) {
        RWN_CHECK(rect->y == 234U && rect->height == 6U && rect->scale == 4U);
        RWN_CHECK(decode_visual_lz4_coarse_pixels(*rect).size() == 16U * 2U * 4U);
        ++coarse;
    }
    RWN_CHECK(coarse == 5U);
    RWN_CHECK(!patcher.complete());
    patcher.release_deferred();
    RWN_CHECK(!patcher.has_deferred());
    RWN_CHECK(drain(patcher).size() == 5U);
    RWN_CHECK(patcher.take_restores().size() > 0U || patcher.complete());
    static_cast<void>(patcher.take_restores());
    RWN_CHECK(patcher.complete() && patcher.mirror() == next.bgra);
}
inline void batches_are_bounded_and_not_mixed() {
    ProgressivePatcher patcher;
    patcher.set_coded(true);
    auto flat = noise_frame(1920, 1080);
    std::ranges::fill(flat.bgra, std::byte{0xFF});
    patcher.plan(shared(flat), 1);
    std::size_t rects{};
    while (const auto batch = patcher.take_batch()) {
        RWN_CHECK(!batch->rects.empty() && batch->rects.size() <= 16U);
        rects += batch->rects.size();
    }
    RWN_CHECK(rects == 30U * 17U && patcher.complete());
    // Noise: a block is over 4 KiB, so a batch is a few.
    const auto noise = noise_frame(1920, 1080);
    patcher.plan(shared(noise), 2);
    const auto batch = patcher.take_batch();
    RWN_CHECK(batch && batch->rects.size() <= 4U);
    // A small change overtakes the rest, in a batch of its own.
    auto typed = noise;
    typed.bgra[(500U * 1920U + 700U) * 4U] ^= std::byte{0x40};
    patcher.plan(shared(typed), 3);
    const auto first = patcher.take_batch();
    RWN_CHECK(first && first->rects.size() == 1U && first->rects[0].x <= 700U && first->rects[0].y <= 500U);
    while (patcher.take_batch()) {
    }
    RWN_CHECK(patcher.complete());
    RWN_CHECK(patcher.mirror() == typed.bgra);
}

inline void change_cost_counts_what_changed() {
    ProgressivePatcher patcher;
    patcher.set_coded(true);
    auto flat = noise_frame(640, 480);
    std::ranges::fill(flat.bgra, std::byte{0xFF});
    patcher.plan(shared(flat), 1);
    RWN_CHECK(patcher.change_cost(flat).bytes == 0U);
    const auto noise = noise_frame(640, 480);
    auto part = flat;
    for (std::uint32_t y = 64; y < 128; ++y)
        std::copy_n(noise.bgra.begin() + y * noise.row_stride + 64U * 4U, 256U,
                    part.bgra.begin() + y * part.row_stride + 64U * 4U);
    const auto cost = patcher.change_cost(part);
    RWN_CHECK(cost.bytes > 4'000U && cost.bytes < 10'000U && cost.expensive == cost.bytes);
}

}  // namespace progressive_patcher_tests
