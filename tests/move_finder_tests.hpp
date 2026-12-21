#pragma once
// Finding a block that moved (a scroll, a dragged window) between the
// mirror of the Viewer's exact picture and the latest capture.
#include "rwn/desktop/move_finder.hpp"
#include "progressive_patcher_tests.hpp"
#include "test_support.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <vector>

namespace move_finder_tests {

using namespace rwn::desktop;
using progressive_patcher_tests::noise_frame;

// Copies `w` x `h` px of `from` at (fx, fy) into `to` at (tx, ty).
inline void paste(const RawFrame& from, const std::uint32_t fx, const std::uint32_t fy, RawFrame& to,
                  const std::uint32_t tx, const std::uint32_t ty, const std::uint32_t w, const std::uint32_t h) {
    for (std::uint32_t row = 0; row < h; ++row)
        std::copy_n(from.bgra.begin() + (fy + row) * from.row_stride + fx * 4U, w * 4U,
                    to.bgra.begin() + (ty + row) * to.row_stride + tx * 4U);
}

// A 640 x 480 picture whose region (100, 60, 400 x 300) scrolled by (dx, dy)
// (content moving that way); what it exposes is new.
struct Scrolled {
    RawFrame before;
    RawFrame after;
};
inline Scrolled scrolled(const std::int32_t dx, const std::int32_t dy) {
    auto before = noise_frame(640, 480, 3);
    auto after = before;
    const auto fresh = noise_frame(400, 300, 77);
    paste(fresh, 0, 0, after, 100, 60, 400, 300);
    const auto sx = static_cast<std::uint32_t>(dx < 0 ? -dx : 0), dxp = static_cast<std::uint32_t>(dx > 0 ? dx : 0);
    const auto sy = static_cast<std::uint32_t>(dy < 0 ? -dy : 0), dyp = static_cast<std::uint32_t>(dy > 0 ? dy : 0);
    const auto w = 400U - sx - dxp, h = 300U - sy - dyp;
    paste(before, 100 + sx, 60 + sy, after, 100 + dxp, 60 + dyp, w, h);
    return {std::move(before), std::move(after)};
}

inline std::uint64_t area(const VisualSurfaceCopy& copy) {
    return static_cast<std::uint64_t>(copy.width) * copy.height;
}

inline void finds_a_vertical_scroll() {
    const auto [before, after] = scrolled(0, -6);
    const auto copy = find_move(before.bgra, after, {});
    RWN_CHECK(copy.has_value());
    RWN_CHECK(copy->src_x == copy->dst_x && copy->src_y == copy->dst_y + 6U);
    RWN_CHECK(area(*copy) >= 400U * 294U * 9U / 10U);
    validate_visual_surface_copy(*copy, 640, 480);
}

inline void finds_a_horizontal_scroll() {
    const auto [before, after] = scrolled(-3, 0);
    const auto copy = find_move(before.bgra, after, {});
    RWN_CHECK(copy.has_value());
    RWN_CHECK(copy->src_y == copy->dst_y && copy->src_x == copy->dst_x + 3U);
    RWN_CHECK(area(*copy) >= 397U * 300U * 9U / 10U);
}

// A window over a photo, dragged by (5, 2): what it uncovers is the photo.
struct Dragged {
    RawFrame before;
    RawFrame after;
};
inline Dragged dragged(const std::uint32_t dx, const std::uint32_t dy) {
    const auto photo = noise_frame(640, 480, 5);
    const auto window = noise_frame(300, 200, 9);
    auto before = photo;
    paste(window, 0, 0, before, 100, 100, 300, 200);
    auto after = photo;
    paste(window, 0, 0, after, 100 + dx, 100 + dy, 300, 200);
    return {std::move(before), std::move(after)};
}

inline void finds_a_drag_from_the_hint() {
    const auto [before, after] = dragged(5, 2);
    const std::array hint{MoveHint{5, 2}};
    const auto copy = find_move(before.bgra, after, hint);
    RWN_CHECK(copy.has_value());
    RWN_CHECK(copy->dst_x == copy->src_x + 5U && copy->dst_y == copy->src_y + 2U);
    RWN_CHECK(area(*copy) >= 300U * 200U * 9U / 10U);
    const std::array wrong{MoveHint{9, 9}};
    RWN_CHECK(!find_move(before.bgra, after, wrong));
}

inline void finds_a_drag_from_its_rows() {
    const auto [before, after] = dragged(0, 4);
    const auto copy = find_move(before.bgra, after, {});
    RWN_CHECK(copy.has_value());
    RWN_CHECK(copy->dst_x == copy->src_x && copy->dst_y == copy->src_y + 4U);
}

inline void no_move_for_a_new_picture() {
    const auto before = noise_frame(640, 480, 3);
    const auto after = noise_frame(640, 480, 4);
    RWN_CHECK(!find_move(before.bgra, after, {}));
}

inline void no_move_when_nothing_changed() {
    const auto frame = noise_frame(640, 480, 3);
    RWN_CHECK(!find_move(frame.bgra, frame, {}));
    const std::array hint{MoveHint{5, 2}};
    RWN_CHECK(!find_move(frame.bgra, frame, hint));
}

inline void a_wrong_hint_is_never_taken() {
    const auto [before, after] = scrolled(0, -6);
    const std::array hint{MoveHint{7, 7}};
    const auto copy = find_move(before.bgra, after, hint);
    RWN_CHECK(copy.has_value() && copy->src_x == copy->dst_x && copy->src_y == copy->dst_y + 6U);
}

}  // namespace move_finder_tests
