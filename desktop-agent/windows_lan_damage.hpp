#pragma once

#include "rwn/desktop/desktop.hpp"

#include <algorithm>
#include <cstring>
#include <optional>
#include <utility>

namespace rwn::preview {

struct WindowsDirtyRegion {
    std::uint32_t left, top, right, bottom;
    [[nodiscard]] bool empty() const { return left == right || top == bottom; }
    [[nodiscard]] std::size_t payload_bytes() const {
        return desktop::visual_raw_rect_payload_header_bytes +
            static_cast<std::size_t>(right - left) * (bottom - top) * 4U;
    }
};

inline WindowsDirtyRegion windows_dirty_bounds(const desktop::RawFrame& base,
                                               const desktop::RawFrame& source) {
    WindowsDirtyRegion region{source.width, source.height, 0, source.height};
    for (std::uint32_t y = 0; y < source.height; ++y) {
        const auto offset = static_cast<std::size_t>(y) * source.row_stride;
        const auto* previous = base.bgra.data() + offset;
        const auto* current = source.bgra.data() + offset;
        if (std::memcmp(previous, current, source.row_stride) == 0) continue;
        region.top = std::min(region.top, y);
        region.bottom = y + 1;
        std::uint32_t left = 0;
        while (std::memcmp(previous + 4U * left, current + 4U * left, 4) == 0) ++left;
        std::uint32_t right = source.width;
        while (std::memcmp(previous + 4U * (right - 1), current + 4U * (right - 1), 4) == 0) --right;
        region.left = std::min(region.left, left);
        region.right = std::max(region.right, right);
    }
    return region;
}

inline std::vector<WindowsDirtyRegion> windows_dirty_tile_runs(
    const desktop::RawFrame& base, const desktop::RawFrame& source,
    const WindowsDirtyRegion bounds, const std::size_t budget) {
    constexpr std::uint32_t tile = 64;
    std::vector<WindowsDirtyRegion> runs;
    std::size_t bytes{};
    for (auto y = bounds.top; y < bounds.bottom; y += tile) {
        const auto bottom = std::min(bounds.bottom, y + tile);
        std::optional<WindowsDirtyRegion> run;
        for (auto x = bounds.left; x < bounds.right; x += tile) {
            const auto right = std::min(bounds.right, x + tile);
            bool changed = false;
            for (auto row = y; row < bottom && !changed; ++row) {
                const auto offset = static_cast<std::size_t>(row) * source.row_stride + x * 4U;
                changed = std::memcmp(base.bgra.data() + offset, source.bgra.data() + offset,
                                      (right - x) * 4U) != 0;
            }
            if (changed) {
                if (run) run->right = right;
                else run = WindowsDirtyRegion{x, y, right, bottom};
            }
            if (run && (!changed || right == bounds.right)) {
                if (runs.size() == desktop::maximum_raw_rect_transaction_count ||
                    run->payload_bytes() > budget - bytes) return {};
                bytes += run->payload_bytes();
                runs.push_back(*run);
                run.reset();
            }
        }
    }
    return runs;
}

// The capture backend supplies packed BGRA8 of equal dimensions. An empty
// transaction means the pixels are unchanged. No value means send a snapshot.
inline std::optional<std::vector<desktop::VisualRawRect>> pack_windows_lan_damage(
    const desktop::RawFrame& base, const desktop::RawFrame& source,
    const std::uint64_t base_frame_id) {
    using namespace desktop;
    const auto bounds = windows_dirty_bounds(base, source);
    if (bounds.empty()) return std::vector<VisualRawRect>{};
    const auto single_bytes = bounds.payload_bytes();
    std::vector<WindowsDirtyRegion> regions;
    if (single_bytes > default_raw_rect_selector_bytes) {
        // Spend extra comparison work only when a split can save meaningful
        // wire bytes. Keep the existing single update for dense changes.
        regions = windows_dirty_tile_runs(base, source, bounds,
            std::min(single_bytes - 1U, maximum_raw_rect_protocol_bytes));
    }
    if (regions.empty()) {
        if (single_bytes > maximum_raw_rect_protocol_bytes) return std::nullopt;
        regions.push_back(bounds);
    }
    std::vector<VisualRawRect> rectangles;
    rectangles.reserve(regions.size());
    for (const auto region : regions) {
        const auto width = region.right - region.left;
        const auto height = region.bottom - region.top;
        const auto stride = width * 4U;
        VisualRawRect rectangle{
            .base_frame_id = base_frame_id,
            .surface_width = source.width, .surface_height = source.height,
            .x = region.left, .y = region.top, .width = width, .height = height,
            .row_stride = stride,
            .bgra = std::vector<std::byte>(static_cast<std::size_t>(stride) * height),
        };
        for (std::uint32_t y = 0; y < height; ++y) {
            const auto offset = static_cast<std::size_t>(region.top + y) *
                source.row_stride + region.left * 4U;
            std::memcpy(rectangle.bgra.data() + static_cast<std::size_t>(y) * stride,
                        source.bgra.data() + offset, stride);
        }
        rectangles.push_back(std::move(rectangle));
    }
    return rectangles;
}

} // namespace rwn::preview
