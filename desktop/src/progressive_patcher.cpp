#include "rwn/desktop/progressive_patcher.hpp"

#include "rwn/desktop/lz4_block.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <tuple>
#include <utility>

namespace rwn::desktop {
namespace {

[[nodiscard]] bool block_equal(const std::byte* a, const std::size_t a_stride, const std::byte* b,
                               const std::size_t b_stride, const DirtyTileRect& rect) {
    const auto row = static_cast<std::size_t>(rect.width) * 4U;
    for (std::uint32_t y = 0; y < rect.height; ++y) {
        const auto offset_a = (rect.y + y) * a_stride + rect.x * 4U;
        const auto offset_b = (rect.y + y) * b_stride + rect.x * 4U;
        if (std::memcmp(a + offset_a, b + offset_b, row) != 0) return false;
    }
    return true;
}

[[nodiscard]] std::vector<std::byte> packed_block(const RawFrame& frame, const DirtyTileRect& rect) {
    const auto row = static_cast<std::size_t>(rect.width) * 4U;
    std::vector<std::byte> pixels(row * rect.height);
    for (std::uint32_t y = 0; y < rect.height; ++y)
        std::memcpy(pixels.data() + y * row,
                    frame.bgra.data() + static_cast<std::size_t>(rect.y + y) * frame.row_stride + rect.x * 4U, row);
    return pixels;
}

void validate(const RawFrame& frame) {
    if (frame.width == 0 || frame.height == 0 || frame.row_stride < frame.width * 4U ||
        frame.bgra.size() < static_cast<std::size_t>(frame.row_stride) * frame.height)
        throw std::invalid_argument("invalid frame for the progressive patcher");
}

}  // namespace

void ProgressivePatcher::plan(std::shared_ptr<const RawFrame> latest, const std::uint64_t frame_id) {
    if (!latest) throw std::invalid_argument("progressive plan without a frame");
    validate(*latest);
    const auto& frame = *latest;
    const auto mirror_stride = static_cast<std::size_t>(frame.width) * 4U;
    if (!has_mirror_ || frame.width != width_ || frame.height != height_) {
        width_ = frame.width;
        height_ = frame.height;
        mirror_.assign(mirror_stride * frame.height, std::byte{0});
        blocks_.clear();
        for (std::uint32_t y = 0; y < height_; y += block_size)
            for (std::uint32_t x = 0; x < width_; x += block_size)
                blocks_.push_back({.rect = {x, y, std::min(block_size, width_ - x), std::min(block_size, height_ - y)}});
        planned_.reset();
        has_mirror_ = true;
    }
    const auto previous = std::exchange(planned_, std::move(latest));
    planned_frame_id_ = frame_id;
    order_.clear();
    next_ = 0;
    for (std::size_t index = 0; index < blocks_.size(); ++index) {
        auto& block = blocks_[index];
        const bool changed = !previous || !block_equal(previous->bgra.data(), previous->row_stride,
                                                       frame.bgra.data(), frame.row_stride, block.rect);
        const bool was_pending = block.differs;
        block.differs = !block.known ||
                        !block_equal(mirror_.data(), mirror_stride, frame.bgra.data(), frame.row_stride, block.rect);
        block.urgent = previous && changed;
        if (!block.differs) {
            block.lz4.clear();
            continue;
        }
        // The previous plan's LZ4 still holds when the block did not change.
        if (changed || !was_pending || block.lz4.empty()) block.lz4 = lz4_compress_block(packed_block(frame, block.rect));
        order_.push_back(index);
    }
    std::ranges::sort(order_, [&](const std::size_t a, const std::size_t b) {
        const auto& left = blocks_[a];
        const auto& right = blocks_[b];
        return std::tuple{!left.urgent, left.lz4.size(), left.rect.y, left.rect.x} <
               std::tuple{!right.urgent, right.lz4.size(), right.rect.y, right.rect.x};
    });
}

HybridRectDecision ProgressivePatcher::judge(const RawFrame& latest, const std::uint32_t maximum_dirty_ratio_ppm,
                                             const std::uint32_t maximum_rectangles,
                                             const std::size_t maximum_bytes) const {
    if (!planned_) return HybridRectDecision::ratio_exceeded;
    validate(latest);
    HybridRectCandidate result;
    const auto merged = judge_tiles(*planned_, latest, maximum_dirty_ratio_ppm, maximum_rectangles,
                                    std::numeric_limits<std::size_t>::max(), result);
    if (result.decision != HybridRectDecision::selected) return result.decision;
    std::size_t bytes{};
    for (const auto& block : blocks_) {
        const auto touched = std::ranges::any_of(merged, [&](const DirtyTileRect& rect) {
            return rect.x < block.rect.x + block.rect.width && block.rect.x < rect.x + rect.width &&
                   rect.y < block.rect.y + block.rect.height && block.rect.y < rect.y + rect.height;
        });
        if (!touched) continue;
        bytes += lz4_compress_block(packed_block(latest, block.rect)).size();
        if (bytes > maximum_bytes) return HybridRectDecision::byte_limit_exceeded;
    }
    return HybridRectDecision::selected;
}

std::vector<DirtyTileRect> ProgressivePatcher::take_restores() {
    std::vector<DirtyTileRect> runs;
    for (auto& block : blocks_) {
        if (block.differs || block.shown || !block.known) continue;
        block.shown = true;
        if (!runs.empty() && runs.back().y == block.rect.y && runs.back().height == block.rect.height &&
            runs.back().x + runs.back().width == block.rect.x) {
            runs.back().width += block.rect.width;
        } else {
            runs.push_back(block.rect);
        }
    }
    return runs;
}

std::optional<VisualLz4Rect> ProgressivePatcher::take_patch() {
    while (next_ < order_.size()) {
        auto& block = blocks_[order_[next_++]];
        if (!block.differs) continue;
        const auto& frame = *planned_;
        const auto mirror_stride = static_cast<std::size_t>(width_) * 4U;
        for (std::uint32_t y = 0; y < block.rect.height; ++y)
            std::memcpy(mirror_.data() + (block.rect.y + y) * mirror_stride + block.rect.x * 4U,
                        frame.bgra.data() + static_cast<std::size_t>(block.rect.y + y) * frame.row_stride +
                            block.rect.x * 4U,
                        static_cast<std::size_t>(block.rect.width) * 4U);
        block.known = block.shown = true;
        block.differs = block.urgent = false;
        return VisualLz4Rect{.surface_width = width_, .surface_height = height_, .x = block.rect.x,
                             .y = block.rect.y, .width = block.rect.width, .height = block.rect.height,
                             .lz4 = std::exchange(block.lz4, {})};
    }
    return std::nullopt;
}

void ProgressivePatcher::video_shown() noexcept {
    for (auto& block : blocks_) block.shown = false;
}

bool ProgressivePatcher::complete() const noexcept {
    return has_mirror_ && planned_ &&
           std::ranges::all_of(blocks_, [](const Block& block) { return !block.differs && block.shown; });
}

core::Sha256Digest ProgressivePatcher::mirror_digest() const { return core::sha256(mirror_); }

void ProgressivePatcher::invalidate() noexcept {
    has_mirror_ = false;
    blocks_.clear();
    mirror_.clear();
    planned_.reset();
    planned_frame_id_ = 0;
    order_.clear();
    next_ = 0;
}

}  // namespace rwn::desktop
