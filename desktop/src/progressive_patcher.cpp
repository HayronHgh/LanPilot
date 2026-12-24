#include "rwn/desktop/progressive_patcher.hpp"

#include "rwn/desktop/coding_cost.hpp"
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

// The smallest rectangle of `rect` holding every pixel where the mirror and
// `frame` differ (some do).
[[nodiscard]] DirtyTileRect changed_pixels(const std::byte* mirror, const std::size_t mirror_stride,
                                           const RawFrame& frame, const DirtyTileRect& rect) {
    std::uint32_t top = rect.height, bottom = 0, left = rect.width, right = 0;
    for (std::uint32_t y = 0; y < rect.height; ++y) {
        const auto* a = mirror + (rect.y + y) * mirror_stride + rect.x * 4U;
        const auto* b = frame.bgra.data() + static_cast<std::size_t>(rect.y + y) * frame.row_stride + rect.x * 4U;
        if (std::memcmp(a, b, static_cast<std::size_t>(rect.width) * 4U) == 0) continue;
        top = std::min(top, y);
        bottom = y + 1U;
        std::uint32_t first = 0;
        while (first < rect.width && std::memcmp(a + first * 4U, b + first * 4U, 4U) == 0) ++first;
        std::uint32_t last = rect.width;
        while (last > first && std::memcmp(a + (last - 1U) * 4U, b + (last - 1U) * 4U, 4U) == 0) --last;
        left = std::min(left, first);
        right = std::max(right, last);
    }
    if (bottom == 0) return rect;
    return {rect.x + left, rect.y + top, right - left, bottom - top};
}

// A batch holds blocks of about this many bytes at most.
constexpr std::size_t batch_bytes = 16U * 1024U;

// The estimate counts what a pixel tells; packed pages of text take about half
// as much again, photographs about twice as much.
[[nodiscard]] std::size_t coded_cost(const RawFrame& frame, const DirtyTileRect& rect) {
    const std::size_t estimate = estimate_coding_cost(frame, rect);
    return estimate > expensive_block_cost ? estimate * 2U : estimate + estimate / 2U;
}
constexpr std::size_t expensive_coded_cost = expensive_block_cost + expensive_block_cost / 2U;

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
    // What the Viewer shows: video since the last plan, else that plan.
    auto previous = std::exchange(planned_, std::move(latest));
    if (auto video = std::exchange(video_, {}); video && video->width == width_ && video->height == height_) {
        previous = std::move(video);
        // Blocks of a new mirror: covered by it as well.
        for (auto& block : blocks_)
            if (!block.shown) block.stale = false;
    }
    planned_frame_id_ = frame_id;
    order_.clear();
    next_ = 0;
    for (std::size_t index = 0; index < blocks_.size(); ++index) {
        auto& block = blocks_[index];
        const bool changed = !previous || !block_equal(previous->bgra.data(), previous->row_stride,
                                                       frame.bgra.data(), frame.row_stride, block.rect);
        const bool was_pending = block.differs;
        block.missed = takes_turns_ && was_pending && block.stale ? block.missed + 1U : 0U;
        block.differs = !block.known ||
                        !block_equal(mirror_.data(), mirror_stride, frame.bgra.data(), frame.row_stride, block.rect);
        block.urgent = previous && changed;
        if (changed) block.stale = true;
        if (!block.differs) {
            if (block.shown) block.stale = false;
            block.lz4.clear();
            block.ready = false;
            block.deferred = block.coarse_sent = false;
            continue;
        }
        // The previous plan's patch still holds when the block did not change
        // (and no copy changed the mirror under it).
        if (changed || !was_pending || !block.ready) refresh(block, frame);
        if (changed) block.coarse_sent = false;
        order_.push_back(index);
    }
    const auto later = [](const Block& block) { return !block.urgent && block.missed == 0U; };
    const auto rank = [](const Block& block) { return block.cost >> std::min(block.missed, 31U); };
    std::ranges::sort(order_, [&](const std::size_t a, const std::size_t b) {
        const auto& left = blocks_[a];
        const auto& right = blocks_[b];
        return std::tuple{later(left), !left.stale, rank(left), left.rect.y, left.rect.x} <
               std::tuple{later(right), !right.stale, rank(right), right.rect.y, right.rect.x};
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
        bytes += coded_ ? coded_cost(latest, block.rect) : lz4_compress_block(packed_block(latest, block.rect)).size();
        if (bytes > maximum_bytes) return HybridRectDecision::byte_limit_exceeded;
    }
    return HybridRectDecision::selected;
}

std::vector<DirtyTileRect> ProgressivePatcher::take_restores() {
    std::vector<DirtyTileRect> runs;
    for (auto& block : blocks_) {
        if (block.differs || block.shown || !block.known) continue;
        block.shown = true;
        block.stale = false;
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
        if (!block.differs || block.deferred) continue;
        const auto& frame = *planned_;
        if (!block.ready || (!block.shown && !(block.patch == block.rect))) refresh(block, frame);
        if (block.lz4.empty()) block.lz4 = lz4_compress_block(packed_block(frame, block.patch));
        take(block, frame);
        const auto& patch = block.patch;
        return VisualLz4Rect{.surface_width = width_, .surface_height = height_, .x = patch.x, .y = patch.y,
                             .width = patch.width, .height = patch.height, .lz4 = std::exchange(block.lz4, {})};
    }
    return std::nullopt;
}

void ProgressivePatcher::take(Block& block, const RawFrame& frame) {
    const auto mirror_stride = static_cast<std::size_t>(width_) * 4U;
    // Only the patch: the Viewer writes nothing else.
    const auto& patch = block.patch;
    for (std::uint32_t y = 0; y < patch.height; ++y)
        std::memcpy(mirror_.data() + (patch.y + y) * mirror_stride + patch.x * 4U,
                    frame.bgra.data() + static_cast<std::size_t>(patch.y + y) * frame.row_stride + patch.x * 4U,
                    static_cast<std::size_t>(patch.width) * 4U);
    block.known = block.shown = true;
    block.stale = block.differs = block.urgent = block.coarse_sent = block.ready = false;
}

std::optional<VisualPixelBatch> ProgressivePatcher::take_batch() {
    std::vector<DirtyTileRect> rects;
    std::vector<std::byte> bgra;
    std::size_t bytes{};
    bool urgent{}, stale{};
    while (next_ < order_.size() && rects.size() < visual_pixel_batch_maximum_rects) {
        auto& block = blocks_[order_[next_]];
        if (!block.differs || block.deferred) {
            ++next_;
            continue;
        }
        const auto& frame = *planned_;
        if (!block.ready || (!block.shown && !(block.patch == block.rect))) refresh(block, frame);
        if (!rects.empty() && (block.urgent != urgent || block.stale != stale || bytes + block.cost > batch_bytes))
            break;
        urgent = block.urgent;
        stale = block.stale;
        bytes += block.cost;
        const auto pixels = packed_block(frame, block.patch);
        bgra.insert(bgra.end(), pixels.begin(), pixels.end());
        rects.push_back(block.patch);
        take(block, frame);
        ++next_;
    }
    if (rects.empty()) return std::nullopt;
    return make_visual_pixel_batch(width_, height_, std::move(rects), bgra);
}

ProgressivePatcher::ChangeCost ProgressivePatcher::change_cost(const RawFrame& latest) const {
    validate(latest);
    const bool comparable = planned_ && planned_->width == latest.width && planned_->height == latest.height;
    ChangeCost change;
    for (std::uint32_t y = 0; y < latest.height; y += block_size)
        for (std::uint32_t x = 0; x < latest.width; x += block_size) {
            const DirtyTileRect rect{x, y, std::min(block_size, latest.width - x), std::min(block_size, latest.height - y)};
            if (comparable && block_equal(planned_->bgra.data(), planned_->row_stride, latest.bgra.data(),
                                          latest.row_stride, rect))
                continue;
            const auto cost = coded_cost(latest, rect);
            change.bytes += cost;
            if (cost > expensive_coded_cost) change.expensive += cost;
        }
    return change;
}

void ProgressivePatcher::video_shown(std::shared_ptr<const RawFrame> frame) noexcept {
    // A patch worked out against the last plan holds no more: the next plan
    // counts changes from the video's picture. Nor does what was shown as a
    // 1/4 picture: nothing of it is on the screen now, and without video it
    // would wait for quiet that may never come.
    for (auto& block : blocks_) {
        block.shown = block.ready = false;
        block.deferred = block.coarse_sent = false;
        block.stale = !frame;
    }
    video_ = std::move(frame);
}

bool ProgressivePatcher::picture_whole() const noexcept {
    return has_mirror_ && std::ranges::none_of(blocks_, [](const Block& block) { return block.stale; });
}

bool ProgressivePatcher::complete() const noexcept {
    return has_mirror_ && planned_ &&
           std::ranges::all_of(blocks_, [](const Block& block) { return !block.differs && block.shown; });
}

core::Sha256Digest ProgressivePatcher::mirror_digest() const { return core::sha256(mirror_); }


void ProgressivePatcher::refresh(Block& block, const RawFrame& frame) const {
    const auto mirror_stride = static_cast<std::size_t>(width_) * 4U;
    // A block not shown exactly (video over it) is patched whole: the Viewer
    // shows only what it writes.
    block.patch = block.known && block.shown ? changed_pixels(mirror_.data(), mirror_stride, frame, block.rect)
                                             : block.rect;
    if (coded_) {
        block.lz4.clear();
        block.cost = coded_cost(frame, block.patch);
    } else {
        block.lz4 = lz4_compress_block(packed_block(frame, block.patch));
        block.cost = block.lz4.size();
    }
    block.ready = true;
}

bool ProgressivePatcher::mirror_known() const noexcept {
    return has_mirror_ && std::ranges::all_of(blocks_, [](const Block& block) { return block.known; });
}

void ProgressivePatcher::apply_copy(const VisualSurfaceCopy& copy) {
    if (!has_mirror_) throw std::logic_error("a copy without a mirror");
    validate_visual_surface_copy(copy, width_, height_);
    const auto stride = static_cast<std::size_t>(width_) * 4U;
    const auto row = static_cast<std::size_t>(copy.width) * 4U;
    // Rows in the order that never reads a row already written; memmove for
    // the overlap within a row.
    const auto move_row = [&](const std::uint32_t y) {
        std::memmove(mirror_.data() + (copy.dst_y + y) * stride + copy.dst_x * 4U,
                     mirror_.data() + (copy.src_y + y) * stride + copy.src_x * 4U, row);
    };
    if (copy.dst_y > copy.src_y) {
        for (std::uint32_t y = copy.height; y-- > 0;) move_row(y);
    } else {
        for (std::uint32_t y = 0; y < copy.height; ++y) move_row(y);
    }
    const auto overlaps = [](const DirtyTileRect& a, const std::uint32_t x, const std::uint32_t y,
                             const std::uint32_t w, const std::uint32_t h) {
        return a.x < x + w && x < a.x + a.width && a.y < y + h && y < a.y + a.height;
    };
    bool source_known = true;
    for (const auto& block : blocks_)
        if (!block.known && overlaps(block.rect, copy.src_x, copy.src_y, copy.width, copy.height)) source_known = false;
    // Deferred blocks: the Viewer's exact pixels there are stale, so are the
    // ones copied from them; the blocks they land in wait for quiet too.
    std::vector<DirtyTileRect> stale;
    for (const auto& block : blocks_)
        if (block.deferred && block.differs && overlaps(block.rect, copy.src_x, copy.src_y, copy.width, copy.height))
            stale.push_back(block.rect);
    // Whether the pixels copied into `rect` came from a stale block.
    const auto from_stale = [&](const DirtyTileRect& rect) {
        const auto x0 = std::max(rect.x, copy.dst_x), y0 = std::max(rect.y, copy.dst_y);
        const auto x1 = std::min(rect.x + rect.width, copy.dst_x + copy.width);
        const auto y1 = std::min(rect.y + rect.height, copy.dst_y + copy.height);
        const auto sx = x0 - copy.dst_x + copy.src_x, sy = y0 - copy.dst_y + copy.src_y;
        return std::ranges::any_of(stale, [&](const DirtyTileRect& s) { return overlaps(s, sx, sy, x1 - x0, y1 - y0); });
    };
    for (auto& block : blocks_) {
        if (!overlaps(block.rect, copy.dst_x, copy.dst_y, copy.width, copy.height)) continue;
        // Its mirror changed: the patch is worked out again when needed, and a
        // coarse picture under it is gone.
        block.lz4.clear();
        block.ready = block.coarse_sent = false;
        block.stale = true;
        if (!source_known) block.known = false;
        if (!stale.empty() && from_stale(block.rect)) block.deferred = true;
        if (block.rect.x >= copy.dst_x && block.rect.y >= copy.dst_y &&
            block.rect.x + block.rect.width <= copy.dst_x + copy.width &&
            block.rect.y + block.rect.height <= copy.dst_y + copy.height)
            block.shown = true;
    }
}

ProgressivePatcher::Residual ProgressivePatcher::residual() const {
    Residual result;
    for (const auto& block : blocks_) {
        if (!block.differs || !block.urgent) continue;
        // Left by an earlier move, shown coarse: waits for quiet, not this change.
        if (block.deferred) continue;
        result.pixels += static_cast<std::uint64_t>(block.patch.width) * block.patch.height;
        result.bytes += block.cost;
        if (coded_ && block.cost > expensive_coded_cost) result.expensive += block.cost;
    }
    return result;
}

void ProgressivePatcher::defer_urgent() {
    for (auto& block : blocks_)
        if (block.differs && block.urgent) block.deferred = true;
}

std::optional<VisualLz4CoarseRect> ProgressivePatcher::take_coarse() {
    for (const auto index : order_) {
        auto& block = blocks_[index];
        if (!block.differs || !block.deferred || block.coarse_sent) continue;
        const auto& frame = *planned_;
        if (!block.ready) refresh(block, frame);
        // Drawn over the whole patch rectangle, right pixels included: the
        // block is not shown exactly until it is patched whole or restored.
        block.coarse_sent = true;
        block.shown = block.stale = false;
        const auto& patch = block.patch;
        return VisualLz4CoarseRect{
            .surface_width = width_, .surface_height = height_, .x = patch.x, .y = patch.y, .width = patch.width,
            .height = patch.height, .scale = visual_coarse_scale,
            .lz4 = lz4_compress_block(downscale_coarse_block(frame, patch, visual_coarse_scale))};
    }
    return std::nullopt;
}

void ProgressivePatcher::release_deferred() noexcept {
    for (auto& block : blocks_) block.deferred = false;
    next_ = 0;
}

bool ProgressivePatcher::has_deferred() const noexcept {
    return std::ranges::any_of(blocks_, [](const Block& block) { return block.differs && block.deferred; });
}
void ProgressivePatcher::invalidate() noexcept {
    has_mirror_ = false;
    blocks_.clear();
    mirror_.clear();
    planned_.reset();
    video_.reset();
    planned_frame_id_ = 0;
    order_.clear();
    next_ = 0;
}

}  // namespace rwn::desktop
