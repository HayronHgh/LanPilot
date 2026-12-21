#include "rwn/desktop/move_finder.hpp"

#include <algorithm>
#include <cstring>
#include <map>
#include <stdexcept>
#include <unordered_map>
#include <vector>

namespace rwn::desktop {
namespace {

constexpr std::uint32_t block = 64;
// Rows (columns) are hashed in segments this long: a segment that holds
// only moved content matches even when the row also holds still borders.
constexpr std::uint32_t segment = 32;
constexpr std::uint32_t cell = 8;
// A hash seen more often than this (a blank row) does not vote.
constexpr std::size_t common_hash = 4;

[[nodiscard]] std::uint64_t mix(std::uint64_t hash, const std::uint64_t word) noexcept {
    hash = (hash ^ word) * 0x9E3779B97F4A7C15ULL;
    return hash ^ (hash >> 29U);
}

[[nodiscard]] std::uint64_t hash_run(const std::byte* bytes, const std::size_t size) noexcept {
    std::uint64_t hash = 0xCBF29CE484222325ULL ^ size;
    std::size_t i = 0;
    for (; i + 8U <= size; i += 8U) {
        std::uint64_t word;
        std::memcpy(&word, bytes + i, 8U);
        hash = mix(hash, word);
    }
    if (i < size) {
        std::uint64_t word{};
        std::memcpy(&word, bytes + i, size - i);
        hash = mix(hash, word);
    }
    return hash;
}

struct Box {
    std::uint32_t x0{}, y0{}, x1{}, y1{};
    [[nodiscard]] std::uint32_t width() const noexcept { return x1 - x0; }
    [[nodiscard]] std::uint32_t height() const noexcept { return y1 - y0; }
};

struct View {
    const std::byte* mirror;
    std::size_t mirror_stride;
    const RawFrame& latest;
    [[nodiscard]] const std::byte* old_at(const std::uint32_t x, const std::uint32_t y) const noexcept {
        return mirror + y * mirror_stride + static_cast<std::size_t>(x) * 4U;
    }
    [[nodiscard]] const std::byte* new_at(const std::uint32_t x, const std::uint32_t y) const noexcept {
        return latest.bgra.data() + static_cast<std::size_t>(y) * latest.row_stride + static_cast<std::size_t>(x) * 4U;
    }
};

// The 64 px blocks that differ, as one box; nullopt when none does.
[[nodiscard]] std::optional<Box> changed_box(const View& view) {
    const auto& frame = view.latest;
    std::optional<Box> box;
    for (std::uint32_t by = 0; by < frame.height; by += block)
        for (std::uint32_t bx = 0; bx < frame.width; bx += block) {
            const auto w = std::min(block, frame.width - bx), h = std::min(block, frame.height - by);
            bool differs = false;
            for (std::uint32_t y = by; y < by + h && !differs; ++y)
                differs = std::memcmp(view.old_at(bx, y), view.new_at(bx, y), static_cast<std::size_t>(w) * 4U) != 0;
            if (!differs) continue;
            if (!box) box = Box{bx, by, bx + w, by + h};
            box->x0 = std::min(box->x0, bx);
            box->y0 = std::min(box->y0, by);
            box->x1 = std::max(box->x1, bx + w);
            box->y1 = std::max(box->y1, by + h);
        }
    return box;
}

// The shift with the most votes, if it has 25% of `span`.
[[nodiscard]] std::optional<std::int32_t> winner(const std::map<std::int32_t, std::uint32_t>& votes,
                                                 const std::uint32_t span) {
    std::optional<std::int32_t> best;
    std::uint32_t most{};
    for (const auto& [shift, count] : votes)
        if (count > most) {
            most = count;
            best = shift;
        }
    if (!best || most * 4U < span) return std::nullopt;
    return best;
}

// Rows of each segment vote for a vertical shift.
[[nodiscard]] std::optional<std::int32_t> vote_rows(const View& view, const Box& box) {
    std::map<std::int32_t, std::uint32_t> votes;
    for (std::uint32_t sx = box.x0; sx < box.x1; sx += segment) {
        const auto bytes = static_cast<std::size_t>(std::min(segment, box.x1 - sx)) * 4U;
        std::unordered_map<std::uint64_t, std::vector<std::uint32_t>> rows;
        for (std::uint32_t y = box.y0; y < box.y1; ++y) rows[hash_run(view.old_at(sx, y), bytes)].push_back(y);
        for (std::uint32_t y = box.y0; y < box.y1; ++y) {
            const auto found = rows.find(hash_run(view.new_at(sx, y), bytes));
            if (found == rows.end() || found->second.size() > common_hash) continue;
            for (const auto from : found->second)
                if (from != y) ++votes[static_cast<std::int32_t>(y) - static_cast<std::int32_t>(from)];
        }
    }
    return winner(votes, box.height());
}

// Columns of each segment vote for a horizontal shift.
[[nodiscard]] std::optional<std::int32_t> vote_columns(const View& view, const Box& box) {
    std::map<std::int32_t, std::uint32_t> votes;
    const auto width = box.width();
    std::vector<std::uint64_t> old_hash(width), new_hash(width);
    for (std::uint32_t sy = box.y0; sy < box.y1; sy += segment) {
        const auto end = std::min(box.y1, sy + segment);
        std::ranges::fill(old_hash, 0xCBF29CE484222325ULL);
        std::ranges::fill(new_hash, 0xCBF29CE484222325ULL);
        for (std::uint32_t y = sy; y < end; ++y) {
            const auto* a = view.old_at(box.x0, y);
            const auto* b = view.new_at(box.x0, y);
            for (std::uint32_t x = 0; x < width; ++x) {
                std::uint32_t pa, pb;
                std::memcpy(&pa, a + x * 4U, 4U);
                std::memcpy(&pb, b + x * 4U, 4U);
                old_hash[x] = mix(old_hash[x], pa);
                new_hash[x] = mix(new_hash[x], pb);
            }
        }
        std::unordered_map<std::uint64_t, std::vector<std::uint32_t>> columns;
        for (std::uint32_t x = 0; x < width; ++x) columns[old_hash[x]].push_back(x);
        for (std::uint32_t x = 0; x < width; ++x) {
            const auto found = columns.find(new_hash[x]);
            if (found == columns.end() || found->second.size() > common_hash) continue;
            for (const auto from : found->second)
                if (from != x) ++votes[static_cast<std::int32_t>(x) - static_cast<std::int32_t>(from)];
        }
    }
    return winner(votes, width);
}

struct Match {
    std::uint32_t x{}, y{}, width{}, height{};
    [[nodiscard]] std::uint64_t area() const noexcept { return static_cast<std::uint64_t>(width) * height; }
};

// The largest rectangle of `box` (8 px cells) where new = mirror moved by
// (dx, dy), by the histogram method.
[[nodiscard]] Match verify(const View& view, const Box& box, const MoveHint move) {
    const auto& frame = view.latest;
    const auto cells = (box.width() + cell - 1U) / cell;
    std::vector<std::uint32_t> heights(cells);
    std::vector<std::uint32_t> stack;
    Match best;
    const auto cell_x = [&](const std::uint32_t c) { return box.x0 + c * cell; };
    const auto cell_end = [&](const std::uint32_t c) { return std::min(box.x1, cell_x(c) + cell); };
    for (std::uint32_t y = box.y0; y < box.y1; ++y) {
        const auto from_y = static_cast<std::int64_t>(y) - move.dy;
        for (std::uint32_t c = 0; c < cells; ++c) {
            const auto x = cell_x(c);
            const auto w = cell_end(c) - x;
            const auto from_x = static_cast<std::int64_t>(x) - move.dx;
            const bool inside = from_y >= 0 && from_y < frame.height && from_x >= 0 && from_x + w <= frame.width;
            const bool same = inside && std::memcmp(view.new_at(x, y),
                                                    view.old_at(static_cast<std::uint32_t>(from_x),
                                                                static_cast<std::uint32_t>(from_y)),
                                                    static_cast<std::size_t>(w) * 4U) == 0;
            heights[c] = same ? heights[c] + 1U : 0U;
        }
        stack.clear();
        for (std::uint32_t c = 0; c <= cells; ++c) {
            const auto h = c < cells ? heights[c] : 0U;
            while (!stack.empty() && heights[stack.back()] >= h) {
                const auto top = stack.back();
                stack.pop_back();
                const auto first = stack.empty() ? 0U : stack.back() + 1U;
                const Match match{cell_x(first), y + 1U - heights[top], cell_end(c - 1U) - cell_x(first),
                                  heights[top]};
                if (heights[top] > 0 && match.area() > best.area()) best = match;
            }
            if (c < cells) stack.push_back(c);
        }
    }
    return best;
}

}  // namespace

std::optional<VisualSurfaceCopy> find_move(const std::span<const std::byte> mirror, const RawFrame& latest,
                                           const std::span<const MoveHint> hints) {
    if (latest.width == 0 || latest.height == 0 || latest.row_stride < latest.width * 4U ||
        latest.bgra.size() < static_cast<std::size_t>(latest.row_stride) * latest.height ||
        mirror.size() != static_cast<std::size_t>(latest.width) * latest.height * 4U)
        throw std::invalid_argument("move search on mismatched pictures");
    const View view{mirror.data(), static_cast<std::size_t>(latest.width) * 4U, latest};
    const auto box = changed_box(view);
    if (!box) return std::nullopt;
    std::vector<MoveHint> guesses(hints.begin(), hints.end());
    if (const auto dy = vote_rows(view, *box)) guesses.push_back({0, *dy});
    if (const auto dx = vote_columns(view, *box)) guesses.push_back({*dx, 0});
    Match best;
    MoveHint chosen;
    std::vector<MoveHint> tried;
    for (const auto guess : guesses) {
        if ((guess.dx == 0 && guess.dy == 0) || std::ranges::find(tried, guess) != tried.end()) continue;
        tried.push_back(guess);
        const auto match = verify(view, *box, guess);
        if (match.area() > best.area()) {
            best = match;
            chosen = guess;
        }
    }
    const auto box_area = static_cast<std::uint64_t>(box->width()) * box->height();
    if (best.area() == 0 || best.area() * 4U < box_area) return std::nullopt;
    return VisualSurfaceCopy{
        .src_x = static_cast<std::uint32_t>(static_cast<std::int64_t>(best.x) - chosen.dx),
        .src_y = static_cast<std::uint32_t>(static_cast<std::int64_t>(best.y) - chosen.dy),
        .dst_x = best.x,
        .dst_y = best.y,
        .width = best.width,
        .height = best.height,
    };
}

}  // namespace rwn::desktop
