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


// Grows `match` a pixel column or row at a time while new = mirror moved by
// (dx, dy) there: verify works in 8 px cells, a window is not aligned to them.
[[nodiscard]] Match grow(const View& view, Match match, const MoveHint move) {
    const auto& frame = view.latest;
    const auto source_inside = [&](const std::int64_t x, const std::int64_t y, const std::int64_t w,
                                   const std::int64_t h) {
        return x - move.dx >= 0 && y - move.dy >= 0 && x - move.dx + w <= frame.width &&
               y - move.dy + h <= frame.height;
    };
    const auto column_same = [&](const std::uint32_t x) {
        if (!source_inside(x, match.y, 1, match.height)) return false;
        for (std::uint32_t y = match.y; y < match.y + match.height; ++y)
            if (std::memcmp(view.new_at(x, y),
                            view.old_at(static_cast<std::uint32_t>(x - move.dx), static_cast<std::uint32_t>(y - move.dy)),
                            4U) != 0)
                return false;
        return true;
    };
    const auto row_same = [&](const std::uint32_t y) {
        if (!source_inside(match.x, y, match.width, 1)) return false;
        return std::memcmp(view.new_at(match.x, y),
                           view.old_at(static_cast<std::uint32_t>(match.x - move.dx),
                                       static_cast<std::uint32_t>(y - move.dy)),
                           static_cast<std::size_t>(match.width) * 4U) == 0;
    };
    while (match.x > 0 && column_same(match.x - 1U)) {
        --match.x;
        ++match.width;
    }
    while (match.x + match.width < frame.width && column_same(match.x + match.width)) ++match.width;
    while (match.y > 0 && row_same(match.y - 1U)) {
        --match.y;
        ++match.height;
    }
    while (match.y + match.height < frame.height && row_same(match.y + match.height)) ++match.height;
    return match;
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
    const auto box_area = static_cast<std::uint64_t>(box->width()) * box->height();
    // Candidates are judged by the changed pixels they leave unexplained (a
    // wrong shift matches plain areas as well as the right one), then by area.
    std::optional<VisualSurfaceCopy> best;
    std::uint64_t best_left{};
    std::vector<MoveHint> tried;
    const auto attempt = [&](const MoveHint guess) {
        if ((guess.dx == 0 && guess.dy == 0) || std::ranges::find(tried, guess) != tried.end()) return;
        tried.push_back(guess);
        auto match = verify(view, *box, guess);
        if (match.area() == 0) return;
        match = grow(view, match, guess);
        if (match.area() * 4U < box_area) return;
        const VisualSurfaceCopy copy{
            .src_x = static_cast<std::uint32_t>(static_cast<std::int64_t>(match.x) - guess.dx),
            .src_y = static_cast<std::uint32_t>(static_cast<std::int64_t>(match.y) - guess.dy),
            .dst_x = match.x,
            .dst_y = match.y,
            .width = match.width,
            .height = match.height,
        };
        const auto left = pixels_not_moved(mirror, latest, copy);
        if (!best || left < best_left ||
            (left == best_left && match.area() > static_cast<std::uint64_t>(best->width) * best->height)) {
            best = copy;
            best_left = left;
        }
    };
    for (const auto hint : hints) attempt(hint);
    // A hint that leaves at most 2% of the box unexplained is taken: the
    // votes (hashing the whole box) are for moves nothing hinted at.
    if (!best || best_left * 50U > box_area) {
        if (const auto dy = vote_rows(view, *box)) attempt({0, *dy});
        if (const auto dx = vote_columns(view, *box)) attempt({*dx, 0});
    }
    return best;
}

std::uint64_t pixels_not_moved(const std::span<const std::byte> before, const RawFrame& latest,
                               const VisualSurfaceCopy& copy) {
    if (latest.row_stride < latest.width * 4U ||
        latest.bgra.size() < static_cast<std::size_t>(latest.row_stride) * latest.height ||
        before.size() != static_cast<std::size_t>(latest.width) * latest.height * 4U)
        throw std::invalid_argument("pixel count on mismatched pictures");
    const auto stride = static_cast<std::size_t>(latest.width) * 4U;
    std::uint64_t count{};
    for (std::uint32_t y = 0; y < latest.height; ++y) {
        const auto* a = before.data() + y * stride;
        const auto* b = latest.bgra.data() + static_cast<std::size_t>(y) * latest.row_stride;
        if (std::memcmp(a, b, stride) == 0) continue;
        const bool in_rows = y >= copy.dst_y && y < copy.dst_y + copy.height;
        for (std::uint32_t x = 0; x < latest.width; ++x) {
            if (in_rows && x >= copy.dst_x && x < copy.dst_x + copy.width) {
                x = copy.dst_x + copy.width - 1U;
                continue;
            }
            if (std::memcmp(a + x * 4U, b + x * 4U, 4U) != 0) ++count;
        }
    }
    return count;
}

}  // namespace rwn::desktop
