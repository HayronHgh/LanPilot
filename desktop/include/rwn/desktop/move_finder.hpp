#pragma once

// Finds a block that moved between the mirror of the Viewer's exact picture
// and the latest capture: a scroll (vertical or horizontal) or a dragged
// window. Guesses come from hints (the pointer's drag, the previous move)
// and from votes of row and column hashes; only a move whose rectangle is
// verified byte for byte is returned. Shared by every host.

#include "rwn/desktop/desktop.hpp"

#include <cstdint>
#include <optional>
#include <span>

namespace rwn::desktop {

// Content moved by (dx, dy): new (x, y) = mirror (x - dx, y - dy).
struct MoveHint {
    std::int32_t dx{};
    std::int32_t dy{};

    [[nodiscard]] bool operator==(const MoveHint&) const = default;
};

// `mirror` is `latest`'s size, width * 4 bytes a row. The copy (plane 0 to
// 0) moves the largest rectangle that matches; nullopt when nothing changed,
// or no guess covers 25% of the changed area.
[[nodiscard]] std::optional<VisualSurfaceCopy> find_move(std::span<const std::byte> mirror, const RawFrame& latest,
                                                         std::span<const MoveHint> hints);

// The pixels of `latest` that differ from `before` outside where `copy`
// lands: what the move does not explain (new rows, other changes).
[[nodiscard]] std::uint64_t pixels_not_moved(std::span<const std::byte> before, const RawFrame& latest,
                                             const VisualSurfaceCopy& copy);

}  // namespace rwn::desktop
