#pragma once

// What a rectangle of a capture would cost as exact pixels, without packing
// it: 16 px tiles, by how many neighbouring pixels differ and how many
// colours there are. Text and flat areas are cheap, photographs are not.
// It says nothing about what the picture is, only which way to send it is
// cheaper: a wrong guess costs bytes, never pixels.

#include "rwn/desktop/desktop.hpp"

#include <cstdint>

namespace rwn::desktop {

// A 64 px block above this goes as video when the link is short of room.
inline constexpr std::uint32_t expensive_block_cost = 900U;

// Bytes, roughly. `rect` lies inside `frame`. Integers only: every host
// gets the same number.
[[nodiscard]] std::uint32_t estimate_coding_cost(const RawFrame& frame, const DirtyTileRect& rect) noexcept;
// The same without SSE2 or NEON, for the tests.
[[nodiscard]] std::uint32_t estimate_coding_cost_scalar(const RawFrame& frame, const DirtyTileRect& rect) noexcept;

}  // namespace rwn::desktop
