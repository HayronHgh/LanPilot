#pragma once

// VisualMessageType::pixel_batch: up to 16 rectangles of exact pixels sent
// as one: their colours numbered in one palette, the numbers packed
// together (byte_packer). Blocks of text cost about a third of what each
// costs alone as lz4_rect. Applied as lz4_rect is: to the retained exact
// picture and to what is shown.

#include "rwn/desktop/desktop.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace rwn::desktop {

inline constexpr std::size_t visual_pixel_batch_maximum_rects = 16U;
inline constexpr std::uint32_t visual_pixel_batch_maximum_side = 64U;

struct VisualPixelBatch {
    std::uint32_t surface_width{};
    std::uint32_t surface_height{};
    std::vector<DirtyTileRect> rects;
    // Colours in the palette; 0: no palette, BGRA8 pixels.
    std::uint16_t colours{};
    // pack_bytes of the palette (3 bytes a colour, alpha 255) and every
    // pixel's number: one byte each up to 256 colours, else all low bytes,
    // then all high bytes. Without a palette: of the pixels.
    std::vector<std::byte> packed;

    [[nodiscard]] bool operator==(const VisualPixelBatch&) const = default;
};

// `bgra`: the rectangles' pixels, packed, one rectangle after the other.
[[nodiscard]] VisualPixelBatch make_visual_pixel_batch(std::uint32_t surface_width, std::uint32_t surface_height,
                                                       std::vector<DirtyTileRect> rects,
                                                       std::span<const std::byte> bgra);
// Both check the geometry and the data's size; neither unpacks.
[[nodiscard]] std::vector<std::byte> encode_visual_pixel_batch(const VisualPixelBatch& batch);
[[nodiscard]] VisualPixelBatch decode_visual_pixel_batch(std::span<const std::byte> payload);
// The pixels as make_visual_pixel_batch took them; std::invalid_argument
// unless the data holds exactly them.
[[nodiscard]] std::vector<std::byte> decode_visual_pixel_batch_pixels(const VisualPixelBatch& batch);

}  // namespace rwn::desktop
