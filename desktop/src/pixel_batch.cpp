#include "rwn/desktop/pixel_batch.hpp"

#include "rwn/desktop/byte_packer.hpp"

#include <cstring>
#include <limits>
#include <stdexcept>
#include <utility>

// The payload, little endian: surface width and height u32, rectangles - 1
// u8, reserved u8, colours u16, for each rectangle x u16, y u16, width - 1
// u8, height - 1 u8; the packed bytes are the rest.

namespace rwn::desktop {
namespace {

constexpr std::size_t header_bytes = 12;
constexpr std::size_t rect_bytes = 6;
constexpr std::uint32_t opaque = 0xFF000000U;

[[noreturn]] void invalid() { throw std::invalid_argument("invalid pixel batch"); }

// Its pixels; throws unless the geometry is right.
[[nodiscard]] std::size_t checked_pixels(const VisualPixelBatch& batch) {
    constexpr std::uint32_t limit = std::numeric_limits<std::uint16_t>::max();
    if (batch.surface_width == 0 || batch.surface_height == 0 || batch.surface_width > limit ||
        batch.surface_height > limit || batch.rects.empty() || batch.rects.size() > visual_pixel_batch_maximum_rects)
        invalid();
    std::size_t pixels = 0;
    for (const auto& rect : batch.rects) {
        if (rect.width == 0 || rect.height == 0 || rect.width > visual_pixel_batch_maximum_side ||
            rect.height > visual_pixel_batch_maximum_side || rect.x >= batch.surface_width ||
            rect.y >= batch.surface_height || rect.width > batch.surface_width - rect.x ||
            rect.height > batch.surface_height - rect.y)
            invalid();
        pixels += static_cast<std::size_t>(rect.width) * rect.height;
    }
    return pixels;
}

[[nodiscard]] std::size_t raw_size(const std::size_t pixels, const std::size_t colours) {
    if (colours == 0) return pixels * 4U;
    return colours * 3U + pixels * (colours > 256U ? 2U : 1U);
}

void check(const VisualPixelBatch& batch) {
    const auto pixels = checked_pixels(batch);
    if (batch.colours > pixels || batch.packed.empty() || batch.packed.size() > raw_size(pixels, batch.colours) + 1U)
        invalid();
}

// Colours numbered in the order they first appear.
class Palette {
public:
    Palette() : slots_(4096U) {}

    // The colour's number; at most 65536 colours are ever added.
    [[nodiscard]] std::uint32_t number(const std::uint32_t colour) {
        auto at = slot(colour);
        while (slots_[at] != 0) {
            if (colours[slots_[at] - 1U] == colour) return slots_[at] - 1U;
            at = (at + 1U) & (slots_.size() - 1U);
        }
        colours.push_back(colour);
        slots_[at] = static_cast<std::uint32_t>(colours.size());
        if (colours.size() * 2U > slots_.size()) grow();
        return static_cast<std::uint32_t>(colours.size() - 1U);
    }

    std::vector<std::uint32_t> colours;

private:
    [[nodiscard]] std::size_t slot(const std::uint32_t colour) const noexcept {
        return (colour * 2654435761U >> 12U) & (slots_.size() - 1U);
    }
    void grow() {
        slots_.assign(slots_.size() * 4U, 0U);
        for (std::size_t i = 0; i < colours.size(); ++i) {
            auto at = slot(colours[i]);
            while (slots_[at] != 0) at = (at + 1U) & (slots_.size() - 1U);
            slots_[at] = static_cast<std::uint32_t>(i + 1U);
        }
    }
    std::vector<std::uint32_t> slots_;
};

void put(std::vector<std::byte>& out, const std::uint32_t value, const unsigned bytes) {
    for (unsigned i = 0; i < bytes; ++i) out.push_back(static_cast<std::byte>(value >> (8U * i)));
}

[[nodiscard]] std::uint32_t get(std::span<const std::byte>& in, const unsigned bytes) {
    std::uint32_t value = 0;
    for (unsigned i = 0; i < bytes; ++i) value |= static_cast<std::uint32_t>(in[i]) << (8U * i);
    in = in.subspan(bytes);
    return value;
}

}  // namespace

VisualPixelBatch make_visual_pixel_batch(const std::uint32_t surface_width, const std::uint32_t surface_height,
                                         std::vector<DirtyTileRect> rects, const std::span<const std::byte> bgra) {
    VisualPixelBatch batch{.surface_width = surface_width, .surface_height = surface_height, .rects = std::move(rects),
                           .colours = 0, .packed = {}};
    const auto pixels = checked_pixels(batch);
    if (bgra.size() != pixels * 4U) invalid();
    Palette palette;
    std::vector<std::uint16_t> numbers(pixels);
    std::uint32_t last = 0;
    std::uint32_t last_number = 0;
    bool numbered = true;
    for (std::size_t i = 0; i < pixels; ++i) {
        std::uint32_t colour;
        std::memcpy(&colour, bgra.data() + i * 4U, 4U);
        if (i == 0 || colour != last) {
            // A see-through pixel or too many colours: the pixels themselves.
            if ((colour & opaque) != opaque) {
                numbered = false;
                break;
            }
            last_number = palette.number(colour);
            if (last_number >= std::numeric_limits<std::uint16_t>::max()) {
                numbered = false;
                break;
            }
            last = colour;
        }
        numbers[i] = static_cast<std::uint16_t>(last_number);
    }
    if (!numbered) {
        batch.packed = pack_bytes(bgra);
        return batch;
    }
    const auto colours = palette.colours.size();
    batch.colours = static_cast<std::uint16_t>(colours);
    std::vector<std::byte> raw(raw_size(pixels, colours));
    auto* to = raw.data();
    for (const auto colour : palette.colours)
        for (unsigned i = 0; i < 3U; ++i) *to++ = static_cast<std::byte>(colour >> (8U * i));
    for (std::size_t i = 0; i < pixels; ++i) to[i] = static_cast<std::byte>(numbers[i]);
    if (colours > 256U)
        for (std::size_t i = 0; i < pixels; ++i) to[pixels + i] = static_cast<std::byte>(numbers[i] >> 8U);
    batch.packed = pack_bytes(raw);
    return batch;
}

std::vector<std::byte> encode_visual_pixel_batch(const VisualPixelBatch& batch) {
    check(batch);
    std::vector<std::byte> out;
    out.reserve(header_bytes + batch.rects.size() * rect_bytes + batch.packed.size());
    put(out, batch.surface_width, 4U);
    put(out, batch.surface_height, 4U);
    put(out, static_cast<std::uint32_t>(batch.rects.size() - 1U), 1U);
    put(out, 0U, 1U);
    put(out, batch.colours, 2U);
    for (const auto& rect : batch.rects) {
        put(out, rect.x, 2U);
        put(out, rect.y, 2U);
        put(out, rect.width - 1U, 1U);
        put(out, rect.height - 1U, 1U);
    }
    out.insert(out.end(), batch.packed.begin(), batch.packed.end());
    return out;
}

VisualPixelBatch decode_visual_pixel_batch(std::span<const std::byte> payload) {
    if (payload.size() < header_bytes) invalid();
    VisualPixelBatch batch;
    batch.surface_width = get(payload, 4U);
    batch.surface_height = get(payload, 4U);
    const auto count = get(payload, 1U) + 1U;
    if (get(payload, 1U) != 0) invalid();
    batch.colours = static_cast<std::uint16_t>(get(payload, 2U));
    if (count > visual_pixel_batch_maximum_rects || payload.size() < count * rect_bytes) invalid();
    for (std::uint32_t i = 0; i < count; ++i) {
        DirtyTileRect rect;
        rect.x = get(payload, 2U);
        rect.y = get(payload, 2U);
        rect.width = get(payload, 1U) + 1U;
        rect.height = get(payload, 1U) + 1U;
        batch.rects.push_back(rect);
    }
    batch.packed.assign(payload.begin(), payload.end());
    check(batch);
    return batch;
}

std::vector<std::byte> decode_visual_pixel_batch_pixels(const VisualPixelBatch& batch) {
    check(batch);
    const auto pixels = checked_pixels(batch);
    const std::size_t colours = batch.colours;
    auto raw = unpack_bytes(batch.packed, raw_size(pixels, colours));
    if (colours == 0) return raw;
    std::vector<std::uint32_t> palette(colours);
    for (std::size_t i = 0; i < colours; ++i)
        palette[i] = opaque | static_cast<std::uint32_t>(raw[i * 3U]) | static_cast<std::uint32_t>(raw[i * 3U + 1U]) << 8U |
                     static_cast<std::uint32_t>(raw[i * 3U + 2U]) << 16U;
    const auto* const low = raw.data() + colours * 3U;
    const auto* const high = colours > 256U ? low + pixels : nullptr;
    std::vector<std::byte> bgra(pixels * 4U);
    for (std::size_t i = 0; i < pixels; ++i) {
        const auto number = static_cast<std::size_t>(low[i]) | (high ? static_cast<std::size_t>(high[i]) << 8U : 0U);
        if (number >= colours) invalid();
        std::memcpy(bgra.data() + i * 4U, &palette[number], 4U);
    }
    return bgra;
}

}  // namespace rwn::desktop
