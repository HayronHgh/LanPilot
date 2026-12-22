#pragma once

// Bytes packed for the wire: the LZ4 sequences of lz4_block, their tokens,
// literals and offsets kept apart and Huffman coded (canonical codes of at
// most 12 bits). Written here so host and Viewer need no system library and
// Windows and Mac send the same bytes.

#include <cstddef>
#include <span>
#include <vector>

namespace rwn::desktop {

// The most unpack_bytes accepts: a full pixel batch (16 blocks of 64x64
// BGRA8) and a little more.
inline constexpr std::size_t packed_bytes_maximum_raw = std::size_t{1} << 20U;

// At most one byte longer than `raw`.
[[nodiscard]] std::vector<std::byte> pack_bytes(std::span<const std::byte> raw);

// Exactly `raw_size` bytes, or std::invalid_argument("invalid packed
// bytes"): every length, code and offset is checked, and nothing may be left
// over.
[[nodiscard]] std::vector<std::byte> unpack_bytes(std::span<const std::byte> packed, std::size_t raw_size);

}  // namespace rwn::desktop
