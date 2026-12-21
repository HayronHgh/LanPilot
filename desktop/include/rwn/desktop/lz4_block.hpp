#pragma once

// The LZ4 block format (https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md),
// written here so neither host nor Viewer needs a system library: the
// progressive exact patches travel in it. The compressor keeps the format's
// end rules (the last 5 bytes are literals, no match starts in the last 12),
// so the reference decoder reads its output too.

#include <cstddef>
#include <span>
#include <vector>

namespace rwn::desktop {

// The largest block the visual protocol carries: one 64x64 BGRA8 patch.
inline constexpr std::size_t lz4_maximum_raw_block = 64U * 64U * 4U;
// The largest block lz4_decompress_block accepts at all.
inline constexpr std::size_t lz4_maximum_raw_size = std::size_t{1} << 28U;

[[nodiscard]] std::vector<std::byte> lz4_compress_block(std::span<const std::byte> input);

// Exactly `raw_size` bytes, or std::invalid_argument("invalid LZ4 block"):
// every literal and match is bounds-checked, an offset must point into what
// was already produced, and the block must end with a literal run that
// lands exactly on `raw_size`.
[[nodiscard]] std::vector<std::byte> lz4_decompress_block(std::span<const std::byte> compressed,
                                                          std::size_t raw_size);

}  // namespace rwn::desktop
