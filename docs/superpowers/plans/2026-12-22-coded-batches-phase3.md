# Coded Batches (phase 3, "A") Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans. Native execution, no subagents.

**Goal:** A page switch of text goes out as exact pixels at once, at no more than 40% of today's bytes.

**Architecture:** A shared byte packer (LZ4 sequences split into four Huffman streams) under a shared pixel batch (1-16 rectangles, one palette). A shared cost estimate decides order and whether a change is sent exactly or as video. The patcher makes batches; Viewer and test models unpack them into the rectangles they already apply.

**Tech Stack:** C++23, CMake, in-house LZ4; no new dependency.

**Spec:** docs/superpowers/specs/2026-12-22-layered-content-coding-design.md (sections 1, 2, 6, 7; stage 3 only)

## Global Constraints

- All coding and decisions live in `desktop/` (Windows and Mac share them); integers only in the estimate, so SSE2, NEON and scalar agree.
- `pixel_batch` = message type 16; `visual_capability_coded = 1 << 5`, only with progressive. Without it: today's messages, unchanged.
- At most 16 rectangles of at most 64x64 px per batch; Huffman codes at most 12 bits.
- Budget: link rate x 50 ms; 128 KiB while the rate is unknown. Expensive block: estimate > 900 bytes.
- Any malformed payload throws `std::invalid_argument` before a pixel is written.
- Gates: page switch <= 40% bytes of 0.5p2; estimate <= 2 ms, encode <= 8 ms, decode <= 4 ms per 1080p text page; typing, scroll and drag not slower and not more bytes.
- Local commits only; no push.

## Review Focus

- A batch truncated or bit-flipped anywhere is rejected or decodes to the right size; never reads out of bounds.
- 1920x1080: the bottom blocks are 56 px high.
- One typed character is one small message, sent at once.
- Pages turned continuously faster than the link must not build an endless queue.
- A slow link: one batch must not hold the wire long (cursor and video wait behind it).

## Tasks

### Task 1: byte packer
Files: create `desktop/include/rwn/desktop/byte_packer.hpp`, `desktop/src/byte_packer.cpp`, `tests/byte_packer_tests.hpp`; modify `desktop/CMakeLists.txt`, `tests/flow_unit_tests.cpp`.
Produces: `std::vector<std::byte> pack_bytes(std::span<const std::byte>)`; `std::vector<std::byte> unpack_bytes(std::span<const std::byte> packed, std::size_t raw_size)`.
- [ ] Tests: round trips (empty, 1 byte, runs, text, noise, 256 KiB); text-like input packs below its LZ4 size; noise grows by at most 1 byte; every truncation and 2000 seeded bit flips throw or return raw_size bytes.
- [ ] RED, implement, GREEN, commit.

### Task 2: pixel batch and message
Files: create `desktop/include/rwn/desktop/pixel_batch.hpp`, `desktop/src/pixel_batch.cpp`, `tests/pixel_batch_tests.hpp`; modify `desktop.hpp`, `desktop.cpp`.
Produces: `struct VisualPixelBatch{surface_width, surface_height, std::vector<DirtyTileRect> rects, std::vector<std::byte> bgra}` (pixels packed, rectangle after rectangle); `encode_visual_pixel_batch`, `decode_visual_pixel_batch`; `VisualMessageType::pixel_batch = 16`; `visual_capability_coded`.
- [ ] Tests: round trip with 1, 16 rects, 1 / 256 / 257 / over 65535 colours, alpha other than 255; 0 or 17 rects, side 65, outside the surface, palette index out of range, trailing bytes rejected; the message needs coded and progressive.
- [ ] RED, implement, GREEN, commit.

### Task 3: cost estimate
Files: create `desktop/include/rwn/desktop/coding_cost.hpp`, `desktop/src/coding_cost.cpp`, `tests/coding_cost_tests.hpp`.
Produces: `std::uint32_t estimate_coding_cost(const RawFrame&, const DirtyTileRect&)` (bytes).
- [ ] Tests: flat = 0; text-like block <= 900; photo-like noise > 900; the vector and scalar versions agree on 500 seeded blocks of every width.
- [ ] RED, implement, GREEN, commit.

### Task 4: patcher and controller
Files: `progressive_patcher.{hpp,cpp}`, `hybrid_visual.{hpp,cpp}`, their tests.
Produces: `ProgressivePatcher::set_coded(bool)`, `std::optional<VisualPixelBatch> take_batch()`; `HybridVisualPolicy::coded`; metric `patch_batches`.
- [ ] Tests: batches hold at most 16 rects and about 16 KiB estimated; a text page switch stays out of video and ends exact; a photo page on a slow link still goes to video; pages turned faster than the link go to video; a scroll is still copied; without coded nothing changes.
- [ ] RED, implement, GREEN, commit.

### Task 5: Viewer and Windows host
Files: `viewer/main.cpp`, `desktop-agent/windows_lan_visual.hpp`, `desktop-agent/windows_lan_host.hpp`, `tests/windows_hybrid_stream_tests.hpp`, `tests/windows_h264_tests.cpp`.
- [ ] Tests: the offer holds coded; a page switch through the stream reaches the model Viewer exactly; the model Viewer rejects batches without coded.
- [ ] RED, implement, GREEN, commit.

### Task 6: bench and gates
Files: `tests/visual_bench.cpp`.
- [ ] Version `0.5p3` (`p3`); scenes `pages` (code, Chinese and English pages) and `photo` (page with a generated photo); columns unchanged. Codec timing printed.
- [ ] Run every scene, compare with 0.5p2, record rulings, commit with the table; full ctest.
