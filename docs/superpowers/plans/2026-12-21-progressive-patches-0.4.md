# 0.4 Progressive exact patches Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** On any link, a picture that stops moving becomes exact, text first, in small interruptible LZ4 patches that never hold video back by more than ~50 ms; one mechanism (a host mirror of the Viewer's retained exact framebuffer) replaces full snapshots, exact restore and RAW_RECT for Viewers that negotiate it.

**Architecture:** Three new shared pieces in `rwn::desktop` — an LZ4 block codec, a `VisualFlowWindow` (in-flight budget from Viewer receipts) and a `ProgressivePatcher` (mirror, block diff, order, LZ4) — driven by two new modes of the shared `HybridVisualController` when `HybridVisualPolicy::progressive` is set. The Windows host sets it when the Viewer answers `visual_capability_progressive`; the Viewer patches its shown and retained-exact D3D11 framebuffers and reports received bytes. Old Viewers and the Mac host keep today's path.

**Tech Stack:** C++23, CMake/Ninja (MSYS2 UCRT64 GCC locally, MSVC + macOS in CI), D3D11, Media Foundation, existing `rwn::test` runner, `tests/visual_bench.cpp`.

**Spec:** `docs/superpowers/specs/2026-12-20-progressive-visual-h265-design.md`

## Global Constraints

- Block size 64×64 px (edge blocks clipped to the surface). Mirror = packed BGRA8, same size as the capture.
- Patch order: (1) blocks whose content changed since the previous plan ("urgent"), (2) the rest by ascending LZ4 size, ties by (y, x). Restores (block equal in mirror and latest, not yet shown exact) are sent before any patch.
- In-flight budget: `max(64 KiB, rate × (min_rtt + 50 ms))`; 64 KiB while rate is unknown. One block may overshoot the budget (a block is never split).
- Change while patching: judged against the last planned frame with the existing selector numbers (`rect_ratio_ppm` 1 % = 10'000 ppm, `rect_count` 8, `rect_bytes` 128 KiB, bytes = LZ4 bytes): selected/unchanged → urgent re-plan; otherwise resync to video, mirror kept.
- Completion: every block of the mirror equals the latest planned capture → `frame_commit` (frame id of that capture) → Viewer `FrameCommitAck` with SHA-256 of its retained exact framebuffer; must equal SHA-256 of the mirror, else mirror invalidated + resync.
- Mirror invalidated by: recovery request, surface size change, digest mismatch, new session. Never by a STATE_RESET into video.
- Protocol: `visual_capability_progressive = 1U << 3U` (in `visual_capabilities_known`); `VisualMessageType::lz4_rect = 4` (already reserved); new `VisualMessageType::exact_restore = 12`; new `ReverseControlType::visual_receipt = 11` (payload: u64 total visual bytes received = Σ(header size + payload size) of every visual message in the session).
- LZ4: own implementation of the LZ4 *block* format in `rwn::desktop`; no download, no new system dependency. Decompression of network data checks every bound and requires the output to be exactly the declared size.
- Old Viewers (no progressive bit) and the Mac host: today's behaviour, byte for byte.
- Tests that need a GPU or a codec return 77 when it is missing; CI (MSVC windows-latest without GPU, macos-latest) stays green.
- Commits: `git -c user.name=HayronHgh -c user.email=92578582+HayronHgh@users.noreply.github.com commit`, body ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Branch `feat/progressive` from `feat/h265`; nothing pushed without the user's go-ahead.

## Review Focus

1. Hostile `lz4_rect` payloads (offset 0, offset before output start, match running past the end, literal length past the input, declared size ≠ produced size, huge declared sizes) must be rejected without reading or writing out of bounds — Task 1 `rejects_malformed_blocks`, Task 2 `lz4_rect_payload_limits`.
2. A desktop size change mid-patching must not apply stale blocks to a mismatched framebuffer on either side — Task 4 `size_change_invalidates_the_mirror`, Task 6 `a_new_desktop_size_restarts_progressive`.
3. Video must not queue behind patches: unacknowledged bytes never exceed the budget plus one block — Task 5 `patches_stay_within_the_budget`.
4. A digest mismatch (a Viewer that lost a patch) must end in a full repaint, not a stuck "exact" picture — Task 5 `a_wrong_digest_repaints_everything`.
5. A 0.3.3 Viewer against a 0.4 host must see no new message type — Task 6 `an_old_viewer_gets_no_progressive_messages`.

---

### Task 1: LZ4 block codec

**Files:**
- Create: `desktop/include/rwn/desktop/lz4_block.hpp`, `desktop/src/lz4_block.cpp` (add to `desktop/CMakeLists.txt`)
- Test: `tests/lz4_block_tests.hpp`, register in `tests/flow_unit_tests.cpp`; optional reference check `tests/lz4_reference_tests.cpp` built only when `find_library(RWN_SYSTEM_LZ4 lz4)` and `lz4.h` are found (MSYS2), as CTest `lz4-reference`.

**Interfaces:**
- Produces:
  - `std::vector<std::byte> rwn::desktop::lz4_compress_block(std::span<const std::byte> input);`
  - `std::vector<std::byte> rwn::desktop::lz4_decompress_block(std::span<const std::byte> compressed, std::size_t raw_size);` — throws `std::invalid_argument("invalid LZ4 block")`.
  - `inline constexpr std::size_t lz4_maximum_raw_block = 64U * 64U * 4U;` (the largest block the protocol carries).

- [ ] **Step 1: Write the failing tests** — `round_trips` (empty, 1 byte, 12 bytes, 64 KiB zeros, 16 KiB random, a 64×64 BGRA block of the bench's ClearType text and of noise; `decompress(compress(x), x.size()) == x`); `compresses_flat_blocks` (64×64 single colour → ≤ 100 bytes); `rejects_malformed_blocks` (truncated after a token; literal length beyond input; match offset 0; match offset > bytes produced; match length running past `raw_size`; output shorter than `raw_size`; trailing bytes after the last sequence — each throws). Reference test: our output decodes with `LZ4_decompress_safe`, `LZ4_compress_default` output decodes with ours, for the same inputs.
- [ ] **Step 2: Run, expect FAIL** — `cmake --build build/ui --target rwn_flow_unit_tests` fails: `lz4_block.hpp` missing.
- [ ] **Step 3: Implement** — greedy single-probe hash compressor (4-byte hash, 4096 entries, minimum match 4, last 5 bytes literals, last match ≥ 12 bytes before the end, per the LZ4 block spec); decoder with explicit bounds on every literal copy and match copy (overlapping matches copied byte-wise).
- [ ] **Step 4: Run, expect PASS** — `ctest --test-dir build/ui -R "workflow-unit|lz4-reference"`.
- [ ] **Step 5: Commit** — `feat(desktop): LZ4 block codec`.

### Task 2: Protocol — capability, lz4_rect, exact_restore, visual_receipt

**Files:**
- Modify: `desktop/include/rwn/desktop/desktop.hpp`, `desktop/src/desktop.cpp`
- Test: `tests/visual_negotiation_tests.hpp`

**Interfaces:**
- Consumes: Task 1 `lz4_decompress_block`, `lz4_maximum_raw_block`.
- Produces:
  - `inline constexpr std::uint32_t visual_capability_progressive = 1U << 3U;`
  - `VisualMessageType::exact_restore = 12`; `ReverseControlType::visual_receipt = 11`.
  - `struct VisualLz4Rect { std::uint32_t surface_width, surface_height, x, y, width, height; std::vector<std::byte> lz4; };` + `encode_visual_lz4_rect`, `decode_visual_lz4_rect` (decode validates geometry: inside the surface, `width,height` in 1..64, `width*height*4 ≤ lz4_maximum_raw_block`, `lz4` 1..`lz4_maximum_raw_block + 1024` bytes; does not decompress).
  - `std::vector<std::byte> decode_visual_lz4_pixels(const VisualLz4Rect&)` → packed BGRA, `width*4` stride.
  - `struct VisualExactRestore { std::uint32_t surface_width, surface_height; std::vector<DirtyTileRect> rects; };` (1..2048 rects, each inside the surface) + encode/decode. `DirtyTileRect` moves from `hybrid_visual.hpp` to `desktop.hpp` (the header already included there).
  - `encode_visual_receipt(std::uint64_t)`, `decode_visual_receipt(span) -> std::uint64_t` (8 bytes exactly).
  - Receipt bytes are counted as `visual_message_header_size` (56, existing) + payload size per message, on both sides.
  - `visual_answer_for(bool h265_decoder, bool h264_decoder, bool progressive)` — progressive bit added when `progressive`. Existing two-argument callers pass `false` until Task 7.
  - `negotiate_visual_capabilities` keeps `progressive` whenever both name it (with or without a video codec).
  - `visual_message_allowed`: `lz4_rect` and `exact_restore` allowed in `hybrid` and `exact_only`.

- [ ] **Step 1: Failing tests** — `progressive_is_negotiated_when_both_name_it`, `progressive_survives_without_video`, `lz4_rect_round_trips`, `lz4_rect_payload_limits` (outside surface, 0 or 65 wide, empty data, oversize data each throw), `exact_restore_round_trips_and_limits`, `visual_receipt_is_eight_bytes`, `an_old_answer_has_no_progressive` (`negotiate(offer h264|h265|progressive, h264|exact_restore)` has no progressive bit).
- [ ] **Step 2: Run, expect FAIL** (compile errors on the new names).
- [ ] **Step 3: Implement** in `desktop.cpp`, little-endian like the existing payloads; header validation accepts type ≤ 12; reverse-control validation accepts 11 with an 8-byte payload.
- [ ] **Step 4: Run, expect PASS** — `ctest --test-dir build/ui -R workflow-unit`.
- [ ] **Step 5: Commit** — `feat(desktop): progressive patch protocol`.

### Task 3: Flow window

**Files:**
- Create: `desktop/include/rwn/desktop/visual_flow.hpp`, `desktop/src/visual_flow.cpp`
- Test: `tests/visual_flow_tests.hpp`

**Interfaces:**
- Produces `class VisualFlowWindow`:
  - `void wrote(std::uint64_t total_bytes_written, std::uint64_t now_us);` — call after each write; keeps (total, time) marks (bounded, ≤ 4096).
  - `void received(std::uint64_t total_bytes_received, std::uint64_t now_us);` — a receipt; RTT sample = now − time of the first mark ≥ received; rate sample = Δreceived / Δtime between receipts, only while the window was ≥ ¾ full when the receipted bytes were written (not app-limited).
  - `std::uint64_t in_flight() const;` `std::uint64_t budget() const;` `std::uint64_t rate_bytes_per_second() const;` (max of samples in the last 1 s; 0 unknown) `std::uint64_t min_rtt_us() const;` (min over the last 10 s).
  - `bool may_write() const { return in_flight() < budget(); }`

- [ ] **Step 1: Failing tests** — `starts_with_64_kib`; `budget_follows_rate_and_rtt` (simulate 1 MB/s with 85 ms RTT for 2 s of saturated writes → budget within ±10 % of 1'000'000 × 0.135); `idle_link_keeps_its_rate` (app-limited receipts do not lower the rate); `in_flight_is_written_minus_received`; `rtt_is_the_minimum` (queueing inflates samples, the minimum stays 85 ms).
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** — `feat(desktop): visual flow window`.

### Task 4: Progressive patcher (mirror, diff, order)

**Files:**
- Create: `desktop/include/rwn/desktop/progressive_patcher.hpp`, `desktop/src/progressive_patcher.cpp`
- Test: `tests/progressive_patcher_tests.hpp`

**Interfaces:**
- Consumes: Task 1 codec, Task 2 `VisualLz4Rect`, `DirtyTileRect`, `merge_dirty_tiles`, `HybridRectDecision`.
- Produces `class ProgressivePatcher`:
  - `static constexpr std::uint32_t block_size = 64;`
  - `void plan(std::shared_ptr<const RawFrame> latest, std::uint64_t frame_id);` — compares `latest` with the mirror per block (a size change or no mirror: every block differs, mirror re-created as zeros, all blocks unshown); compresses differing blocks (reusing a block's LZ4 when its pixels did not change since the previous plan); blocks that changed since the previous plan are urgent.
  - `HybridRectDecision judge(const RawFrame& latest, std::uint32_t ratio_ppm, std::uint32_t count, std::size_t bytes) const;` — `latest` against the last planned frame with the selector's limits (16 px tiles for ratio and `merge_dirty_tiles` count, LZ4 bytes of the touched blocks).
  - `std::vector<DirtyTileRect> take_restores();` — blocks equal in mirror and plan but not shown exact; marks them shown.
  - `std::optional<VisualLz4Rect> take_patch();` — next block in order; applies its pixels to the mirror and marks it shown.
  - `void video_shown() noexcept;` — every block unshown (video covered the screen).
  - `[[nodiscard]] bool complete() const noexcept;` — no restore or patch left for the plan.
  - `[[nodiscard]] std::uint64_t planned_frame_id() const noexcept;`
  - `[[nodiscard]] core::Sha256Digest mirror_digest() const;`
  - `void invalidate() noexcept;` `[[nodiscard]] bool has_mirror() const noexcept;`

- [ ] **Step 1: Failing tests** (1920×1080 and 320×240 frames from `hybrid_visual_tests::picture`/`with_patch` helpers) — `no_mirror_patches_every_block` (510 patches for 1080p, restores empty, afterwards `complete()` and `mirror_digest() == sha256(latest.bgra)`); `an_unchanged_mirror_only_restores` (after `video_shown()`, re-plan of the same frame → 0 patches, restores cover the surface); `patches_only_what_differs` (one 10×10 change → 1 patch); `urgent_blocks_come_first_then_smallest` (flat blocks before noise blocks; a change made after the first plan is taken next); `edge_blocks_are_clipped` (1080 rows → last row of blocks 56 px high); `size_change_invalidates_the_mirror`; `judge_matches_the_selector` (10×10 change → selected; 30 % change → ratio_exceeded; 9 scattered changes → rectangle_count_exceeded).
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** Block compare with `memcmp` per row; LZ4 cache per block keyed by a 64-bit hash of its pixels.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** — `feat(desktop): progressive patcher with a mirror of the Viewer's exact picture`.

### Task 5: Controller — patching modes

**Files:**
- Modify: `desktop/include/rwn/desktop/hybrid_visual.hpp`, `desktop/src/hybrid_visual.cpp`
- Test: `tests/hybrid_visual_tests.hpp` (Rig gains a `received` byte counter and a `ProgressiveRig` helper that applies patches to a CPU model and acks)

**Interfaces:**
- Consumes: Tasks 2–4.
- Produces:
  - `HybridVisualPolicy::progressive` (bool, default false).
  - `HybridVisualMode::patching = 6`, `HybridVisualMode::awaiting_patch_ack = 7`.
  - `HybridExactSource::latest_frame()` → `std::shared_ptr<const RawFrame>` (default `{}`; `CpuHybridExactSource` returns `latest()`).
  - `HybridVisualPorts::bytes_written` (`std::function<std::uint64_t()>`, total visual bytes the wire took) — required when `progressive`.
  - `void HybridVisualController::receipt(std::uint64_t total_bytes_received);` — the Viewer's visual_receipt.
  - Metrics: `patch_blocks`, `patch_bytes`, `restore_rects`, `patch_commits`, `patch_digest_mismatches`, `std::vector<double> patch_quiet_to_exact_ms`.
- Behaviour with `progressive`:
  - Quiet gate + encoder drained (where a snapshot would start): `video_shown()`, STATE_RESET into a new epoch, plan the latest, mode `patching`.
  - Each `step` in `patching`: content changed → `judge`; small → re-plan; large → `resync` (mirror kept). Then write restores (one `exact_restore` message) and patches while `flow.may_write()`; when `complete()` write `frame_commit` → `awaiting_patch_ack`.
  - `awaiting_patch_ack`: matching ack with `mirror_digest()` → `exact`; mismatch → `invalidate()` + `resync(base_mismatch)`; content changed meanwhile → after the ack, back to `patching` (small) or `resync` (large); ack timeout = `rect_ack_timeout_us` + in-flight bytes at the rate → `resync`.
  - `exact`: a small change → `patching` in the same epoch (no STATE_RESET); large → `resync`.
  - Recovery request or size change → `invalidate()` + `resync`.
  - `full_snapshot` and `raw_rect` are never written when `progressive`.

- [ ] **Step 1: Failing tests** — `progressive_moves_from_video_to_exact_through_patches` (video → quiet → STATE_RESET, exact_restore/lz4_rect…, frame_commit, ack → exact; no full_snapshot/raw_rect written); `patches_stay_within_the_budget` (without receipts at most 64 KiB + one block written; a receipt releases more); `a_wrong_digest_repaints_everything` (bad ack → resync, the next pass patches every block); `a_large_change_returns_to_video_and_keeps_the_mirror` (after re-quiet only the changed blocks are patched); `typing_in_exact_patches_without_video` (small change in exact → lz4_rect + frame_commit in the same epoch, no IDR); `recovery_repaints_everything`; plus every existing test unchanged with `progressive = false`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** — `ProgressivePatcher` and `VisualFlowWindow` as controller members, created when `policy.progressive`; `set_policy` turning `progressive` on creates them.
- [ ] **Step 4: Run, expect PASS** — `ctest --test-dir build/ui -R workflow-unit`.
- [ ] **Step 5: Commit** — `feat(desktop): progressive patching in the shared hybrid controller`.

### Task 6: Windows host

**Files:**
- Modify: `desktop-agent/windows_lan_visual.hpp`, `desktop-agent/windows_lan_host.hpp`
- Test: `tests/windows_hybrid_stream_tests.hpp`

**Interfaces:**
- Consumes: Task 5.
- Produces:
  - `windows_host_visual_offer(bool hevc_encoder)` also offers `visual_capability_progressive`.
  - `windows_hybrid_policy(bool video, bool progressive)`; `WindowsHybridVisualStream::use_progressive()` sets the policy flag; `pass(...)` gains `std::optional<std::uint64_t> receipt`.
  - The stream's counting wire counts `visual_message_header_size + payload` per message (`bytes_written` port).
  - Host reader: `visual_receipt` → latest receipt handed to the visual loop like the ACK (rejected unless progressive was negotiated).
  - `ModelViewer` (test) gains progressive: CPU `shown` and `exact` buffers, applies `exact_restore`/`lz4_rect`, acks `frame_commit` with SHA-256 of `exact`, returns receipts; `shows_exact` compares `shown`.
- [ ] **Step 1: Failing tests** — `progressive_session_becomes_exact_on_a_slow_link` (SimulatedLink 1 MB/s, 85 ms, H.265 or H.264 hardware or failing encoder → exact-only; reaches `shows_exact` within 5 s of quiet); `an_old_viewer_gets_no_progressive_messages` (answer `h264|exact_restore` → no type 4/12 written, `full_snapshot` path as today); `a_new_desktop_size_restarts_progressive`; `receipts_before_negotiation_end_the_session`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect PASS** — `ctest --test-dir build/ui -R "workflow-unit|windows-hybrid"`.
- [ ] **Step 5: Commit** — `feat(host): progressive patches for Viewers that take them`.

### Task 7: Viewer

**Files:**
- Modify: `viewer/d3d11_renderer.hpp`, `viewer/d3d11_renderer.cpp`, `viewer/main.cpp`
- Test: `viewer/snapshot_receiver_probe.cpp` (new case `windows-progressive`), `tests/CMakeLists.txt` (`lanpilot-viewer-windows-progressive`)

**Interfaces:**
- Consumes: Tasks 2, 6.
- Produces (renderer):
  - `void ensure_exact(std::uint32_t width, std::uint32_t height);` — a retained exact texture of that size exists (contents undefined when new).
  - `void patch_exact(std::uint32_t x, y, width, height, std::span<const std::byte> bgra);` — into the retained exact texture and the working framebuffer.
  - `void restore_exact(std::span<const desktop::DirtyTileRect> rects);` — retained exact → working framebuffer.
  - `D3D11RenderReceipt present_progress(HWND, std::uint64_t frame_id);` — commits and presents the working framebuffer without re-copying it into the retained exact.
  - `std::array<std::byte, 32> exact_sha256();`
- Viewer: answers `visual_answer_for(h265, h264, true)`; in the progressive epoch applies `exact_restore`/`lz4_rect`, presents once per read batch, acks `frame_commit` with `exact_sha256()`; sends `visual_receipt` (total visual bytes received) after each read batch while progressive is negotiated; title shows nothing new.
- [ ] **Step 1: Failing probe** — `windows-progressive`: real host stream (hardware encoder when present, else exact-only) → production reader + renderer; drag, stop; PASS when the committed framebuffer equals the host's last capture byte for byte and at least one `lz4_rect` and one `exact_restore` were applied. Prints `receiver_progressive=PASS`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect PASS** — `ctest --test-dir build/ui -R lanpilot-viewer-windows`; then the full suite `ctest --test-dir build/ui -j 2`.
- [ ] **Step 5: Commit** — `feat(viewer): progressive exact patches`.

### Task 8: Bench gate, version 0.4.0

**Files:**
- Modify: `tests/visual_bench.cpp`, `CMakeLists.txt`, `packaging/windows/Install-DesktopPreview.ps1`, `doc/public-guide.md`

- [ ] **Step 1:** Bench gains a `progressive` mode (negotiates the bit; ModelViewer progressive) and two metrics: `text ms` (last motion capture → every block of the text window shown exact) and, for typing, the per-keystroke exact time (p50/max). Run `rwn_visual_bench.exe` for 0.3.3 (progressive off) and 0.4 (on); save both tables to `.superpowers/sdd/bench-0.4.txt`.
- [ ] **Step 2: Compare against the spec's success table.** Expected: every row met. A row that misses is a finding: debug it (systematic-debugging) before going on.
- [ ] **Step 3:** Version `0.4.0` in the three version files.
- [ ] **Step 4:** `ctest --test-dir build/ui -j 2` all pass (2 elevated tests skip); build `build/release` `LanPilot-Setup`.
- [ ] **Step 5: Commit** — `build(release): version 0.4.0`.
