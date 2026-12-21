# 第 1 階段：看輸入切換三種模式 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The host classifies work / rapid (game) / playback from the input it receives and from how the picture changes, captures at once after a discrete input, and runs video at 60 fps in rapid and playback when the link has room.

**Architecture:** A shared `ActivityClassifier` (desktop library, used by both hosts) turns input events and per-frame "large change" flags into a mode. A shared `paced_frames_per_second` turns mode + link capacity + bitrate into 30 or 60. `HybridVisualController` remembers the link capacity it measured while patching (not app-limited). The Windows stream owns a classifier, paces video by it, and keeps its encoder configured at 60 fps with the bitrate scaled to the paced rate (no encoder reopen, no IDR, at a mode change). The Windows host reader hands input events to the visual loop.

**Tech Stack:** C++23, CMake, MSYS2 UCRT64 GCC locally (MSVC in CI), Media Foundation encoders, the existing RWN test runners.

**Spec:** `docs/superpowers/specs/2026-12-21-scroll-cache-playback-design.md` (section 一 and the success table; phase 1 of section 四).

## Global Constraints

- Phase 1 only: no `surface_copy`, no XOR / coarse patches, no cache, no Viewer playback buffer (phases 2–5 get their own plans).
- Modes (spec, section 一): work is the default; rapid = input within 1 s **and** every frame a large change for ≥ 1 s; playback = no key, mouse button or wheel for 1 s **and** video frames ≥ 20 per second over the last second.
- Pointer moves alone are not input. A key, mouse button or wheel leaves playback at once.
- Capture on input in work mode: the next frame does not wait for the 33 ms beat; two frames at least 8 ms apart.
- 60 fps only when the link has room: measured capacity ≥ current encoder bitrate × 2.5; unknown capacity → 30 fps.
- Windows and Mac share one algorithm: classifier and pacing rule live in `desktop/`, never in a platform file.
- The Mac host's wiring (input to its classifier, its capture pacing) is not in this plan: the Mac loop is ScreenCaptureKit-driven on other threads and cannot be built here; it follows once a Mac build can verify it.
- MSVC CI forbids `unsigned __int128`. No downloads. No python on this machine (use perl/sed).
- Build: `export PATH=/c/msys64/ucrt64/bin:$PATH; cmake --build build/ui`. Suite: `ctest --test-dir build/ui -j 2 -E "elevated|product-install|schannel"`.
- Commits: `git -c user.name=HayronHgh -c user.email=92578582+HayronHgh@users.noreply.github.com commit`, body ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Never push.

## Review Focus

1. Input timestamps come from the reader thread and can be older than the visual loop's `now`: no unsigned underflow, no mode flapping (Task 1 test `older_timestamps_do_not_underflow`).
2. `release_all_input` (the Viewer lost focus with a button held) must clear held buttons and keys, or the host never reaches playback again (Task 1 test `release_all_clears_held_input`).
3. A button-up or key-up without its down (a session that starts mid-drag) must not wrap the held count (Task 1 test `unbalanced_releases_do_not_wrap`).
4. A desktop size change while pacing at 60 fps: the new encoder is still configured at the maximum rate with the scaled bitrate (Task 3 test `a_new_size_keeps_the_scaled_bitrate`).
5. Exact-only sessions (no encoder) and back-pressure: inputs never stall exact pixels, and a link that pushes back drops to 30 fps (Task 3 tests `exact_only_ignores_pacing`, `back_pressure_returns_to_30`).

---

### Task 1: Shared activity classifier and pacing rule

**Files:**
- Create: `desktop/include/rwn/desktop/activity_mode.hpp`, `desktop/src/activity_mode.cpp`
- Modify: `desktop/CMakeLists.txt` (add `src/activity_mode.cpp`)
- Test: `tests/activity_mode_tests.hpp`, registered in `tests/flow_unit_tests.cpp`

**Interfaces:**
- Produces:
  ```cpp
  namespace rwn::desktop {
  enum class ActivityMode : std::uint8_t { work = 0, rapid = 1, playback = 2 };
  [[nodiscard]] std::string_view activity_mode_name(ActivityMode) noexcept;  // "work" "rapid" "playback"
  class ActivityClassifier {
  public:
      static constexpr std::uint64_t input_window_us = 1'000'000U;
      static constexpr std::uint64_t change_window_us = 1'000'000U;
      static constexpr std::uint32_t continuous_frames = 20;   // in change_window_us
      void input(InputKind kind, bool pressed, std::uint64_t at_us) noexcept;
      void release_all(std::uint64_t at_us) noexcept;
      void frame(bool large_change, std::uint64_t at_us);
      [[nodiscard]] ActivityMode mode(std::uint64_t now_us) const noexcept;
      [[nodiscard]] bool input_active(std::uint64_t now_us) const noexcept;
      // True for a key down, text commit, wheel, or a mouse button down or up.
      [[nodiscard]] static bool discrete(InputKind kind, bool pressed) noexcept;
  };
  // 60 when mode is rapid or playback and capacity_bytes_per_second * 8 >=
  // bitrate_kbps * 1000 * 5 / 2; else 30. Capacity 0 = unknown.
  [[nodiscard]] std::uint32_t paced_frames_per_second(ActivityMode mode, std::uint64_t capacity_bytes_per_second,
                                                      std::uint32_t bitrate_kbps) noexcept;
  }
  ```
- Rules the tests pin:
  - `input_active` = a held mouse button or key, or a discrete input within `input_window_us`.
  - Continuous change = ≥ `continuous_frames` large frames in the last `change_window_us`, and no frame with `large_change == false` in that window.
  - `rapid` = input_active ∧ continuous; `playback` = ¬input_active ∧ continuous; else `work`.

- [ ] **Step 1: Write the failing tests** in `tests/activity_mode_tests.hpp` (namespace `activity_mode_tests`, `RWN_CHECK` style like `hybrid_visual_tests.hpp`). Feed frames at 60 Hz (`16'667` µs apart) unless stated.
  - `starts_in_work`: a new classifier → `mode(0) == work`.
  - `playback_after_a_second_of_video_without_input`: 61 large frames from t = 0 → `mode == playback` at t = 1 s; 10 frames only → `work`.
  - `pointer_moves_are_not_input`: as above plus `input(pointer_move, false, t)` every frame → still `playback`.
  - `a_key_leaves_playback_at_once`: in playback, `input(raw_key, true, t)` → `mode(t) == rapid` (still continuous) at the same t.
  - `rapid_needs_input_and_a_second_of_large_changes`: a key every 200 ms and large frames → `rapid` at 1 s; same input with frames 0.5 s only → `work`.
  - `a_small_change_breaks_the_run`: continuous run, then one `frame(false, t)` → `work` until a full second of large frames passes again.
  - `a_held_button_keeps_input_active`: `pointer_button` down at 0, large frames for 3 s, no other input → `rapid` at 3 s; after button up + 1 s → `playback`.
  - `release_all_clears_held_input`: button and key down, `release_all(t)` → `input_active(t + 1'000'001) == false`.
  - `unbalanced_releases_do_not_wrap`: button up and key up with nothing held → `input_active(2 s) == false`, no wrap (a later down then up returns to inactive after 1 s).
  - `older_timestamps_do_not_underflow`: `input(raw_key, true, 5'000'000)` then `mode(4'000'000)` → `input_active(4'000'000)` true and no crash; `frame` with a timestamp older than the newest is ignored for the window.
  - `fewer_than_twenty_frames_a_second_is_not_continuous`: 15 large frames a second for 3 s, no input → `work`.
  - `pacing_is_sixty_only_with_room`: `paced_frames_per_second(rapid, 0, 4000) == 30`; `(rapid, 1'250'000, 4000) == 60` (10 Mbit/s ≥ 4 Mbit/s × 2.5); `(rapid, 1'249'999, 4000) == 30`; `(playback, 1'250'000, 4000) == 60`; `(work, 10'000'000, 4000) == 30`.

- [ ] **Step 2: Register and run, expect a compile failure**
  Add `#include "activity_mode_tests.hpp"` and one `runner.run("activity: …", activity_mode_tests::…)` per test to `tests/flow_unit_tests.cpp` next to the hybrid tests.
  Run: `cmake --build build/ui --target rwn_flow_unit_tests`
  Expected: FAIL, `rwn/desktop/activity_mode.hpp` not found.

- [ ] **Step 3: Implement** `activity_mode.hpp/.cpp`. Keep the last 1 s of frame timestamps in a `std::deque<std::uint64_t>` (large ones) plus the time of the latest small frame; held counts as `std::uint32_t` clamped at 0.

- [ ] **Step 4: Run and pass**
  Run: `cmake --build build/ui --target rwn_flow_unit_tests && ./build/ui/tests/rwn_flow_unit_tests.exe 2>&1 | grep -E "activity|FAIL|passed"`
  Expected: every `activity:` test passes; no FAIL.

- [ ] **Step 5: Commit** — `feat(desktop): shared activity modes from input and picture changes` (the four files plus the CMake and registration edits).

### Task 2: Controller remembers the link capacity measured while patching

**Files:**
- Modify: `desktop/include/rwn/desktop/hybrid_visual.hpp`, `desktop/src/hybrid_visual.cpp`
- Test: `tests/hybrid_visual_tests.hpp`, registered in `tests/flow_unit_tests.cpp`

**Interfaces:**
- Produces on `HybridVisualController`:
  ```cpp
  // Bytes per second the link delivered while progressive patches filled the
  // flow window (not app-limited); 0 when unknown. Kept until forget_link_capacity().
  [[nodiscard]] std::uint64_t link_capacity_bytes_per_second() const noexcept;
  void forget_link_capacity() noexcept;
  ```
- Rule: in `receipt()`, after `flow_->received`, when the mode is `patching` or `awaiting_patch_ack`, `capacity_ = max(capacity_, flow_->rate_bytes_per_second())`. Video-only receipts never raise it. `invalidate`/new size does not clear it (the link did not change); `forget_link_capacity()` does.

- [ ] **Step 1: Write the failing tests** (Rig + ProgressiveModel as in the existing progressive tests):
  - `capacity_is_learned_while_patching`: run `progressive_moves_from_video_to_exact_through_patches`' setup on a 1 MB/s link model → after exact, `link_capacity_bytes_per_second()` within 20% of 1'000'000.
  - `video_receipts_do_not_raise_capacity`: receipts only while in video mode → `link_capacity_bytes_per_second() == 0`.
  - `forget_clears_capacity`: learned, then `forget_link_capacity()` → 0.
- [ ] **Step 2: Run, expect compile failure** (`link_capacity_bytes_per_second` missing). Run: `cmake --build build/ui --target rwn_flow_unit_tests`
- [ ] **Step 3: Implement** the member `std::uint64_t link_capacity_{}` and the two functions.
- [ ] **Step 4: Run and pass** — `./build/ui/tests/rwn_flow_unit_tests.exe 2>&1 | grep -E "capacity|FAIL"`; expected: the three pass, no FAIL.
- [ ] **Step 5: Commit** — `feat(desktop): remember the link capacity measured while patching`.

### Task 3: Windows stream paces video by activity

**Files:**
- Modify: `desktop-agent/windows_lan_visual.hpp`
- Test: `tests/windows_hybrid_stream_tests.hpp`, registered in `tests/windows_h264_tests.cpp`

**Interfaces:**
- Consumes: Task 1 `ActivityClassifier`, `paced_frames_per_second`, `activity_mode_name`; Task 2 `link_capacity_bytes_per_second`, `forget_link_capacity`.
- Produces:
  ```cpp
  // WindowsVideoTuning: frames_per_second stays the work-mode rate (30);
  // new: std::uint32_t maximum_frames_per_second{60}; the encoder is opened
  // at the maximum, its bitrate = rate controller kbps * maximum / paced fps.
  // WindowsHybridVideo:
  void set_paced_frames_per_second(std::uint32_t fps) noexcept;   // 30 or 60
  [[nodiscard]] std::chrono::microseconds frame_interval() const noexcept;  // of the paced rate
  [[nodiscard]] bool take_back_pressure() noexcept;  // true once after the rate controller cut the bitrate
  // WindowsHybridVisualStream:
  void note_input(desktop::InputKind kind, bool pressed, std::uint64_t at_us);
  void note_release_all(std::uint64_t at_us);
  [[nodiscard]] desktop::ActivityMode activity() const noexcept;   // as of the last pass
  ```
- Rules:
  - On each pass with a fresh capture: `classifier.frame(controller_.mode() == video, now)`.
  - Then paced fps = `paced_frames_per_second(classifier.mode(now), controller_.link_capacity_bytes_per_second(), video_.bitrate_kbps())`.
  - A discrete input in work mode sets `capture_on_input_`. `produce_video` then encodes a fresh frame without waiting for `next_video_at_us_` when ≥ max(8 ms, paced interval / 2) passed since the last encoded frame. The flag clears when that frame goes out.
  - `capture_timeout()` in video mode returns at most the time left to that 8 ms gap while `capture_on_input_` is set.
  - `VideoRateController::on_frame` judges back-pressure against the paced interval. A cut sets the back-pressure flag; the stream then calls `controller_.forget_link_capacity()`.
  - A mode change is reported once through the stream's `Report` as `activity: <name>` (kind `status`).

- [ ] **Step 1: Write the failing tests** in `tests/windows_hybrid_stream_tests.hpp`, using `LinkedSession` and the software encoder factory (`software_encoder()`); feed a changing frame every 16'667 µs of `clock_us`:
  - `a_key_captures_without_waiting_for_the_beat`: work mode, video showing a changing picture paced at 30 fps. Advance to 5 ms after a frame went out, `note_input(raw_key, true, now)`, change the picture at +9 ms → the next video access unit is written at +9 ms (not at +33 ms).
  - `pointer_moves_keep_the_beat`: same with `pointer_move` → the next access unit waits for the 33 ms beat.
  - `rapid_runs_at_sixty_with_room`: link 12.5 MB/s, 1 ms RTT; patch to exact first (learns capacity), then keys every 200 ms and a changing picture for 2 s → in the last second, access units ≥ 55; `activity() == rapid`.
  - `rapid_stays_at_thirty_without_room`: link 1 MB/s, 85 ms RTT, same input → last-second access units ≤ 31.
  - `playback_runs_at_sixty_with_room`: fast link, no input, changing picture 2 s → ≥ 55 in the last second; `activity() == playback`.
  - `encoder_opens_at_the_maximum_with_scaled_bitrate`: a recording factory captures `VideoSettings` → `frames_per_second == 60`; at 30 fps pacing `bitrate_kbps == stream bitrate * 2`; at 60 fps `== stream bitrate`.
  - `a_new_size_keeps_the_scaled_bitrate`: during 30 fps pacing, a new desktop size → the new encoder's settings are again `frames_per_second == 60` and bitrate × 2.
  - `exact_only_ignores_pacing`: no encoder (`no_encoder_falls_back_to_exact_pixels` setup) + keys → the picture still becomes exact, and `capture_timeout()` is never 0 ms in exact mode because of input.
  - `back_pressure_returns_to_thirty`: rapid at 60 on a fast link; reshape the link to 0.5 MB/s → within 2 s, last-second access units ≤ 31 and `link_capacity_bytes_per_second() == 0`.
- [ ] **Step 2: Register and run, expect a compile failure** (`note_input` missing).
  Run: `cmake --build build/ui --target rwn_windows_h264_tests`
- [ ] **Step 3: Implement** in `windows_lan_visual.hpp` per the rules; `settings()` uses `maximum_frames_per_second` and the scaled bitrate (`std::min` against the encoder's 100'000 kbps limit).
- [ ] **Step 4: Run and pass** — `ctest --test-dir build/ui -R windows-h264 --output-on-failure`; expected PASS, including the existing progressive and rate-controller tests.
- [ ] **Step 5: Commit** — `feat(host): pace Windows video by activity mode`.

### Task 4: Windows host hands input to the visual loop

**Files:**
- Modify: `desktop-agent/windows_lan_host.hpp`

**Interfaces:**
- Consumes: Task 3 `note_input`, `note_release_all`.
- Produces: a session-local `struct PendingActivityInput { std::mutex mutex; std::vector<std::tuple<desktop::InputKind, bool, std::uint64_t>> events; bool release_all{}; std::uint64_t release_all_at_us{}; }`.
  - The reader appends `(event.kind, event.pressed, local_now_us())` after a successful `input.receive(…)`, and sets `release_all` on `release_all_input`.
  - The visual loop drains it before `stream.pass`, calling `note_release_all` first, then `note_input` in order.

- [ ] **Step 1: Implement.** There is no unit seam here: the reader and loop are a live session. The stream behavior is pinned by Task 3. Keep the change to the append, the drain, and the `activity:` log line, which goes through the existing visual report to stderr.
- [ ] **Step 2: Build and run the suite**
  Run: `cmake --build build/ui && ctest --test-dir build/ui -j 2 -E "elevated|product-install|schannel"`
  Expected: 100% tests passed (the existing `lanpilot-viewer-windows-progressive`, `windows-h264` and host tests included).
- [ ] **Step 3: Commit** — `feat(host): Windows host feeds input to the activity modes`.

### Task 5: Bench input timing, game scene, phase-1 gate

**Files:**
- Modify: `tests/visual_bench.cpp`

**Interfaces:**
- Consumes: Task 3 `note_input`, `activity()`.
- Produces:
  - `Scene::input`: `enum class SceneInput { none, wheel, drag, keys, game }`, set as follows:

    | Scene | Input |
    |---|---|
    | drag | button down at step 1, `pointer_move` every step, button up after the last step |
    | scroll | `vertical_wheel` every step |
    | typing | `raw_key` down and up each keystroke |
    | animation | none (this is the playback scene) |
    | game (new) | `pointer_button` down and up every 6 steps, `raw_key` down and up every 10 steps |

  - Game picture: `d.plasma(i)`, 60 Hz, 3000 ms.
  - The bench calls `stream.note_input(kind, pressed, clock)` at the step's capture time, for both 0.3.3 / 0.4 runs and the new run.
  - New column `in→show p50/max`: for every step with an input, the time until the Viewer receives a video access unit or a `frame_commit` whose `captured_at_us` ≥ that step, plus `round_trip_us / 2`.
  - New version label `0.5p1` for the stream with activity pacing.
  - The 0.4 rows run the same stream with `note_input` not called, which keeps today's behavior.

- [ ] **Step 1: Implement** the scene inputs, the game scene, the column, and the `0.5p1` run. CLI keeps `old` / `new` / `h264` / `h265`; add `p1` to run only 0.4 and 0.5p1.
- [ ] **Step 2: Run** `./build/ui/tests/rwn_visual_bench.exe h265 p1 > .superpowers/sdd/bench-phase1.txt 2>/dev/null`; read it.
- [ ] **Step 3: Compare against the phase-1 gate.** Expected: every row met. A missed row is a finding: debug it (systematic-debugging) before going on.

  | Row | LAN | direct | relay |
  |---|---|---|---|
  | scroll, drag, game: in→show p50 vs 0.4 | ≥ 10 ms faster | ≥ 10 ms faster | not slower |
  | animation (playback): fps | 60 | 60 | 30 |
  | game: fps | 60 | 60 | 30 |
  | typing: key max, exact ms, text ms | not slower than 0.4 | not slower | not slower |
  | MB, drag / scroll / typing | ≤ 0.4 + 20% | ≤ 0.4 + 20% | ≤ 0.4 + 20% |

  "Not slower" allows the noise measured in 0.4 (±2 ms on latency, ±10% on times).

  The relay in→show target in the spec (≥ 10 ms faster) needs phase 2's moves: relay video stays at 30 fps for want of room. It is checked at the end of phase 2, not here.
- [ ] **Step 4: Commit** — `test(bench): input timing, game scene and the phase-1 gate`, with the bench table pasted in the body.
