# 第 2 階段：搬移（捲動、拖視窗）與粗略版 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 捲動和拖視窗時，Viewer 已有的像素用 `surface_copy` 搬過去，只補邊緣；慢線路上新露出的部分先送 1/4 粗略版，停下再補精確。

**Architecture:** 共用控制器（`desktop/`）在精確補丁流程裡、判定「改動太大要轉影片」之前，先找「整塊平移」：列／行雜湊投票加滑鼠拖曳提示產生候選位移，逐位元組確認最大吻合矩形。找到就送 `surface_copy` 並套用到鏡像，剩下的照補丁送（補丁縮到區塊內真正變的最小矩形）。有物件能力時，提交 ACK 不必等回來就能規劃下一張（最多 4 個未確認提交）。Viewer 在顯示卡上搬像素；粗略版在 CPU 放大後只畫到顯示中的畫面。

**Tech Stack:** C++23, CMake, MSYS2 UCRT64 GCC, D3D11, 自有 LZ4。

**Spec:** `docs/superpowers/specs/2026-12-21-scroll-cache-playback-design.md`（第二節 2.1、2.2、2.5，第四節階段 2）

## Global Constraints

- 新訊息：`surface_copy` = 13（28 bytes：src_surface u8, dst_surface u8, reserved u16, src_x, src_y, dst_x, dst_y, width, height 皆 u32）；`lz4_coarse_rect` = 15（lz4_rect 欄位＋縮小倍數 u8，這一版固定 4）。類型 14（`lz4_xor_rect`）留給第 3 階段，這階段不定義。
- 新能力位元 `visual_capability_objects = 1 << 4`，必須同時協商好 progressive；沒協商就收到 13／15 → 協定錯誤，結束連線。`copy_rect`（5）維持不允許。
- 平面 0 = 精確畫面；目的地是平面 0 時，搬完把目的區塊同步到顯示中的畫面。平面 1（快取）是第 4 階段：這階段編碼、解碼都只接受 0→0。
- 確認：「新畫面 (x, y) = 鏡像 (x − dx, y − dy)」逐位元組成立的最大矩形，面積要達變動範圍的 25% 才採用；投票票數要達該範圍高度（或寬度）的 25%。
- 移動停下（安靜 150 ms）後照 0.4 補成精確畫面；被搬移的內容從頭到尾都精確。
- 粗略版：每邊縮 4 倍（平均），Viewer 雙線性放大，只畫到顯示中的畫面，不寫進精確畫面。
- 高頻操作模式不做物件偵測。Windows 和 Mac 共用同一套演算法（偵測在 `desktop/`）；Mac 接線不在這份計畫。
- 每次提交照 0.4 用 SHA-256 比對，不合就全部重補。

## Review Focus

- 重疊的搬移（捲動 6 px，來源和目的大半重疊）：鏡像、測試 Viewer、D3D11 都要先複製出來再寫回，結果和「一次搬完」相同。
- 移動和補丁交錯：補丁寫到線上後才搬移，搬移後的補丁以搬移後的鏡像為準；TCP 順序 = 鏡像順序。
- 多個未確認提交時收到的是較新的 ACK（測試 Viewer 只回最新一個）：要接受並丟掉更舊的；摘要不合仍要整個重來。
- 鏡像未知（新連線、新尺寸、復原後）時絕不搬移。
- 粗略版區塊停下後一定要補成精確，提交前顯示中的畫面 = 精確畫面。

---

### Task 1: 協定：surface_copy、lz4_coarse_rect、物件能力

**Files:**
- Modify: `desktop/include/rwn/desktop/desktop.hpp`, `desktop/src/desktop.cpp`
- Modify: `desktop-agent/windows_lan_visual.hpp`（主機提供 objects）
- Test: `tests/visual_negotiation_tests.hpp`（或其所在的協定測試）

**Interfaces:**
- Produces:
  - `VisualMessageType::surface_copy = 13`, `VisualMessageType::lz4_coarse_rect = 15`
  - `inline constexpr std::uint32_t visual_capability_objects = 1U << 4U;`（加進 `visual_capabilities_known`）
  - `struct VisualSurfaceCopy { std::uint8_t src_surface{}, dst_surface{}; std::uint32_t src_x{}, src_y{}, dst_x{}, dst_y{}, width{}, height{}; }`；`encode_visual_surface_copy`、`decode_visual_surface_copy`（另帶 surface_width/height 檢查用的 `validate_visual_surface_copy(copy, surface_width, surface_height)`）
  - `struct VisualLz4CoarseRect { surface_width, surface_height, x, y, width, height (目的，≤ 64×64), scale (=4), lz4 }`；`encode_/decode_visual_lz4_coarse_rect`、`decode_visual_lz4_coarse_pixels(rect)`（回傳 ceil(w/4)×ceil(h/4) 的 BGRA）、`upscale_coarse_pixels(rect, source)`（雙線性，回傳 w×h BGRA）、`downscale_coarse_block(frame, DirtyTileRect, scale)`（平均）
  - `visual_message_allowed(mode, type, negotiated)`：13、15 只在 objects 且 progressive 都協商時允許
  - `negotiate_visual_capabilities`：objects 沒有 progressive 時拿掉
  - `visual_answer_for(h265, h264, progressive, objects = false)`
  - `windows_host_visual_offer` 加上 objects

- [ ] Step 1: 寫失敗測試：`surface_copy_round_trips`、`surface_copy_rejects_cache_surface`（src 或 dst = 1 被拒）、`surface_copy_rejects_wrong_size`（27、29 bytes）、`coarse_rect_round_trips_and_upscales`（16×16 單色 → 64×64 同色；scale ≠ 4 被拒）、`objects_need_progressive`（offer objects|progressive、answer 只有 objects → 結果沒有 objects）、`objects_messages_need_objects`（只有 progressive 時 13、15 不允許；兩者都有時允許；copy_rect 永遠不允許）。
- [ ] Step 2: 跑測試看失敗（編譯錯誤或 FAIL）。
- [ ] Step 3: 實作。`validate_visual_message_payload` 認得 13、15；訊息類型上限改成 15，但 14 仍是未知類型（拒絕）。
- [ ] Step 4: 跑 `rwn_flow_unit_tests` 和協定測試，全部通過。
- [ ] Step 5: Commit `feat(protocol): surface_copy and coarse patches behind the objects capability`

### Task 2: 補丁器：最小補丁矩形、套用搬移、粗略版延後

**Files:**
- Modify: `desktop/include/rwn/desktop/progressive_patcher.hpp`, `desktop/src/progressive_patcher.cpp`
- Test: `tests/hybrid_visual_tests.hpp`（patcher 測試旁）, `tests/flow_unit_tests.cpp`

**Interfaces:**
- Produces（`ProgressivePatcher`）：
  - 補丁矩形改成「區塊內與鏡像不同的像素的最小矩形」（鏡像未知的區塊仍是整塊）。
  - `[[nodiscard]] bool mirror_known() const noexcept`：每個區塊都已知。
  - `[[nodiscard]] const std::vector<std::byte>& mirror() const noexcept`（寬 × 4 bytes 一列）。
  - `void apply_copy(const VisualSurfaceCopy& copy)`：鏡像內搬移（可重疊）；完全落在目的地內的區塊 shown = true；碰到目的地的區塊丟掉快取的 LZ4。
  - `struct Residual { std::uint64_t pixels{}; std::size_t bytes{}; }`；`[[nodiscard]] Residual residual() const`：這次規劃中「自上次規劃後有變、且與鏡像不同」的區塊，其補丁矩形的像素數與 LZ4 位元組數。
  - `void defer_urgent()`：把 residual 的區塊改成延後（不送精確補丁、要送粗略版）。
  - `[[nodiscard]] std::optional<VisualLz4CoarseRect> take_coarse()`：延後且還沒送粗略版的區塊；shown 保持 false。
  - `void release_deferred() noexcept`；`[[nodiscard]] bool has_deferred() const noexcept`。
  - 延後的區塊在 `complete()` 之前一定會被補成精確（release 後 take_patch 送出）。

- [ ] Step 1: 失敗測試：`patches_are_the_changed_pixels_only`（64×64 區塊只改 3×2 → 補丁 3×2）、`copy_moves_the_mirror_like_the_viewer`（重疊搬移 dy = −6 後鏡像等於逐列搬移的結果；完全覆蓋的區塊 restore 不再出現）、`copy_then_plan_leaves_the_edge`（畫面整體上移 6 px，apply_copy 後 residual 只剩底部 6 列）、`deferred_blocks_go_coarse_then_exact`（defer → take_coarse 有、take_patch 沒有、complete false；release → take_patch 補齊、complete true、鏡像等於畫面）。
- [ ] Step 2: 看失敗。
- [ ] Step 3: 實作。
- [ ] Step 4: 跑 `rwn_flow_unit_tests`，含既有 patcher 測試全部通過。
- [ ] Step 5: Commit `feat(desktop): tight patch rectangles, mirror copies and deferred coarse blocks`

### Task 3: 移動偵測

**Files:**
- Create: `desktop/include/rwn/desktop/move_finder.hpp`, `desktop/src/move_finder.cpp`（加進 `desktop/CMakeLists.txt`）
- Test: `tests/move_finder_tests.hpp`, `tests/flow_unit_tests.cpp`

**Interfaces:**
- Produces:
  - `struct MoveHint { std::int32_t dx{}, dy{}; }`
  - `[[nodiscard]] std::optional<VisualSurfaceCopy> find_move(std::span<const std::byte> mirror, const RawFrame& latest, std::span<const MoveHint> hints)`：鏡像與 latest 同尺寸（鏡像一列 = 寬 × 4 bytes）。
  - 變動範圍：與鏡像不同的 64 px 區塊的外框。
  - 候選：hints；列雜湊投票（範圍切成 256 px 寬的段，每段每列一個雜湊，出現超過 4 次的雜湊不投）得 dy；行雜湊投票（256 px 高的段）得 dx；票數 ≥ 範圍高（寬）的 25%。
  - 確認：以 8 px 寬 × 1 列為格，比對新畫面格與鏡像位移後的格，用直方圖法找最大全吻合矩形；面積 ≥ 變動範圍的 25%，且 (dx, dy) ≠ (0, 0)；多個候選取面積最大的。回傳 0→0 平面的 copy（src = dst − (dx, dy)）。

- [ ] Step 1: 失敗測試：`finds_a_vertical_scroll`（文字狀雜訊區上移 6 px、底部新內容 → dy = −6，矩形覆蓋區域大部分）、`finds_a_horizontal_scroll`、`finds_a_drag_from_the_hint`（視窗在照片背景上移 (5, 2)，提示 (5, 2) → 找到；提示 (9, 9) → 沒有）、`finds_a_drag_from_its_rows`（無提示、純垂直拖動 → 找到）、`no_move_for_a_new_picture`（整張換雜訊 → nullopt）、`no_move_when_nothing_changed`、`a_wrong_hint_is_never_taken`（提示和真正位移不同時只回傳確認過的）。
- [ ] Step 2: 看失敗。
- [ ] Step 3: 實作。
- [ ] Step 4: 測試通過。
- [ ] Step 5: Commit `feat(desktop): find scrolled and dragged blocks by row hashes and verification`

### Task 4: 控制器：先搬再補、未確認提交管線、粗略版

**Files:**
- Modify: `desktop/include/rwn/desktop/hybrid_visual.hpp`, `desktop/src/hybrid_visual.cpp`
- Test: `tests/hybrid_visual_tests.hpp`, `tests/flow_unit_tests.cpp`

**Interfaces:**
- Consumes: Task 2、3。
- Produces:
  - `HybridVisualPolicy::objects`（需要 progressive）。
  - `void HybridVisualController::hint_pointer(std::int32_t x, std::int32_t y, bool dragging)`：拖曳中時，提示 = 這次位置 − 上次規劃時的位置。
  - `void HybridVisualController::set_object_detection(bool)`（預設 true；高頻操作模式關掉）。
  - `HybridVisualMetrics::surface_copies`, `coarse_blocks`。
- 行為：
  - 精確／補丁／等 ACK 模式中有新內容時，先照 0.4 判斷；判成太大、且 objects、偵測開著、鏡像全已知 → `find_move`（提示：拖曳位移、上一個 200 ms 內的位移）。找到 → 寫 `surface_copy`、`apply_copy`、規劃、檢查 residual：像素 ≤ rect_ratio_ppm × 畫面、LZ4 ≤ rect_bytes 才留在補丁；否則照舊轉影片。
  - 移動中（找到移動的那次規劃）residual 的 LZ4 > 每張預算（`flow` 速率 × 1/30 s；速率未知則不粗略）→ `defer_urgent`；`pump_patches` 先 restore、再粗略版、再精確補丁。安靜 ≥ quiet_interval_us → `release_deferred`。
  - 有 objects 時，等 ACK 中也可以規劃新的一張（最多 4 個未確認提交）；收到符合任一未確認提交的 ACK：比對摘要、丟掉它和更舊的、更新精確畫面編號；全部確認且沒有補丁要送 → exact。逾時看最舊的一個。沒有 objects 時行為和 0.4 一樣。

- [ ] Step 1: 失敗測試（用既有的測試 Viewer／連線模型，或 hybrid_visual_tests 的 fake wire）：`a_scroll_is_copied_not_sent_as_video`（exact 後上移 6 px → 一則 surface_copy、沒有影片、Viewer 精確）、`a_drag_uses_the_pointer_hint`、`no_moves_without_objects`（只有 progressive → 照舊轉影片）、`no_moves_while_detection_is_off`、`a_big_residual_still_goes_to_video`、`commits_pipeline_with_objects`（等 ACK 中下一張就規劃；較新的 ACK 收下）、`a_digest_mismatch_still_starts_over`、`slow_links_get_coarse_then_exact`（低速率下移動 → coarse，安靜後 commit 且 Viewer 精確）。
- [ ] Step 2: 看失敗。
- [ ] Step 3: 實作。
- [ ] Step 4: `rwn_flow_unit_tests` 全過。
- [ ] Step 5: Commit `feat(desktop): copy moved blocks before patching, pipeline commits`

### Task 5: Viewer 與測試 Viewer

**Files:**
- Modify: `viewer/d3d11_renderer.hpp`, `viewer/d3d11_renderer.cpp`, `viewer/main.cpp`
- Modify: `tests/windows_hybrid_stream_tests.hpp`（ModelViewer）

**Interfaces:**
- Produces:
  - `D3D11Nv12Renderer::copy_exact(const desktop::VisualSurfaceCopy&)`：經暫存材質搬移（重疊安全），目的區塊同步到 working。
  - `D3D11Nv12Renderer::coarse_shown(x, y, width, height, std::span<const std::byte> bgra)`：只寫 working。
  - main.cpp：13、15 是 progressive step（同一批次、同一個 epoch 規則），`visual_answer_for(..., true, true)`；鏡像剛建立（fresh）時收到搬移 → 要求復原。
  - ModelViewer：`objects` 旗標；13 搬 exact 與 shown；15 放大後只寫 shown；計數 `copies`、`coarse`。

- [ ] Step 1: ModelViewer 測試：`model_viewer_copies_overlapping_rows`（重疊搬移結果正確）、`model_viewer_rejects_objects_messages_without_objects`。
- [ ] Step 2: 看失敗。
- [ ] Step 3: 實作 Viewer 與 ModelViewer。
- [ ] Step 4: 建置整個專案（含 viewer），全部測試通過。
- [ ] Step 5: Commit `feat(viewer): apply surface copies and coarse patches`

### Task 6: Windows 主機接線

**Files:**
- Modify: `desktop-agent/windows_lan_visual.hpp`, `desktop-agent/windows_lan_host.hpp`
- Test: `tests/windows_hybrid_stream_tests.hpp`, `tests/windows_h264_tests.cpp`

**Interfaces:**
- Produces:
  - `WindowsHybridVisualStream::use_objects()`（需先 use_progressive；policy.objects = true）。
  - `WindowsHybridVisualStream::note_pointer(std::int32_t x, std::int32_t y)`：搭配 activity 的「按住按鈕」轉成 `hint_pointer(x, y, dragging)`。
  - 高頻操作模式 → `set_object_detection(false)`，其他模式 true。
  - 主機：協商有 objects → `stream.use_objects()`；每次 pass 前把 `capture.separate_pointer()` 的位置交給 `note_pointer`。

- [ ] Step 1: 失敗測試：`objects_scroll_sends_copies`（LinkedSession，上移 → surface_copy、沒有影片）、`rapid_mode_skips_detection`、`pointer_drag_hint_reaches_the_controller`。
- [ ] Step 2: 看失敗。
- [ ] Step 3: 實作。
- [ ] Step 4: 全部測試通過。
- [ ] Step 5: Commit `feat(host): Windows host copies moved blocks`

### Task 7: 量測台與第 2 階段門檻

**Files:**
- Modify: `tests/visual_bench.cpp`

- [ ] Step 1: 新版本 `0.5p2`（objects），CLI `p2` = 0.4 與 0.5p2；`surface_copy`、`lz4_coarse_rect` 算進 exact_step；拖曳場景每步把滑鼠位置（視窗標題列上一點，隨視窗移動）交給 `note_pointer`；新增 `hscroll` 場景（文字每步左移 3 px）。
- [ ] Step 2: `./build/ui/tests/rwn_visual_bench.exe h265 p2 > .superpowers/sdd/bench-phase2.txt`
- [ ] Step 3: 對照門檻（H.265，和 0.4 比）：
  - 拖曳、捲動（垂直、水平）in→show p50：三種線路都快 ≥ 10 ms。
  - 捲動（垂直、水平）、拖曳傳輸量：區網、直連 ≤ 0.4 的 50%；中繼不多於 0.4。
  - 停下到整張精確（exact ms）不比 0.4 慢；打字不比 0.4 慢。
  沒過就照 systematic-debugging 找原因，修完重跑；做不到的寫進帳本 Ruling。
- [ ] Step 4: Commit `test(bench): phase-2 moves` 並附上結果表。
