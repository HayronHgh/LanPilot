#pragma once

// The host's mirror of the Viewer's retained exact picture, and the work
// that brings it to the latest capture: 64 px blocks either restored (the
// mirror already holds them; the Viewer copies them from its retained exact
// picture onto what it shows) or patched (sent as LZ4, applied to both).
// Patches go in order: blocks that changed since the previous plan first,
// then others the Viewer still shows an older picture in, then the ones that
// only sharpen what video showed; the cheapest first among each (text and
// flat areas before photographs).
//
// The mirror changes as patches are taken: TCP delivers them in order, so a
// patch handed to the wire is one the Viewer will apply. Anything that could
// make the two differ (a gap, a recovery request, a new session) must
// invalidate() it.

#include "rwn/core/content_hash.hpp"
#include "rwn/desktop/hybrid_visual.hpp"
#include "rwn/desktop/pixel_batch.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

namespace rwn::desktop {

class ProgressivePatcher {
public:
    static constexpr std::uint32_t block_size = 64;

    // Compares `latest` with the mirror. No mirror or another size: a new
    // mirror of unknown content (every block is patched, none restored).
    void plan(std::shared_ptr<const RawFrame> latest, std::uint64_t frame_id);
    // `latest` against the last planned frame with the selector's limits,
    // bytes counted as the LZ4 of the blocks it touches. No plan or another
    // size: ratio_exceeded.
    [[nodiscard]] HybridRectDecision judge(const RawFrame& latest, std::uint32_t maximum_dirty_ratio_ppm,
                                           std::uint32_t maximum_rectangles, std::size_t maximum_bytes) const;
    // Blocks the mirror holds as planned but the Viewer does not show
    // exactly (video covered them), as row runs; they count as shown after.
    [[nodiscard]] std::vector<DirtyTileRect> take_restores();
    // The next patch; its pixels are in the mirror from now on.
    [[nodiscard]] std::optional<VisualLz4Rect> take_patch();
    // The next patches as one batch: at most 16 blocks and about 16 KiB, so
    // a slow link is not held long; blocks of the latest change are not mixed
    // with older ones. Their pixels are in the mirror from now on.
    [[nodiscard]] std::optional<VisualPixelBatch> take_batch();
    // Patches will go as batches: blocks are ordered and counted by their
    // estimated cost and not packed as LZ4 while planning.
    void set_coded(bool coded) noexcept { coded_ = coded; }
    // No video ever covers the picture: a block whose turn did not come before
    // the next plan is ordered with what changed since, and counts as half as
    // expensive for every plan it missed. By cost alone the most expensive
    // ones would stand still for as long as the rest changes; small changes (a
    // letter) stay ahead.
    void set_takes_turns(bool on) noexcept { takes_turns_ = on; }
    // What `latest` changes against the last planned frame, as exact pixels
    // (estimated bytes), and the part of it in expensive blocks. No plan or
    // another size: everything.
    struct ChangeCost {
        std::uint64_t bytes{};
        std::uint64_t expensive{};
    };
    [[nodiscard]] ChangeCost change_cost(const RawFrame& latest) const;
    // Video covered the whole picture; `frame` is the capture its last picture
    // was made from (none: not known).
    void video_shown(std::shared_ptr<const RawFrame> frame = {}) noexcept;
    // What the Viewer shows once it applied everything taken so far is the
    // planned frame, sharp or not; until then it is parts of two pictures.
    [[nodiscard]] bool picture_whole() const noexcept;
    // Every block is in the mirror as planned and shown exactly.
    [[nodiscard]] bool complete() const noexcept;
    [[nodiscard]] std::uint64_t planned_frame_id() const noexcept { return planned_frame_id_; }
    [[nodiscard]] const std::shared_ptr<const RawFrame>& planned_frame() const noexcept { return planned_; }
    [[nodiscard]] core::Sha256Digest mirror_digest() const;
    void invalidate() noexcept;
    [[nodiscard]] bool has_mirror() const noexcept { return has_mirror_; }
    [[nodiscard]] std::uint32_t width() const noexcept { return width_; }
    [[nodiscard]] std::uint32_t height() const noexcept { return height_; }

    // ---- Objects (phase 2) ----
    // Every block of the mirror holds what the Viewer holds.
    [[nodiscard]] bool mirror_known() const noexcept;
    // The mirror, width * 4 bytes a row.
    [[nodiscard]] const std::vector<std::byte>& mirror() const noexcept { return mirror_; }
    // The Viewer applies `copy` (plane 0 to 0): the mirror does the same, as
    // if the source were read whole before writing. Blocks wholly inside the
    // destination are shown; the rest keep their state. Plan again after it.
    void apply_copy(const VisualSurfaceCopy& copy);
    // What this plan must still send for the blocks that changed since the
    // last plan: their patch rectangles' pixels and bytes (LZ4, or estimated
    // when coded, then also the part in expensive blocks).
    struct Residual {
        std::uint64_t pixels{};
        std::size_t bytes{};
        std::size_t expensive{};
    };
    [[nodiscard]] Residual residual() const;
    // Those blocks wait for release_deferred(); take_coarse() gives their
    // 1/4 picture once (again after they change).
    void defer_urgent();
    [[nodiscard]] std::optional<VisualLz4CoarseRect> take_coarse();
    void release_deferred() noexcept;
    [[nodiscard]] bool has_deferred() const noexcept;

private:
    struct Block {
        DirtyTileRect rect;
        // The mirror holds what the Viewer's retained exact picture holds.
        bool known{};
        // ... and the Viewer shows it.
        bool shown{};
        // What the Viewer shows here is from before the planned frame (or
        // not known): the picture is torn until it is replaced.
        bool stale{true};
        // The mirror differs from the plan here.
        bool differs{};
        bool urgent{};
        // The pixels of the block that differ from the mirror (the whole block
        // when the mirror is unknown there), and their LZ4 (valid while
        // `differs`; coded: made only when taken).
        DirtyTileRect patch;
        std::vector<std::byte> lz4;
        // `patch` and `cost` hold for the plan and the mirror as they are.
        bool ready{};
        // Bytes to send: the LZ4's, or the estimate when coded.
        std::size_t cost{};
        // Waits for release_deferred(); its 1/4 picture was sent.
        bool deferred{};
        bool coarse_sent{};
        // Plans in a row replaced before its turn (set_takes_turns).
        std::uint32_t missed{};
    };

    // The block's patch rectangle and its LZ4 against the mirror now.
    void refresh(Block& block, const RawFrame& frame) const;
    // The block's patch enters the mirror; it is known, shown and not stale.
    void take(Block& block, const RawFrame& frame);

    std::uint32_t width_{};
    std::uint32_t height_{};
    std::vector<std::byte> mirror_;
    bool has_mirror_{};
    std::vector<Block> blocks_;
    std::shared_ptr<const RawFrame> planned_;
    // The capture video showed since the last plan: what the next plan's
    // changes are counted from.
    std::shared_ptr<const RawFrame> video_;
    std::uint64_t planned_frame_id_{};
    std::vector<std::size_t> order_;
    std::size_t next_{};
    bool coded_{};
    bool takes_turns_{};
};

}  // namespace rwn::desktop
