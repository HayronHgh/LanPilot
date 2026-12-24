#pragma once

// The hybrid visual representation policy every host uses: H.264 while the
// screen moves, a full exact snapshot once it has been quiet, then exact
// RAW_RECT transactions for small changes, and back to video (STATE_RESET +
// IDR, then a cooldown) when a change is too large or anything goes wrong.
//
// One implementation for the Mac and the Windows host. The platform supplies
// small parts through the interfaces below: the exact source (latest
// capture, its snapshot, the dirty-rectangle candidate against the exact
// base), the video producer's controls, the wire, the clock and the
// diagnostics sink. Platform differences are parameters (HybridVisualPolicy),
// never a second code path.

#include "rwn/desktop/desktop.hpp"
#include "rwn/desktop/visual_trace.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace rwn::desktop {

// The latest capture as the exact source sees it. `content_frame_id` is the
// last frame whose pixels differed; `updated_at_us` when that was seen.
struct HybridSourceState {
    std::uint64_t frame_id{};
    std::uint64_t content_frame_id{};
    std::uint64_t captured_at_us{};
    std::uint64_t updated_at_us{};
    std::uint32_t width{};
    std::uint32_t height{};
};

// A full exact copy of the latest capture (packed BGRA8). Taking it reserves
// it as the pending exact target until promoted or invalidated.
struct HybridExactSnapshot {
    std::uint64_t frame_id{};
    std::uint64_t content_frame_id{};
    std::uint64_t captured_at_us{};
    std::uint64_t source_updated_at_us{};
    std::uint64_t readback_us{};
    std::uint32_t width{};
    std::uint32_t height{};
    std::uint32_t row_stride{};
    std::vector<std::byte> bgra;
};

enum class HybridRectDecision {
    not_ready,
    unchanged,
    selected,
    ratio_exceeded,
    rectangle_count_exceeded,
    byte_limit_exceeded,
};

// The latest capture against the exact base, as RAW_RECT rectangles when
// the selector takes it.
struct HybridRectCandidate {
    HybridRectDecision decision{HybridRectDecision::not_ready};
    std::uint64_t base_frame_id{};
    std::uint64_t target_frame_id{};
    std::uint64_t content_frame_id{};
    std::uint64_t captured_at_us{};
    std::uint64_t compare_us{};
    std::uint64_t readback_us{};
    std::uint32_t dirty_tiles{};
    std::uint32_t dirty_ratio_ppm{};
    std::uint32_t merged_rectangles{};
    std::size_t packed_bytes{};
    std::vector<VisualRawRect> rectangles;
};

// The exact source: Mac (Metal tile analyzer) or Windows (CPU tile diff).
// Called from the host's visual loop only.
class HybridExactSource {
public:
    virtual ~HybridExactSource() = default;
    [[nodiscard]] virtual std::optional<HybridSourceState> latest_source_state() const = 0;
    // Throws std::logic_error when there is no latest capture or a target is
    // already pending.
    [[nodiscard]] virtual HybridExactSnapshot snapshot_latest_source() = 0;
    // The latest capture against exact base `base_frame_id`: dirty 16 px
    // tiles, their ratio (ppm of all tiles), the merged rectangles and their
    // bytes, judged against the three limits. With `reserve_target` a
    // selected candidate carries its rectangles and becomes the pending
    // target. not_ready when the base is not `base_frame_id`, there is
    // nothing newer, or (reserving) a target is already pending.
    [[nodiscard]] virtual HybridRectCandidate evaluate_latest_rect(
        std::uint64_t base_frame_id, std::uint32_t maximum_dirty_ratio_ppm, std::uint32_t maximum_rectangles,
        std::size_t maximum_packed_bytes, bool reserve_target) = 0;
    // The pending target `frame_id` becomes the exact base. False when it is
    // not the pending target.
    // The latest capture against the pending target (the snapshot on its
    // way), judged like evaluate_latest_rect without reserving anything.
    // not_ready when there is no pending target or nothing newer; a source
    // that cannot judge it keeps the default.
    [[nodiscard]] virtual HybridRectCandidate evaluate_latest_against_pending(
        std::uint32_t /*maximum_dirty_ratio_ppm*/, std::uint32_t /*maximum_rectangles*/,
        std::size_t /*maximum_packed_bytes*/) {
        return {};
    }
    // The latest capture itself (progressive patches read their blocks from
    // it); a source that cannot hand it out keeps the default.
    [[nodiscard]] virtual std::shared_ptr<const RawFrame> latest_frame() const { return {}; }
    [[nodiscard]] virtual bool promote_pending_exact(std::uint64_t frame_id) = 0;
    // No exact base and no pending target any more.
    virtual void invalidate_exact_base() noexcept = 0;
    // The picture a video refine was asked for (mark_refined), and the
    // latest capture judged against it like evaluate_latest_rect, without
    // reserving anything: a small change since (a caret) needs no new
    // refine, the video already carries it. not_ready without one; a source
    // that cannot judge it keeps the defaults (every change refines).
    virtual void mark_refined() {}
    [[nodiscard]] virtual HybridRectCandidate evaluate_latest_against_refined(
        std::uint32_t /*maximum_dirty_ratio_ppm*/, std::uint32_t /*maximum_rectangles*/,
        std::size_t /*maximum_packed_bytes*/) {
        return {};
    }
};

struct HybridEncoderQueue {
    std::uint64_t in_flight_current{};
    std::uint64_t encoded_queue_current{};
    std::uint64_t stale_epoch_drops{};
};

// The video producer's controls. lock()/unlock() hold off a submission for
// the length of a representation change (the Mac's submission gate; a host
// that encodes on the visual loop itself needs no lock).
class HybridVideoControl {
public:
    virtual ~HybridVideoControl() = default;
    virtual void lock() = 0;
    virtual void unlock() = 0;
    virtual void set_submissions_enabled(bool enabled) = 0;
    virtual void set_liveness_enabled(bool enabled) = 0;
    // The next submitted frame is an IDR.
    virtual void force_next_idr() = 0;
    // The representation epoch is now `epoch`: video of older epochs is
    // dropped from here on, and new video carries it.
    virtual void publish_epoch(std::uint64_t epoch) = 0;
    // Once, after the quiet gate, instead of a snapshot the link cannot
    // carry in time: encode the latest picture again at a higher quality.
    // A producer without it keeps the default (the policy never asks it).
    virtual void request_refine() {}
    [[nodiscard]] virtual HybridEncoderQueue queue() const = 0;
};

// Writes one RWV2 message; `flush` false defers flushing to flush().
class HybridVisualWire {
public:
    virtual ~HybridVisualWire() = default;
    virtual void write(VisualMessageType type, std::uint8_t flags, std::uint64_t epoch, std::uint64_t frame_id,
                       std::uint64_t captured_at_us, std::span<const std::byte> payload, bool flush) = 0;
    virtual void flush() = 0;
};

// The policy's numbers. Both hosts use the defaults; a platform that needs
// other values changes them here, never with a second code path.
struct HybridVisualPolicy {
    // Transition timing guards, not RAW_RECT selector thresholds: a source
    // has to stay unchanged for the quiet gate before snapshot work starts,
    // and a return to video gets a dwell window so it does not at once
    // re-enter the same expensive snapshot transaction.
    std::uint64_t quiet_interval_us{150'000U};
    std::uint64_t reentry_cooldown_us{500'000U};
    std::uint64_t snapshot_ack_timeout_us{1'000'000U};
    // When nonzero, a snapshot's ACK may also take as long as its bytes need
    // at this rate (the buffered tail on a slow link, then the Viewer's
    // digest and upload): the timeout is the larger of the two. Zero keeps
    // the fixed timeout (the Mac's LAN behaviour).
    std::uint64_t snapshot_ack_bytes_per_second{0U};
    // A snapshot whose ACK did not come in time doubles the next one's
    // timeout, up to this; an ACK that comes makes it short again. A Viewer
    // that always needs longer than the timeout would otherwise never have
    // an exact picture, and get the whole picture again and again.
    std::uint64_t snapshot_ack_timeout_max_us{8'000'000U};
    std::uint64_t rect_ack_timeout_us{100'000U};
    // Slow links (a relay, a VPN). The defaults turn all of it off: the
    // Mac's LAN behaviour.
    //
    // A change while a snapshot is quiescing or on the wire that the
    // RAW_RECT selector takes against it keeps the snapshot: it commits and
    // the difference follows as RAW_RECT. Only a larger change cancels it.
    // Without it any change cancels a snapshot not yet sent.
    bool snapshot_survives_small_changes{};
    // Consecutive snapshot cancels double the re-entry cooldown up to this;
    // a committed snapshot starts again at reentry_cooldown_us. Equal to
    // reentry_cooldown_us: no backoff.
    std::uint64_t reentry_cooldown_max_us{500'000U};
    // When nonzero, a snapshot that would take longer than this on the link
    // (its bytes at the rate the visual wire was measured at) is not sent:
    // one that is on the wire is given up as soon as its bytes so far show
    // it, and at each quiet gate after a change the video producer refines
    // the picture instead (request_refine). A measurement older than
    // link_estimate_lifetime_us is taken again by the next snapshot, so a
    // link that became fast gets exact pixels again.
    std::uint64_t snapshot_transfer_limit_us{0U};
    std::uint64_t link_estimate_lifetime_us{30'000'000U};
    std::uint64_t status_interval_us{1'000'000U};
    // No video at all: every resync goes to a new snapshot.
    bool exact_only{};
    // Exact RAW_RECT transactions after a snapshot.
    bool raw_rect{};
    // Progressive exact patches (the Viewer negotiated
    // visual_capability_progressive): a mirror of the Viewer's retained exact
    // picture is brought to the latest capture in LZ4 blocks instead of a
    // full snapshot or RAW_RECT. Needs the source's latest_frame() and the
    // bytes_written port.
    bool progressive{};
    // Objects (the Viewer negotiated visual_capability_objects; needs
    // progressive): a block that moved is copied (surface_copy) instead of
    // turning the change into video, a slow link gets coarse patches while
    // things move (not without video, see without_video), and commits do not
    // wait for the previous ACK.
    bool objects{};
    // Coded batches (the Viewer negotiated visual_capability_coded; needs
    // progressive): patches go as pixel_batch, and a large change goes as
    // video only when its exact pixels would cost the link too much.
    bool coded{};
    // Whole pictures (the Viewer negotiated visual_capability_whole_pictures;
    // needs progressive): the message that makes a patched picture whole is
    // marked, and a picture is finished before the next one starts unless it
    // takes longer than whole_picture_limit_us.
    bool whole_pictures{};
    std::uint64_t whole_picture_limit_us{250'000U};
    std::uint32_t rect_ratio_ppm{default_raw_rect_selector_ratio_ppm};
    std::uint32_t rect_count{default_raw_rect_selector_count};
    std::size_t rect_bytes{default_raw_rect_selector_bytes};

    // The defaults, with the selector opened up to the protocol's limits when
    // exact-only (there is no video to fall back to).
    [[nodiscard]] static HybridVisualPolicy defaults(bool exact_only, bool raw_rect) noexcept;
};

enum class HybridVisualMode : unsigned {
    video = 0,
    quiescing = 1,
    sending = 2,
    awaiting_ack = 3,
    exact = 4,
    awaiting_rect_ack = 5,
    patching = 6,
    awaiting_patch_ack = 7,
};

// Counters and per-interval samples, read by the host's metrics line.
struct HybridVisualMetrics {
    std::uint64_t metrics_started_at_us{};
    std::uint64_t rect_transactions{};
    std::uint64_t rect_cancels{};
    std::uint64_t rect_superseded_sources{};
    std::uint64_t representation_switches{};
    std::uint64_t rect_bytes{};
    std::vector<double> rect_compare_ms;
    std::vector<double> rect_readback_ms;
    std::vector<double> rect_wire_ms;
    std::vector<double> rect_ack_ms;
    std::uint64_t rect_residency_started_at_us{};
    std::uint64_t rect_residency_accumulated_us{};
    std::uint64_t snapshot_chunks{};
    std::uint64_t snapshot_bytes{};
    std::uint64_t snapshot_attempts{};
    std::uint64_t snapshot_cancels{};
    std::uint64_t snapshot_cooldown_entries{};
    std::uint64_t snapshot_reentry_not_before_us{};
    std::uint64_t stale_snapshot_acks{};
    // Snapshots given up because the link was too slow for them, and the
    // video refines sent instead.
    std::uint64_t slow_link_snapshot_aborts{};
    std::uint64_t video_refines{};
    // The visual wire's measured rate (bytes per second); 0 when unknown.
    std::uint64_t link_bytes_per_second{};
    std::vector<double> snapshot_readback_ms;
    std::vector<double> snapshot_wire_ms;
    std::vector<double> snapshot_ack_ms;
    std::vector<double> snapshot_quiet_to_exact_ms;
    // Progressive patches.
    std::uint64_t patch_blocks{};
    std::uint64_t patch_bytes{};
    std::uint64_t restore_rects{};
    std::uint64_t patch_commits{};
    std::uint64_t patch_digest_mismatches{};
    // Whole pictures: marked, and given up for a newer capture half done.
    std::uint64_t whole_pictures{};
    std::uint64_t unfinished_pictures{};
    // Objects.
    std::uint64_t surface_copies{};
    std::uint64_t coarse_blocks{};
    // Coded batches, and large changes sent as exact pixels.
    std::uint64_t patch_batches{};
    std::uint64_t exact_changes{};
    std::vector<double> patch_quiet_to_exact_ms;
};

enum class HybridReportKind { snapshot_event, status };

struct HybridVisualPorts {
    // Null when the host does no exact work (H.264 only); step() then must
    // not be called.
    HybridExactSource* source{};
    HybridVideoControl* video{};
    HybridVisualWire* wire{};
    std::function<std::uint64_t()> now_us;
    VisualLifecycleTracker* lifecycle{};
    // One diagnostics line ("RWN_SNAPSHOT ..."), newline included.
    std::function<void(HybridReportKind, std::string_view)> report;
    // The session's visual bytes written so far (visual_message_header_size +
    // payload per message, video included): what the Viewer's receipts
    // count. Required with HybridVisualPolicy::progressive.
    std::function<std::uint64_t()> bytes_written;
};

class ProgressivePatcher;
class VisualFlowWindow;

class HybridVisualController final {
public:
    // Starts in video at `initial_epoch`, as a stream begins.
    HybridVisualController(HybridVisualPolicy policy, std::uint64_t session_generation,
                           std::uint64_t initial_epoch, HybridVisualPorts ports);
    ~HybridVisualController();
    HybridVisualController(const HybridVisualController&) = delete;
    HybridVisualController& operator=(const HybridVisualController&) = delete;

    // One pass: the Viewer's recovery request and the ACK it sent, if any,
    // then whatever the mode, the timers and the latest source call for.
    // False when the host loop should start its next pass at once.
    [[nodiscard]] bool step(bool recovery_requested, const std::optional<FrameCommitAck>& ack);
    // No encoded video came out in this pass: while quiescing, the snapshot
    // starts once the encoder has drained.
    void video_idle();
    // An encoded frame of an older epoch was dropped.
    void note_stale_video_frame() noexcept { ++metrics_.snapshot_cancels; }
    // Back to video with STATE_RESET and an IDR (to a new snapshot when
    // exact-only), the cooldown following.
    void resync(VisualStateResetReason reason, VisualFallbackReason fallback_reason);
    // Records the representation state (the trace's representation_state).
    void trace_state(VisualFallbackReason fallback_reason, std::uint64_t frame_id, std::uint64_t epoch,
                     std::uint64_t now_us);
    // A new policy from the next pass (a Windows host whose Viewer took
    // H.264 after the stream began, or whose encoder failed).
    void set_policy(const HybridVisualPolicy& policy);
    // The Viewer's visual_receipt: its total visual bytes received.
    void receipt(std::uint64_t total_bytes_received);
    // Bytes per second the link delivered while progressive patches filled
    // the flow window (not app-limited, unlike video); 0 when unknown. Kept
    // until forget_link_capacity() (the link pushed back).
    [[nodiscard]] std::uint64_t link_capacity_bytes_per_second() const noexcept { return link_capacity_; }
    void forget_link_capacity() noexcept { link_capacity_ = 0; }
    // Objects: where the pointer is, and whether a button is held (a drag:
    // its move since the last plan is a guess for the move search).
    void hint_pointer(std::int32_t x, std::int32_t y, bool dragging) noexcept;
    // Off while every picture is a large change (a game): no move search.
    void set_object_detection(bool on) noexcept { object_detection_ = on; }
    [[nodiscard]] bool object_detection() const noexcept { return object_detection_; }

    [[nodiscard]] const HybridVisualPolicy& policy() const noexcept { return policy_; }
    // Part of a patched picture is still to be sent.
    [[nodiscard]] bool picture_unfinished() const;
    [[nodiscard]] HybridVisualMode mode() const noexcept { return mode_; }
    [[nodiscard]] std::uint64_t epoch() const noexcept { return epoch_; }
    [[nodiscard]] std::uint64_t snapshot_frame_id() const noexcept { return snapshot_frame_id_; }
    // The capture that is being patched; 0 without one.
    [[nodiscard]] std::uint64_t patched_frame_id() const noexcept;
    [[nodiscard]] std::uint64_t snapshot_epoch() const noexcept { return snapshot_epoch_; }
    [[nodiscard]] const HybridVisualMetrics& metrics() const noexcept { return metrics_; }
    // Clears the per-interval samples and byte counts after a metrics line.
    void reset_interval_metrics() noexcept;
    [[nodiscard]] VisualRepresentationMode representation_mode() const noexcept;
    [[nodiscard]] static VisualFallbackReason fallback_for_decision(HybridRectDecision decision) noexcept;

private:
    void report_snapshot_event(std::string_view event, std::uint64_t epoch, std::uint64_t frame_id,
                               double readback_ms, double wire_ms, double ack_ms, double quiet_to_exact_ms,
                               std::uint32_t reason);
    void write(VisualMessageType type, std::uint8_t flags, std::uint64_t epoch, std::uint64_t frame_id,
               std::uint64_t captured_at_us, std::span<const std::byte> payload, bool flush = true);
    [[nodiscard]] std::uint64_t now() const { return ports_.now_us(); }
    void set_epoch(std::uint64_t epoch);
    // The re-entry cooldown after `streak` consecutive snapshot cancels.
    [[nodiscard]] std::uint64_t reentry_cooldown_us(std::uint64_t streak) const noexcept;
    // A rate sample of the visual wire: `bytes` written in `elapsed_us`.
    void measure_link(std::uint64_t bytes, std::uint64_t elapsed_us, std::uint64_t now_us) noexcept;
    // Whether a snapshot of `bytes` would take longer than the limit at the
    // measured rate (false while unmeasured or the measurement expired).
    [[nodiscard]] bool link_too_slow_for(std::uint64_t bytes, std::uint64_t now_us) const noexcept;
    // Progressive patches.
    void ensure_progressive();
    // No video in this session, and a Viewer that shows whole pictures.
    [[nodiscard]] bool without_video() const noexcept { return policy_.exact_only && policy_.whole_pictures; }
    void begin_patching();
    [[nodiscard]] bool step_progressive(const std::optional<HybridSourceState>& exact_state);
    void pump_patches();
    // `latest` becomes the picture that is patched.
    void plan_patches(std::shared_ptr<const RawFrame> latest, std::uint64_t frame_id);
    // Whole pictures: the planned one is still on its way and has not taken
    // too long.
    [[nodiscard]] bool finishing_picture() const;
    // visual_flag_frame_final when the message being written makes the
    // picture whole.
    [[nodiscard]] std::uint8_t whole_flag();
    // Objects: a move of the latest picture found and applied to the mirror;
    // the caller plans the rest and writes it.
    [[nodiscard]] std::optional<VisualSurfaceCopy> copy_moved_block(const RawFrame& latest);
    // Coded: whether a large change may go as exact pixels at once; counts it
    // as sent when it may.
    [[nodiscard]] bool affordable(const RawFrame& latest);
    // Bytes a second, a guess while the link is not known; and what of it a
    // change may spend on photographs (50 ms).
    [[nodiscard]] std::uint64_t link_rate() const;
    [[nodiscard]] std::uint64_t photograph_budget() const;
    void note_plan_pointer() noexcept;
    void sync_flow();

    HybridVisualPolicy policy_;
    std::uint64_t session_generation_;
    HybridVisualPorts ports_;
    std::uint64_t epoch_;
    HybridVisualMode mode_{HybridVisualMode::video};
    std::uint64_t snapshot_frame_id_{};
    std::uint64_t snapshot_content_frame_id_{};
    std::uint64_t snapshot_epoch_{};
    std::uint64_t snapshot_sent_at_us_{};
    std::uint64_t snapshot_ack_timeout_effective_us_{};
    std::uint64_t late_snapshot_acks_{};  // in a row
    std::uint64_t snapshot_source_updated_at_us_{};
    std::uint64_t snapshot_wire_started_at_us_{};
    std::uint64_t snapshot_bytes_written_{};
    // The content the last judgement against the snapshot on the wire was of,
    // and whether the selector took it.
    std::uint64_t snapshot_judged_content_frame_id_{};
    bool snapshot_judged_small_{};
    std::uint64_t snapshot_cancel_streak_{};
    std::uint64_t link_measured_at_us_{};
    // The content the last video refine was of.
    std::uint64_t refined_content_frame_id_{};
    std::optional<HybridExactSnapshot> pending_snapshot_;
    SnapshotWireDrainPlan snapshot_wire_drain_;
    std::array<std::byte, 32> snapshot_sha256_{};
    std::uint64_t exact_frame_id_{};
    std::uint64_t exact_content_frame_id_{};
    std::uint64_t rect_epoch_{};
    std::uint64_t rect_target_frame_id_{};
    std::uint64_t rect_target_content_frame_id_{};
    std::uint64_t rect_sent_at_us_{};
    std::uint64_t rect_last_superseded_source_{};
    std::uint64_t rect_last_superseded_content_frame_{};
    std::uint64_t rect_last_evaluated_source_{};
    std::uint64_t rect_last_evaluated_content_frame_{};
    std::array<std::byte, 32> exact_digest_{};
    std::array<std::byte, 32> pending_rect_digest_{};
    std::uint64_t snapshot_status_report_at_us_{};
    HybridVisualMetrics metrics_;
    std::unique_ptr<ProgressivePatcher> patcher_;
    std::unique_ptr<VisualFlowWindow> flow_;
    std::uint64_t patch_epoch_{};
    std::uint64_t patch_content_frame_id_{};
    // Whole pictures: when the planned picture was planned, and whether it was
    // marked.
    std::uint64_t planned_at_us_{};
    bool planned_marked_{};
    // The capture video showed last, from the quiet gate to the patches.
    std::shared_ptr<const RawFrame> video_frame_;
    // Commits sent and not yet acknowledged, oldest first (one at a time
    // without objects).
    struct PendingCommit {
        std::uint64_t frame_id{};
        std::uint64_t content_frame_id{};
        std::uint64_t sent_at_us{};
        std::uint64_t timeout_us{};
        std::array<std::byte, 32> digest{};
    };
    static constexpr std::size_t maximum_pending_commits = 8;
    std::deque<PendingCommit> commits_;
    std::uint64_t patch_quiet_since_us_{};
    // patch_quiet_since_us_ holds a quiet start to measure to exact.
    bool patch_quiet_pending_{};
    std::uint64_t link_capacity_{};
    // Objects.
    bool object_detection_{true};
    bool dragging_{};
    bool dragged_since_plan_{};
    // The pixels the last copy did not explain.
    std::uint64_t moved_new_pixels_{};
    std::optional<std::pair<std::int32_t, std::int32_t>> pointer_;
    std::optional<std::pair<std::int32_t, std::int32_t>> plan_pointer_;
    std::optional<std::pair<std::int32_t, std::int32_t>> last_move_;
    std::uint64_t last_move_at_us_{};
    // Coded: exact pixels sent and, at the link's rate, not yet carried.
    std::uint64_t backlog_bytes_{};
    std::uint64_t backlog_at_us_{};
    // Large changes with expensive blocks, one right after the other.
    unsigned expensive_run_{};
    std::uint64_t expensive_at_us_{};
};

// 16 px dirty tiles (row-major, non-zero = dirty) merged into rectangles:
// runs of dirty tiles in a row, extended downwards while the next row has a
// run of the same columns. Clipped to the surface. Shared by both hosts'
// exact sources.
[[nodiscard]] std::vector<DirtyTileRect> merge_dirty_tiles(const std::vector<std::uint8_t>& dirty,
                                                           std::uint32_t columns, std::uint32_t rows,
                                                           std::uint32_t surface_width,
                                                           std::uint32_t surface_height);

// `latest` against `base` in 16 px tiles, judged against the three selector
// limits (bytes as packed BGRA8): the decision, tile counts, ratio and bytes
// in `result`; the merged rectangles when selected. Another surface size is
// ratio_exceeded. Shared by the CPU exact source and the progressive patcher.
[[nodiscard]] std::vector<DirtyTileRect> judge_tiles(const RawFrame& base, const RawFrame& latest,
                                                     std::uint32_t maximum_dirty_ratio_ppm,
                                                     std::uint32_t maximum_rectangles,
                                                     std::size_t maximum_packed_bytes, HybridRectCandidate& result);

}  // namespace rwn::desktop

namespace rwn::desktop {

// An exact source over CPU captures (packed or padded BGRA8): what a host
// without a GPU tile analyzer (the Windows host) gives the hybrid
// controller. The same 16 px tiles, ratio, merge and limits as the Mac's
// Metal analyzer, compared with memcmp. A capture of another size than the
// exact base is judged ratio_exceeded (everything changed).
class CpuHybridExactSource final : public HybridExactSource {
public:
    explicit CpuHybridExactSource(std::function<std::uint64_t()> now_us);

    // A new capture. Frame ids are this source's own, counting from 1; the
    // content frame id moves only when the pixels differ from the last
    // capture. Returns whether they did.
    bool update(RawFrame frame);
    // The latest capture, for the video encoder.
    [[nodiscard]] std::shared_ptr<const RawFrame> latest() const noexcept { return latest_; }
    [[nodiscard]] std::uint64_t latest_frame_id() const noexcept { return latest_frame_id_; }

    [[nodiscard]] std::optional<HybridSourceState> latest_source_state() const override;
    [[nodiscard]] HybridExactSnapshot snapshot_latest_source() override;
    [[nodiscard]] HybridRectCandidate evaluate_latest_rect(std::uint64_t base_frame_id,
                                                           std::uint32_t maximum_dirty_ratio_ppm,
                                                           std::uint32_t maximum_rectangles,
                                                           std::size_t maximum_packed_bytes,
                                                           bool reserve_target) override;
    [[nodiscard]] HybridRectCandidate evaluate_latest_against_pending(std::uint32_t maximum_dirty_ratio_ppm,
                                                                      std::uint32_t maximum_rectangles,
                                                                      std::size_t maximum_packed_bytes) override;
    [[nodiscard]] bool promote_pending_exact(std::uint64_t frame_id) override;
    void invalidate_exact_base() noexcept override;
    void mark_refined() override;
    [[nodiscard]] HybridRectCandidate evaluate_latest_against_refined(std::uint32_t maximum_dirty_ratio_ppm,
                                                                      std::uint32_t maximum_rectangles,
                                                                      std::size_t maximum_packed_bytes) override;
    [[nodiscard]] std::shared_ptr<const RawFrame> latest_frame() const override { return latest_; }

private:
    struct Target {
        std::shared_ptr<const RawFrame> frame;
        std::uint64_t frame_id{};
        std::uint64_t content_frame_id{};
        std::uint64_t captured_at_us{};
    };

    std::function<std::uint64_t()> now_us_;
    std::shared_ptr<const RawFrame> latest_;
    std::uint64_t latest_frame_id_{};
    std::uint64_t latest_content_frame_id_{};
    std::uint64_t latest_captured_at_us_{};
    std::uint64_t latest_updated_at_us_{};
    std::optional<Target> base_;
    std::optional<Target> pending_;
    std::shared_ptr<const RawFrame> refined_;
};

}  // namespace rwn::desktop
