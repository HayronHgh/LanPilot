#include "rwn/desktop/hybrid_visual.hpp"

#include "rwn/core/content_hash.hpp"
#include "rwn/desktop/move_finder.hpp"
#include "rwn/desktop/progressive_patcher.hpp"
#include "rwn/desktop/visual_flow.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <iomanip>
#include <limits>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace rwn::desktop {

HybridVisualPolicy HybridVisualPolicy::defaults(const bool exact_only, const bool raw_rect) noexcept {
    HybridVisualPolicy policy;
    policy.exact_only = exact_only;
    policy.raw_rect = raw_rect;
    policy.rect_ratio_ppm = exact_only ? 1'000'000U : default_raw_rect_selector_ratio_ppm;
    policy.rect_count = exact_only ? static_cast<std::uint32_t>(maximum_raw_rect_transaction_count)
                                   : default_raw_rect_selector_count;
    policy.rect_bytes = exact_only ? maximum_raw_rect_protocol_bytes : default_raw_rect_selector_bytes;
    return policy;
}

HybridVisualController::HybridVisualController(HybridVisualPolicy policy, const std::uint64_t session_generation,
                                               const std::uint64_t initial_epoch, HybridVisualPorts ports)
    : policy_(policy), session_generation_(session_generation), ports_(std::move(ports)), epoch_(initial_epoch) {
    if (ports_.video == nullptr || ports_.wire == nullptr || !ports_.now_us || !ports_.report)
        throw std::invalid_argument("hybrid visual controller needs its platform parts");
    metrics_.metrics_started_at_us = now();
    ensure_progressive();
}

HybridVisualController::~HybridVisualController() = default;

void HybridVisualController::set_policy(const HybridVisualPolicy& policy) {
    policy_ = policy;
    ensure_progressive();
}

void HybridVisualController::ensure_progressive() {
    if (!policy_.progressive) return;
    if (!patcher_) {
        if (!ports_.bytes_written) throw std::invalid_argument("progressive patches need the bytes_written port");
        patcher_ = std::make_unique<ProgressivePatcher>();
        flow_ = std::make_unique<VisualFlowWindow>();
    }
    patcher_->set_coded(policy_.coded);
    patcher_->set_takes_turns(without_video());
}

void HybridVisualController::receipt(const std::uint64_t total_bytes_received) {
    if (!flow_) return;
    // Everything written so far first (video too): a receipt can only cover
    // bytes the window knows were written.
    sync_flow();
    flow_->received(total_bytes_received, now());
    if (mode_ == HybridVisualMode::patching || mode_ == HybridVisualMode::awaiting_patch_ack)
        link_capacity_ = std::max(link_capacity_, flow_->rate_bytes_per_second());
}

void HybridVisualController::sync_flow() {
    if (flow_) flow_->wrote(ports_.bytes_written(), now());
}

VisualRepresentationMode HybridVisualController::representation_mode() const noexcept {
    switch (mode_) {
        case HybridVisualMode::video:
            return VisualRepresentationMode::video_lossy;
        case HybridVisualMode::quiescing:
        case HybridVisualMode::sending:
        case HybridVisualMode::awaiting_ack:
        case HybridVisualMode::patching:
        case HybridVisualMode::awaiting_patch_ack:
            return VisualRepresentationMode::snapshot;
        case HybridVisualMode::exact:
        case HybridVisualMode::awaiting_rect_ack:
            return VisualRepresentationMode::rect_exact;
    }
    return VisualRepresentationMode::unknown;
}

VisualFallbackReason HybridVisualController::fallback_for_decision(const HybridRectDecision decision) noexcept {
    switch (decision) {
        case HybridRectDecision::ratio_exceeded:
            return VisualFallbackReason::dirty_ratio;
        case HybridRectDecision::rectangle_count_exceeded:
            return VisualFallbackReason::rectangle_count;
        case HybridRectDecision::byte_limit_exceeded:
            return VisualFallbackReason::packed_bytes;
        default:
            return VisualFallbackReason::none;
    }
}

void HybridVisualController::trace_state(const VisualFallbackReason fallback_reason, const std::uint64_t frame_id,
                                         const std::uint64_t epoch, const std::uint64_t now_us) {
    if (!ports_.lifecycle) return;
    const auto observed_source = ports_.source ? ports_.source->latest_source_state() : std::nullopt;
    const auto exact_us = metrics_.rect_residency_accumulated_us +
        (metrics_.rect_residency_started_at_us == 0 ? 0U : now_us - metrics_.rect_residency_started_at_us);
    const auto elapsed_us = now_us - metrics_.metrics_started_at_us;
    const auto ratio_ppm = elapsed_us == 0 ? 0U :
        static_cast<std::uint32_t>(std::min<long double>(
            1'000'000.0L,
            static_cast<long double>(exact_us) * 1'000'000.0L / static_cast<long double>(elapsed_us)));
    ports_.lifecycle->record(
        VisualLifecycleStage::representation_state, frame_id, now_us,
        VisualTraceEvent{
            .representation_epoch = epoch,
            .representation_mode = representation_mode(),
            .fallback_reason = fallback_reason,
            .exact_residency_ratio_ppm = ratio_ppm,
            .representation_switches = metrics_.representation_switches,
            .rect_superseded_sources = metrics_.rect_superseded_sources,
            .latest_source_frame_id = observed_source ? observed_source->frame_id : 0,
            .latest_content_frame_id = observed_source ? observed_source->content_frame_id : 0,
            .exact_base_frame_id = exact_frame_id_,
            .exact_base_content_frame_id = exact_content_frame_id_,
        });
}

void HybridVisualController::report_snapshot_event(const std::string_view event, const std::uint64_t epoch,
                                                   const std::uint64_t frame_id, const double readback_ms,
                                                   const double wire_ms, const double ack_ms,
                                                   const double quiet_to_exact_ms, const std::uint32_t reason) {
    std::ostringstream line;
    line << std::fixed << std::setprecision(3)
         << "RWN_SNAPSHOT event=" << event
         << " epoch=" << epoch
         << " frame=" << frame_id
         << " readback_ms=" << readback_ms
         << " wire_ms=" << wire_ms
         << " ack_ms=" << ack_ms
         << " quiet_exact_ms=" << quiet_to_exact_ms
         << " reason=" << reason
         << '\n';
    ports_.report(HybridReportKind::snapshot_event, line.str());
}

void HybridVisualController::write(const VisualMessageType type, const std::uint8_t flags, const std::uint64_t epoch,
                                   const std::uint64_t frame_id, const std::uint64_t captured_at_us,
                                   const std::span<const std::byte> payload, const bool flush) {
    ports_.wire->write(type, flags, epoch, frame_id, captured_at_us, payload, flush);
}

void HybridVisualController::set_epoch(const std::uint64_t epoch) {
    epoch_ = epoch;
    ports_.video->publish_epoch(epoch);
}

std::uint64_t HybridVisualController::reentry_cooldown_us(const std::uint64_t streak) const noexcept {
    const auto cap = std::max(policy_.reentry_cooldown_max_us, policy_.reentry_cooldown_us);
    auto cooldown = policy_.reentry_cooldown_us;
    for (std::uint64_t doubling = 1; doubling < streak && cooldown < cap; ++doubling)
        cooldown = cooldown > cap / 2U ? cap : cooldown * 2U;
    return std::min(cooldown, cap);
}

void HybridVisualController::measure_link(const std::uint64_t bytes, const std::uint64_t elapsed_us,
                                          const std::uint64_t now_us) noexcept {
    if (bytes == 0 || elapsed_us == 0) return;
    const auto sample = static_cast<std::uint64_t>(static_cast<long double>(bytes) * 1'000'000.0L /
                                                   static_cast<long double>(elapsed_us));
    const bool current = metrics_.link_bytes_per_second != 0 &&
                         now_us - link_measured_at_us_ < policy_.link_estimate_lifetime_us;
    metrics_.link_bytes_per_second = current ? (metrics_.link_bytes_per_second + sample) / 2U : sample;
    link_measured_at_us_ = now_us;
}

bool HybridVisualController::link_too_slow_for(const std::uint64_t bytes, const std::uint64_t now_us) const noexcept {
    if (policy_.snapshot_transfer_limit_us == 0 || metrics_.link_bytes_per_second == 0 ||
        now_us - link_measured_at_us_ >= policy_.link_estimate_lifetime_us)
        return false;
    return static_cast<long double>(bytes) * 1'000'000.0L / static_cast<long double>(metrics_.link_bytes_per_second) >
           static_cast<long double>(policy_.snapshot_transfer_limit_us);
}

void HybridVisualController::reset_interval_metrics() noexcept {
    metrics_.snapshot_bytes = 0;
    metrics_.snapshot_chunks = 0;
    metrics_.snapshot_readback_ms.clear();
    metrics_.snapshot_wire_ms.clear();
    metrics_.snapshot_ack_ms.clear();
    metrics_.snapshot_quiet_to_exact_ms.clear();
    metrics_.rect_compare_ms.clear();
    metrics_.rect_readback_ms.clear();
    metrics_.rect_wire_ms.clear();
    metrics_.rect_ack_ms.clear();
}

void HybridVisualController::resync(const VisualStateResetReason reason,
                                    const VisualFallbackReason fallback_reason) {
    auto& video = *ports_.video;
    std::lock_guard gate(video);
    const auto transition_now_us = now();
    const bool abandoned_snapshot = mode_ == HybridVisualMode::quiescing || mode_ == HybridVisualMode::sending ||
                                    mode_ == HybridVisualMode::awaiting_ack;
    if (abandoned_snapshot) ++snapshot_cancel_streak_;
    video.set_submissions_enabled(false);
    const auto old_epoch = epoch_;
    if (old_epoch == std::numeric_limits<std::uint64_t>::max()) {
        throw std::overflow_error("visual representation epoch exhausted");
    }
    const auto new_epoch = old_epoch + 1U;
    set_epoch(new_epoch);
    const auto latest_source = ports_.source ? ports_.source->latest_source_state() : std::nullopt;
    const auto reset_frame_id = latest_source ? latest_source->frame_id
        : rect_target_frame_id_ != 0         ? rect_target_frame_id_
        : snapshot_frame_id_ != 0            ? snapshot_frame_id_
                                             : 1U;
    const auto reset_captured_at_us = latest_source ? latest_source->captured_at_us : now();
    if (ports_.source) ports_.source->invalidate_exact_base();
    // Video covers the picture; the mirror (the Viewer's retained exact one)
    // stays as it is.
    if (patcher_) patcher_->video_shown();
    video_frame_.reset();
    patch_content_frame_id_ = 0;
    commits_.clear();
    plan_pointer_.reset();
    last_move_.reset();
    patch_quiet_pending_ = false;
    pending_snapshot_.reset();
    snapshot_wire_drain_.cancel();
    const auto reset = encode_visual_state_reset({.reason = reason});
    write(VisualMessageType::state_reset, 0, new_epoch, reset_frame_id, reset_captured_at_us, reset);
    ++metrics_.representation_switches;
    report_snapshot_event(policy_.exact_only ? "exact_resync" : "forced_idr_video", new_epoch, snapshot_frame_id_,
                          0.0, 0.0, 0.0, 0.0, static_cast<std::uint32_t>(reason));
    snapshot_frame_id_ = 0;
    snapshot_content_frame_id_ = 0;
    snapshot_epoch_ = 0;
    snapshot_sent_at_us_ = 0;
    snapshot_wire_started_at_us_ = 0;
    snapshot_bytes_written_ = 0;
    snapshot_judged_content_frame_id_ = 0;
    snapshot_judged_small_ = false;
    exact_frame_id_ = 0;
    exact_content_frame_id_ = 0;
    rect_epoch_ = 0;
    rect_target_frame_id_ = 0;
    rect_target_content_frame_id_ = 0;
    rect_sent_at_us_ = 0;
    rect_last_superseded_source_ = 0;
    rect_last_superseded_content_frame_ = 0;
    rect_last_evaluated_source_ = 0;
    rect_last_evaluated_content_frame_ = 0;
    if (metrics_.rect_residency_started_at_us != 0) {
        metrics_.rect_residency_accumulated_us += transition_now_us - metrics_.rect_residency_started_at_us;
        metrics_.rect_residency_started_at_us = 0;
    }
    if (policy_.exact_only) {
        snapshot_epoch_ = new_epoch;
        video.set_submissions_enabled(false);
        video.set_liveness_enabled(false);
        mode_ = HybridVisualMode::quiescing;
        metrics_.snapshot_reentry_not_before_us = 0;
    } else {
        video.force_next_idr();
        video.set_submissions_enabled(true);
        video.set_liveness_enabled(true);
        mode_ = HybridVisualMode::video;
        ++metrics_.snapshot_cooldown_entries;
        metrics_.snapshot_reentry_not_before_us =
            transition_now_us > std::numeric_limits<std::uint64_t>::max() - reentry_cooldown_us(snapshot_cancel_streak_)
                ? std::numeric_limits<std::uint64_t>::max()
                : transition_now_us + reentry_cooldown_us(snapshot_cancel_streak_);
    }
    trace_state(fallback_reason, reset_frame_id, new_epoch, transition_now_us);
}

bool HybridVisualController::step(const bool recovery_requested, const std::optional<FrameCommitAck>& received_ack) {
    if (ports_.source == nullptr) throw std::logic_error("hybrid visual step without an exact source");
    auto& source = *ports_.source;
    auto* const lifecycle = ports_.lifecycle;
    // Video and everything else written since the last pass, so that the
    // window's marks (its RTT and rate samples) follow every write.
    sync_flow();
    if (recovery_requested) {
        ++metrics_.snapshot_cancels;
        if (patcher_) patcher_->invalidate();
        resync(VisualStateResetReason::snapshot_required, VisualFallbackReason::recovery_request);
    }
    if (received_ack) {
        const auto& ack = *received_ack;
        if (mode_ == HybridVisualMode::awaiting_ack &&
            frame_commit_ack_matches(ack, session_generation_, snapshot_epoch_, snapshot_frame_id_,
                                     snapshot_sha256_)) {
            const auto now_us = now();
            if (!source.promote_pending_exact(snapshot_frame_id_)) {
                ++metrics_.snapshot_cancels;
                resync(VisualStateResetReason::base_mismatch, VisualFallbackReason::base_mismatch);
                return false;
            }
            metrics_.snapshot_ack_ms.push_back(static_cast<double>(now_us - snapshot_sent_at_us_) / 1000.0);
            metrics_.snapshot_quiet_to_exact_ms.push_back(
                static_cast<double>(now_us - snapshot_source_updated_at_us_) / 1000.0);
            exact_frame_id_ = snapshot_frame_id_;
            exact_content_frame_id_ = snapshot_content_frame_id_;
            exact_digest_ = snapshot_sha256_;
            snapshot_cancel_streak_ = 0;
            late_snapshot_acks_ = 0;
            rect_epoch_ = snapshot_epoch_;
            if (policy_.raw_rect) {
                if (snapshot_epoch_ == std::numeric_limits<std::uint64_t>::max()) {
                    throw std::overflow_error("visual representation epoch exhausted");
                }
                rect_epoch_ = snapshot_epoch_ + 1U;
                set_epoch(rect_epoch_);
                const auto reset = encode_visual_state_reset({
                    .reason = VisualStateResetReason::representation_transition,
                });
                write(VisualMessageType::state_reset, 0, rect_epoch_, exact_frame_id_, now_us, reset);
                ++metrics_.representation_switches;
                metrics_.rect_residency_started_at_us = now_us;
            }
            mode_ = HybridVisualMode::exact;
            trace_state(VisualFallbackReason::none, exact_frame_id_, rect_epoch_, now_us);
            if (lifecycle) {
                lifecycle->record(VisualLifecycleStage::ack_accepted, ack.frame_id, now_us,
                                  VisualTraceEvent{.representation_epoch = ack.representation_epoch});
            }
            report_snapshot_event(
                "exact", snapshot_epoch_, snapshot_frame_id_,
                metrics_.snapshot_readback_ms.empty() ? 0.0 : metrics_.snapshot_readback_ms.back(),
                metrics_.snapshot_wire_ms.empty() ? 0.0 : metrics_.snapshot_wire_ms.back(),
                metrics_.snapshot_ack_ms.back(), metrics_.snapshot_quiet_to_exact_ms.back(), 0);
        } else if (mode_ == HybridVisualMode::awaiting_rect_ack &&
                   frame_commit_ack_matches(ack, session_generation_, rect_epoch_, rect_target_frame_id_,
                                            pending_rect_digest_)) {
            const auto now_us = now();
            if (!source.promote_pending_exact(rect_target_frame_id_)) {
                ++metrics_.rect_cancels;
                resync(VisualStateResetReason::base_mismatch, VisualFallbackReason::base_mismatch);
                return false;
            }
            metrics_.rect_ack_ms.push_back(static_cast<double>(now_us - rect_sent_at_us_) / 1000.0);
            exact_frame_id_ = rect_target_frame_id_;
            exact_content_frame_id_ = rect_target_content_frame_id_;
            exact_digest_ = pending_rect_digest_;
            rect_target_frame_id_ = 0;
            rect_target_content_frame_id_ = 0;
            rect_sent_at_us_ = 0;
            rect_last_superseded_source_ = 0;
            rect_last_superseded_content_frame_ = 0;
            rect_last_evaluated_source_ = 0;
            rect_last_evaluated_content_frame_ = 0;
            mode_ = HybridVisualMode::exact;
            if (lifecycle) {
                lifecycle->record(VisualLifecycleStage::ack_accepted, ack.frame_id, now_us,
                                  VisualTraceEvent{.representation_epoch = ack.representation_epoch});
            }
        } else if ((mode_ == HybridVisualMode::awaiting_patch_ack ||
                    (policy_.objects && mode_ == HybridVisualMode::patching)) &&
                   ack.session_generation == session_generation_ && ack.representation_epoch == patch_epoch_ &&
                   std::ranges::any_of(commits_, [&](const PendingCommit& commit) {
                       return commit.frame_id == ack.frame_id;
                   })) {
            const auto now_us = now();
            // The ACK of a commit covers the ones before it (the Viewer
            // acknowledges in order).
            while (commits_.front().frame_id != ack.frame_id) commits_.pop_front();
            const auto commit = commits_.front();
            commits_.pop_front();
            if (ack.canonical_sha256 != commit.digest) {
                // The Viewer's retained exact picture is not the mirror: start over.
                ++metrics_.patch_digest_mismatches;
                patcher_->invalidate();
                resync(VisualStateResetReason::base_mismatch, VisualFallbackReason::base_mismatch);
                return false;
            }
            exact_frame_id_ = commit.frame_id;
            exact_content_frame_id_ = commit.content_frame_id;
            rect_epoch_ = patch_epoch_;
            if (patch_quiet_pending_ && now_us >= patch_quiet_since_us_) {
                metrics_.patch_quiet_to_exact_ms.push_back(static_cast<double>(now_us - patch_quiet_since_us_) / 1000.0);
                report_snapshot_event("exact", patch_epoch_, commit.frame_id, 0.0, 0.0,
                                      static_cast<double>(now_us - commit.sent_at_us) / 1000.0,
                                      metrics_.patch_quiet_to_exact_ms.back(), 0);
            }
            patch_quiet_pending_ = false;
            snapshot_cancel_streak_ = 0;
            // Exact once nothing more is on the way.
            if (mode_ == HybridVisualMode::awaiting_patch_ack && commits_.empty()) mode_ = HybridVisualMode::exact;
            if (metrics_.rect_residency_started_at_us == 0) metrics_.rect_residency_started_at_us = now_us;
            if (lifecycle) {
                lifecycle->record(VisualLifecycleStage::ack_accepted, ack.frame_id, now_us,
                                  VisualTraceEvent{.representation_epoch = ack.representation_epoch});
            }
        } else {
            ++metrics_.stale_snapshot_acks;
            const auto active_ack_mismatch =
                (mode_ == HybridVisualMode::awaiting_ack && ack.representation_epoch == snapshot_epoch_ &&
                 ack.frame_id == snapshot_frame_id_) ||
                (mode_ == HybridVisualMode::awaiting_rect_ack && ack.representation_epoch == rect_epoch_ &&
                 ack.frame_id == rect_target_frame_id_);
            if (active_ack_mismatch) {
                ++metrics_.snapshot_cancels;
                ++metrics_.rect_cancels;
                resync(VisualStateResetReason::base_mismatch, VisualFallbackReason::base_mismatch);
            }
        }
    }
    const auto exact_state = source.latest_source_state();
    const auto now_us = now();
    if (now_us >= snapshot_status_report_at_us_) {
        const auto queue_stats = ports_.video->queue();
        trace_state(VisualFallbackReason::none, exact_state ? exact_state->frame_id : 0, epoch_, now_us);
        std::ostringstream line;
        line << "RWN_SNAPSHOT event=status mode=" << static_cast<unsigned>(mode_)
             << " epoch=" << epoch_
             << " reserved_epoch=" << snapshot_epoch_
             << " source_frame=" << (exact_state ? exact_state->frame_id : 0)
             << " quiet_us="
             << (exact_state && now_us >= exact_state->updated_at_us ? now_us - exact_state->updated_at_us : 0)
             << " snapshot_quiet_gate_us=" << policy_.quiet_interval_us
             << " snapshot_cooldown_remaining_us="
             << (now_us >= metrics_.snapshot_reentry_not_before_us
                     ? 0U
                     : metrics_.snapshot_reentry_not_before_us - now_us)
             << " snapshot_attempts=" << metrics_.snapshot_attempts
             << " vt_inflight=" << queue_stats.in_flight_current
             << " encoded_queue=" << queue_stats.encoded_queue_current
             << " stale_epoch_drops=" << queue_stats.stale_epoch_drops
             << '\n';
        ports_.report(HybridReportKind::status, line.str());
        snapshot_status_report_at_us_ = now_us + policy_.status_interval_us;
    }
    if (policy_.progressive && (mode_ == HybridVisualMode::patching || mode_ == HybridVisualMode::awaiting_patch_ack ||
                                mode_ == HybridVisualMode::exact))
        return step_progressive(exact_state);
    if (mode_ == HybridVisualMode::awaiting_ack && now_us - snapshot_sent_at_us_ >= snapshot_ack_timeout_effective_us_) {
        ++metrics_.snapshot_cancels;
        ++late_snapshot_acks_;
        resync(VisualStateResetReason::snapshot_required, VisualFallbackReason::ack_timeout);
    } else if (mode_ == HybridVisualMode::sending) {
        if (!pending_snapshot_ || !snapshot_wire_drain_.active()) {
            ++metrics_.snapshot_cancels;
            resync(VisualStateResetReason::snapshot_required, VisualFallbackReason::base_mismatch);
            return false;
        }
        if (exact_state) snapshot_wire_drain_.observe_latest_source(exact_state->content_frame_id);
        // A change the RAW_RECT selector takes against the snapshot keeps it
        // (snapshot_survives_small_changes): judged once per new content.
        bool small_change{};
        if (policy_.snapshot_survives_small_changes && exact_state && snapshot_wire_drain_.superseded()) {
            if (exact_state->content_frame_id != snapshot_judged_content_frame_id_) {
                const auto judged = source.evaluate_latest_against_pending(policy_.rect_ratio_ppm,
                                                                           policy_.rect_count, policy_.rect_bytes);
                snapshot_judged_content_frame_id_ = exact_state->content_frame_id;
                snapshot_judged_small_ = judged.decision == HybridRectDecision::selected ||
                                         judged.decision == HybridRectDecision::unchanged;
            }
            small_change = snapshot_judged_small_;
        }
        if (!policy_.exact_only && snapshot_wire_drain_.superseded() && !small_change) {
            if (lifecycle) {
                lifecycle->record(VisualLifecycleStage::superseded, snapshot_frame_id_, now_us,
                                  VisualTraceEvent{
                                      .representation_epoch = snapshot_epoch_,
                                      .superseded_by = snapshot_wire_drain_.latest_source_frame_id(),
                                  });
            }
            ++metrics_.snapshot_cancels;
            resync(VisualStateResetReason::representation_transition,
                   VisualFallbackReason::newer_incompatible_source);
            return false;
        }
        bool wrote_snapshot_chunk{};
        for (const auto& range : snapshot_wire_drain_.take_burst()) {
            const auto& snapshot = *pending_snapshot_;
            const auto offset = static_cast<std::size_t>(range.offset);
            const auto size = static_cast<std::size_t>(range.size);
            const auto chunk = encode_visual_full_snapshot_chunk({
                .surface_width = snapshot.width,
                .surface_height = snapshot.height,
                .row_stride = snapshot.row_stride,
                .pixel_format = CanonicalPixelFormat::bgra8_premultiplied_srgb,
                .total_bytes = static_cast<std::uint32_t>(snapshot.bgra.size()),
                .chunk_offset = range.offset,
                .chunk = std::vector<std::byte>(
                    snapshot.bgra.begin() + static_cast<std::ptrdiff_t>(offset),
                    snapshot.bgra.begin() + static_cast<std::ptrdiff_t>(offset + size)),
            });
            write(VisualMessageType::full_snapshot, range.final ? visual_flag_frame_final : 0, snapshot_epoch_,
                  snapshot.frame_id, snapshot.captured_at_us, chunk, false);
            wrote_snapshot_chunk = true;
            ++metrics_.snapshot_chunks;
            metrics_.snapshot_bytes += size;
            snapshot_bytes_written_ += size;
        }
        if (wrote_snapshot_chunk) ports_.wire->flush();
        // A link too slow for the snapshot: its bytes so far say how long
        // the rest would take. Judged from half the limit on: neither a send
        // buffer that took the first burst at once nor one short stall of a
        // busy Viewer says what the link carries.
        if (!policy_.exact_only && policy_.snapshot_transfer_limit_us != 0 && !snapshot_wire_drain_.complete()) {
            const auto written_at_us = now();
            const auto elapsed = written_at_us - snapshot_wire_started_at_us_;
            const auto total = static_cast<std::uint64_t>(pending_snapshot_->bgra.size());
            if (elapsed != 0 && snapshot_bytes_written_ != 0 && elapsed >= policy_.snapshot_transfer_limit_us / 2U &&
                static_cast<long double>(total) * static_cast<long double>(elapsed) /
                        static_cast<long double>(snapshot_bytes_written_) >
                    static_cast<long double>(policy_.snapshot_transfer_limit_us)) {
                measure_link(snapshot_bytes_written_, elapsed, written_at_us);
                ++metrics_.slow_link_snapshot_aborts;
                ++metrics_.snapshot_cancels;
                report_snapshot_event("slow_link", snapshot_epoch_, snapshot_frame_id_, 0.0,
                                      static_cast<double>(elapsed) / 1000.0, 0.0, 0.0,
                                      static_cast<std::uint32_t>(metrics_.link_bytes_per_second / 1024U));
                resync(VisualStateResetReason::representation_transition, VisualFallbackReason::packed_bytes);
                return false;
            }
        }
        if (snapshot_wire_drain_.complete()) {
            const auto commit = encode_visual_frame_commit({.base_frame_id = 0});
            write(VisualMessageType::frame_commit, visual_flag_frame_final, snapshot_epoch_, snapshot_frame_id_,
                  pending_snapshot_->captured_at_us, commit);
            snapshot_sent_at_us_ = now();
            measure_link(static_cast<std::uint64_t>(pending_snapshot_->bgra.size()),
                         snapshot_sent_at_us_ - snapshot_wire_started_at_us_, snapshot_sent_at_us_);
            snapshot_ack_timeout_effective_us_ = policy_.snapshot_ack_timeout_us;
            if (policy_.snapshot_ack_bytes_per_second != 0) {
                const auto bytes = static_cast<std::uint64_t>(pending_snapshot_->bgra.size());
                snapshot_ack_timeout_effective_us_ = std::max(
                    snapshot_ack_timeout_effective_us_, bytes * 1'000'000U / policy_.snapshot_ack_bytes_per_second);
            }
            for (std::uint64_t late = 0; late < late_snapshot_acks_ &&
                                         snapshot_ack_timeout_effective_us_ < policy_.snapshot_ack_timeout_max_us; ++late)
                snapshot_ack_timeout_effective_us_ =
                    std::min(snapshot_ack_timeout_effective_us_ * 2U, policy_.snapshot_ack_timeout_max_us);
            metrics_.snapshot_wire_ms.push_back(
                static_cast<double>(snapshot_sent_at_us_ - snapshot_wire_started_at_us_) / 1000.0);
            if (lifecycle) {
                lifecycle->record(VisualLifecycleStage::snapshot_write_complete, snapshot_frame_id_,
                                  snapshot_sent_at_us_,
                                  VisualTraceEvent{
                                      .representation_epoch = snapshot_epoch_,
                                      .stage_duration_us = snapshot_sent_at_us_ - snapshot_wire_started_at_us_,
                                      .payload_bytes = pending_snapshot_->bgra.size(),
                                      .superseded_by = snapshot_wire_drain_.latest_source_frame_id(),
                                  });
                lifecycle->record(VisualLifecycleStage::frame_commit_write_complete, snapshot_frame_id_,
                                  snapshot_sent_at_us_,
                                  VisualTraceEvent{.representation_epoch = snapshot_epoch_});
            }
            pending_snapshot_.reset();
            snapshot_wire_drain_.cancel();
            mode_ = HybridVisualMode::awaiting_ack;
            report_snapshot_event("awaiting_ack", snapshot_epoch_, snapshot_frame_id_,
                                  metrics_.snapshot_readback_ms.back(), metrics_.snapshot_wire_ms.back(), 0.0, 0.0,
                                  0);
        }
    } else if (mode_ == HybridVisualMode::awaiting_rect_ack &&
               now_us - rect_sent_at_us_ >= policy_.rect_ack_timeout_us) {
        ++metrics_.rect_cancels;
        resync(VisualStateResetReason::snapshot_required, VisualFallbackReason::ack_timeout);
    } else if (mode_ == HybridVisualMode::awaiting_rect_ack && exact_state &&
               exact_state->content_frame_id > rect_target_content_frame_id_ &&
               exact_state->content_frame_id != rect_last_superseded_content_frame_) {
        const auto latest = source.evaluate_latest_rect(exact_frame_id_, policy_.rect_ratio_ppm, policy_.rect_count,
                                                        policy_.rect_bytes, false);
        if (latest.target_frame_id != rect_last_superseded_source_) {
            ++metrics_.rect_superseded_sources;
            rect_last_superseded_source_ = latest.target_frame_id;
            rect_last_superseded_content_frame_ = latest.content_frame_id;
        }
        if (latest.decision == HybridRectDecision::ratio_exceeded ||
            latest.decision == HybridRectDecision::rectangle_count_exceeded ||
            latest.decision == HybridRectDecision::byte_limit_exceeded) {
            ++metrics_.rect_cancels;
            resync(VisualStateResetReason::representation_transition, fallback_for_decision(latest.decision));
        }
    } else if (mode_ == HybridVisualMode::exact && exact_state &&
               exact_state->content_frame_id > exact_content_frame_id_ &&
               exact_state->content_frame_id != rect_last_evaluated_content_frame_) {
        if (!policy_.raw_rect) {
            resync(VisualStateResetReason::representation_transition, VisualFallbackReason::feature_disabled);
        } else {
            auto candidate = source.evaluate_latest_rect(exact_frame_id_, policy_.rect_ratio_ppm,
                                                         policy_.rect_count, policy_.rect_bytes, true);
            rect_last_evaluated_source_ = candidate.target_frame_id;
            rect_last_evaluated_content_frame_ = candidate.content_frame_id;
            metrics_.rect_compare_ms.push_back(static_cast<double>(candidate.compare_us) / 1000.0);
            if (lifecycle) {
                lifecycle->record(VisualLifecycleStage::metal_rect_decision, candidate.target_frame_id, now(),
                                  VisualTraceEvent{
                                      .representation_epoch = rect_epoch_,
                                      .metal_dirty_tiles = candidate.dirty_tiles,
                                      .metal_dirty_ratio_ppm = candidate.dirty_ratio_ppm,
                                      .stage_duration_us = candidate.compare_us,
                                      .payload_bytes = candidate.packed_bytes,
                                      .rectangle_count = candidate.merged_rectangles,
                                      .fallback_reason = fallback_for_decision(candidate.decision),
                                  });
            }
            if (candidate.decision == HybridRectDecision::selected) {
                if (lifecycle) {
                    lifecycle->record(VisualLifecycleStage::rect_readback, candidate.target_frame_id, now(),
                                      VisualTraceEvent{
                                          .representation_epoch = rect_epoch_,
                                          .stage_duration_us = candidate.readback_us,
                                          .payload_bytes = candidate.packed_bytes,
                                          .rectangle_count = candidate.merged_rectangles,
                                      });
                }
                pending_rect_digest_ =
                    advance_canonical_rect_digest(exact_digest_, candidate.target_frame_id, candidate.rectangles);
                const auto wire_started = now();
                for (const auto& rectangle : candidate.rectangles) {
                    const auto payload = encode_visual_raw_rect(rectangle);
                    write(VisualMessageType::raw_rect, 0, rect_epoch_, candidate.target_frame_id,
                          candidate.captured_at_us, payload);
                    metrics_.rect_bytes += rectangle.bgra.size();
                }
                const auto commit = encode_visual_frame_commit({.base_frame_id = exact_frame_id_});
                write(VisualMessageType::frame_commit, visual_flag_frame_final, rect_epoch_,
                      candidate.target_frame_id, candidate.captured_at_us, commit);
                rect_sent_at_us_ = now();
                metrics_.rect_wire_ms.push_back(static_cast<double>(rect_sent_at_us_ - wire_started) / 1000.0);
                metrics_.rect_readback_ms.push_back(static_cast<double>(candidate.readback_us) / 1000.0);
                rect_target_frame_id_ = candidate.target_frame_id;
                rect_target_content_frame_id_ = candidate.content_frame_id;
                rect_last_superseded_source_ = rect_target_frame_id_;
                rect_last_superseded_content_frame_ = rect_target_content_frame_id_;
                ++metrics_.rect_transactions;
                mode_ = HybridVisualMode::awaiting_rect_ack;
                if (lifecycle) {
                    lifecycle->record(VisualLifecycleStage::raw_rect_write_complete, rect_target_frame_id_,
                                      rect_sent_at_us_,
                                      VisualTraceEvent{
                                          .representation_epoch = rect_epoch_,
                                          .stage_duration_us = rect_sent_at_us_ - wire_started,
                                          .payload_bytes = candidate.packed_bytes,
                                          .rectangle_count = candidate.merged_rectangles,
                                      });
                    lifecycle->record(VisualLifecycleStage::frame_commit_write_complete, rect_target_frame_id_,
                                      rect_sent_at_us_,
                                      VisualTraceEvent{
                                          .representation_epoch = rect_epoch_,
                                          .metal_dirty_tiles = candidate.dirty_tiles,
                                          .metal_dirty_ratio_ppm = candidate.dirty_ratio_ppm,
                                      });
                }
            } else if (candidate.decision != HybridRectDecision::unchanged &&
                       candidate.decision != HybridRectDecision::not_ready) {
                ++metrics_.rect_cancels;
                resync(VisualStateResetReason::representation_transition, fallback_for_decision(candidate.decision));
            }
        }
    } else if (mode_ == HybridVisualMode::video && exact_state &&
               (policy_.exact_only ||
                (now_us >= exact_state->updated_at_us &&
                 now_us - exact_state->updated_at_us >= policy_.quiet_interval_us)) &&
               now_us >= metrics_.snapshot_reentry_not_before_us) {
        // A link too slow for the snapshot (snapshot_transfer_limit_us): the
        // video picture is refined instead, and the link stays idle until
        // the next change. A change the RAW_RECT selector would take against
        // the last refined picture (a caret, a few typed letters) needs
        // neither: the video already carries it. Once the measurement
        // expires, the next larger change is a snapshot again, which
        // measures the link anew.
        if (policy_.snapshot_transfer_limit_us != 0 && !policy_.progressive) {
            const auto snapshot_bytes = static_cast<std::uint64_t>(exact_state->width) * exact_state->height * 4U;
            if (exact_state->content_frame_id == refined_content_frame_id_) return true;
            const auto since_refine =
                source.evaluate_latest_against_refined(policy_.rect_ratio_ppm, policy_.rect_count, policy_.rect_bytes);
            if (since_refine.decision == HybridRectDecision::selected ||
                since_refine.decision == HybridRectDecision::unchanged) {
                refined_content_frame_id_ = exact_state->content_frame_id;
                return true;
            }
            if (link_too_slow_for(snapshot_bytes, now_us)) {
                refined_content_frame_id_ = exact_state->content_frame_id;
                source.mark_refined();
                ports_.video->request_refine();
                ++metrics_.video_refines;
                report_snapshot_event("refine", epoch_, exact_state->frame_id, 0.0, 0.0, 0.0, 0.0,
                                      static_cast<std::uint32_t>(metrics_.link_bytes_per_second / 1024U));
                return true;
            }
        }
        // Stop the producer from reacquiring the gate while it waits for a
        // capture. Then drain any already-entered submission before changing
        // epochs; mutex fairness is not guaranteed.
        auto& video = *ports_.video;
        video.set_submissions_enabled(false);
        std::lock_guard gate(video);
        video.set_liveness_enabled(false);
        const auto old_epoch = epoch_;
        if (old_epoch == std::numeric_limits<std::uint64_t>::max()) {
            throw std::overflow_error("visual representation epoch exhausted");
        }
        snapshot_epoch_ = old_epoch + 1U;
        set_epoch(snapshot_epoch_);
        const auto reset = encode_visual_state_reset({
            .reason = VisualStateResetReason::representation_transition,
        });
        write(VisualMessageType::state_reset, 0, snapshot_epoch_, exact_state->frame_id,
              exact_state->captured_at_us, reset);
        ++metrics_.representation_switches;
        ++metrics_.snapshot_attempts;
        // Video had the whole quiet interval for this picture: what follows
        // sharpens it.
        video_frame_ = policy_.progressive && !policy_.exact_only ? source.latest_frame() : nullptr;
        mode_ = HybridVisualMode::quiescing;
        trace_state(VisualFallbackReason::none, exact_state->frame_id, snapshot_epoch_, now_us);
        report_snapshot_event("quiescing", snapshot_epoch_, exact_state->frame_id, 0.0, 0.0, 0.0, 0.0, 0);
    } else if (!policy_.exact_only && !policy_.snapshot_survives_small_changes &&
               mode_ == HybridVisualMode::quiescing && exact_state &&
               now_us - exact_state->updated_at_us < policy_.quiet_interval_us) {
        ++metrics_.snapshot_cancels;
        resync(VisualStateResetReason::representation_transition, VisualFallbackReason::newer_incompatible_source);
    }
    return true;
}

void HybridVisualController::begin_patching() {
    auto& source = *ports_.source;
    const auto state = source.latest_source_state();
    auto latest = source.latest_frame();
    if (!state || !latest) throw std::logic_error("progressive patches without a latest capture");
    if (snapshot_epoch_ == 0) throw std::logic_error("patch representation epoch was not reserved");
    // Video covered the picture since the last plan.
    patcher_->video_shown(std::exchange(video_frame_, {}));
    plan_patches(std::move(latest), state->frame_id);
    patch_epoch_ = snapshot_epoch_;
    patch_content_frame_id_ = state->content_frame_id;
    patch_quiet_since_us_ = state->updated_at_us;
    patch_quiet_pending_ = true;
    mode_ = HybridVisualMode::patching;
    report_snapshot_event("patching", patch_epoch_, state->frame_id, 0.0, 0.0, 0.0, 0.0, 0);
}

void HybridVisualController::plan_patches(std::shared_ptr<const RawFrame> latest, const std::uint64_t frame_id) {
    if (policy_.whole_pictures && mode_ == HybridVisualMode::patching && !patcher_->picture_whole())
        ++metrics_.unfinished_pictures;
    patcher_->plan(std::move(latest), frame_id);
    planned_at_us_ = now();
    planned_marked_ = false;
    note_plan_pointer();
}

bool HybridVisualController::finishing_picture() const {
    return policy_.whole_pictures && mode_ == HybridVisualMode::patching && !patcher_->picture_whole() &&
           now() - planned_at_us_ < policy_.whole_picture_limit_us;
}

std::uint8_t HybridVisualController::whole_flag() {
    if (!policy_.whole_pictures || !patcher_->picture_whole()) return 0;
    if (!std::exchange(planned_marked_, true)) ++metrics_.whole_pictures;
    return visual_flag_frame_final;
}

bool HybridVisualController::step_progressive(const std::optional<HybridSourceState>& exact_state) {
    auto& source = *ports_.source;
    // Exact pixels may have come as a full snapshot or RAW_RECT, sent before the
    // Viewer took patches: the patches that follow belong to that epoch.
    if (mode_ == HybridVisualMode::exact) patch_epoch_ = rect_epoch_;
    if (exact_state && exact_state->content_frame_id != patch_content_frame_id_) {
        auto latest = source.latest_frame();
        if (!latest) throw std::logic_error("progressive patches without a latest capture");
        // Without objects a plan waits for the ACK (the commit names the
        // planned frame); with them up to maximum_pending_commits go ahead.
        // Whole pictures: the one on its way first, or the Viewer would never
        // have a whole one while things move.
        const bool finishing = finishing_picture();
        const bool may_plan = !finishing && (mode_ != HybridVisualMode::awaiting_patch_ack ||
                                             (policy_.objects && commits_.size() < maximum_pending_commits));
        const auto decision =
            patcher_->judge(*latest, policy_.rect_ratio_ppm, policy_.rect_count, policy_.rect_bytes);
        const bool too_large = decision == HybridRectDecision::ratio_exceeded ||
                               decision == HybridRectDecision::rectangle_count_exceeded ||
                               decision == HybridRectDecision::byte_limit_exceeded;
        std::optional<VisualSurfaceCopy> moved;
        bool exact_change{};
        // Without video there is nothing to go to: a large change is planned
        // like any other. Started over in a new epoch instead, again and again
        // while more changes than the link carries, no picture was ever shown.
        // (A Viewer without whole pictures shows every part as it comes.)
        const bool no_video = without_video();
        // Objects with every commit still waiting: the next pass judges again
        // once ACKs make room (a move may be found then), rather than video.
        const bool wait = too_large && !may_plan && (policy_.objects || finishing) && object_detection_;
        if (too_large && !wait) {
            if (may_plan) moved = copy_moved_block(*latest);
            // Coded: a new page of text is cheaper exact than as a key frame.
            exact_change = !moved && may_plan &&
                           (no_video || (policy_.coded && object_detection_ && affordable(*latest)));
            if (!moved && !exact_change) {
                ++metrics_.rect_cancels;
                resync(VisualStateResetReason::representation_transition, fallback_for_decision(decision));
                return false;
            }
        }
        // A small change (or what a move left): its blocks go first.
        if (may_plan) {
            if (moved || exact_change || decision == HybridRectDecision::selected) {
                const auto surface_pixels = static_cast<std::uint64_t>(latest->width) * latest->height;
                const auto captured_at_us = std::max<std::uint64_t>(1U, latest->captured_at_us);
                plan_patches(std::move(latest), exact_state->frame_id);
                if (exact_change) ++metrics_.exact_changes;
                if (moved) {
                    // Whatever becomes of the rest: the mirror moved.
                    write(VisualMessageType::surface_copy, whole_flag(), patch_epoch_, exact_state->frame_id,
                          captured_at_us, encode_visual_surface_copy(*moved), false);
                    // The link: its learned capacity (the flow's rate is what was
                    // sent, small while only copies go), else the flow's rate.
                    const auto rate = link_capacity_ != 0 ? link_capacity_ : flow_->rate_bytes_per_second();
                    // What the move does not explain (new rows, other changes) must
                    // be a small change: at most 10% of the surface (and the
                    // selector's bytes while the link is not known). Coded: more
                    // is fine too when it is text, or photographs the link
                    // carries in 50 ms.
                    // What waits from earlier moves does not count: it is sent in
                    // turn.
                    const auto fresh = policy_.coded ? patcher_->residual() : ProgressivePatcher::Residual{};
                    const auto fresh_bytes =
                        policy_.coded ? static_cast<std::uint64_t>(fresh.bytes) : moved_new_pixels_ * 4U;
                    const bool large = moved_new_pixels_ * 10U > surface_pixels ||
                                       (rate == 0 && fresh_bytes > policy_.rect_bytes);
                    const bool too_much =
                        large && !no_video && (!policy_.coded || fresh.expensive > photograph_budget());
                    if (too_much) {
                        ++metrics_.rect_cancels;
                        resync(VisualStateResetReason::representation_transition,
                               VisualFallbackReason::dirty_ratio);
                        return false;
                    }
                    // New pixels the link needs over 100 ms for are shown as their
                    // 1/4 picture first (a jump); exact once things are quiet.
                    // Not without video (to a Viewer that shows whole pictures):
                    // a film is patched too, and beside it things never are. The
                    // blocks take turns instead.
                    if (!no_video && rate != 0 && fresh_bytes * 10U > rate) patcher_->defer_urgent();
                }
                if (mode_ == HybridVisualMode::exact || mode_ == HybridVisualMode::awaiting_patch_ack) {
                    mode_ = HybridVisualMode::patching;
                    ++metrics_.rect_transactions;
                }
            }
            patch_content_frame_id_ = exact_state->content_frame_id;
        }
    }
    // Quiet: what was sent coarse is patched exactly.
    if (patcher_->has_deferred() && exact_state && now() >= exact_state->updated_at_us &&
        now() - exact_state->updated_at_us >= policy_.quiet_interval_us)
        patcher_->release_deferred();
    if (!commits_.empty() && now() - commits_.front().sent_at_us >= commits_.front().timeout_us) {
        ++metrics_.rect_cancels;
        resync(VisualStateResetReason::snapshot_required, VisualFallbackReason::ack_timeout);
        return false;
    }
    if (mode_ == HybridVisualMode::awaiting_patch_ack) return true;
    if (mode_ == HybridVisualMode::patching) pump_patches();
    return true;
}

bool HybridVisualController::picture_unfinished() const {
    return mode_ == HybridVisualMode::patching && !patcher_->picture_whole();
}

std::uint64_t HybridVisualController::patched_frame_id() const noexcept {
    return patcher_ ? patcher_->planned_frame_id() : 0U;
}

std::uint64_t HybridVisualController::link_rate() const {
    const auto known = link_capacity_ != 0 ? link_capacity_ : flow_->rate_bytes_per_second();
    // Unknown: 128 KiB in 50 ms, about 20 Mbit/s.
    return known != 0 ? known : std::uint64_t{128U * 1024U * 20U};
}

std::uint64_t HybridVisualController::photograph_budget() const { return link_rate() / 20U; }

bool HybridVisualController::affordable(const RawFrame& latest) {
    const auto now_us = now();
    const auto rate = link_rate();
    const auto change = patcher_->change_cost(latest);
    const auto carried = (now_us - std::min(now_us, backlog_at_us_)) * rate / 1'000'000U;
    backlog_bytes_ -= std::min(backlog_bytes_, carried);
    backlog_at_us_ = now_us;
    // Photographs: only what the link carries in 50 ms.
    if (change.expensive > photograph_budget()) return false;
    // ... and not again and again: a picture that keeps changing is video.
    if (change.expensive != 0) {
        expensive_run_ = now_us - std::min(now_us, expensive_at_us_) <= 100'000U ? expensive_run_ + 1U : 1U;
        expensive_at_us_ = now_us;
        if (expensive_run_ > 3U) return false;
    }
    // Pages turned faster than the link carries them: with an earlier one
    // still on its way, at most a quarter of a second in all.
    if (backlog_bytes_ != 0 && backlog_bytes_ + change.bytes > rate / 4U) return false;
    backlog_bytes_ += change.bytes;
    return true;
}

void HybridVisualController::hint_pointer(const std::int32_t x, const std::int32_t y, const bool dragging) noexcept {
    pointer_ = std::pair{x, y};
    dragging_ = dragging;
    if (dragging) dragged_since_plan_ = true;
}

void HybridVisualController::note_plan_pointer() noexcept {
    plan_pointer_ = pointer_;
    dragged_since_plan_ = dragging_;
}

std::optional<VisualSurfaceCopy> HybridVisualController::copy_moved_block(const RawFrame& latest) {
    if (!policy_.objects || !object_detection_ || !patcher_->mirror_known() || patcher_->width() != latest.width ||
        patcher_->height() != latest.height)
        return std::nullopt;
    std::vector<MoveHint> hints;
    // A button held at any time since the last plan: the drag's last move
    // comes with the button going up.
    if (dragged_since_plan_ && pointer_ && plan_pointer_ && *pointer_ != *plan_pointer_)
        hints.push_back({pointer_->first - plan_pointer_->first, pointer_->second - plan_pointer_->second});
    const auto now_us = now();
    if (last_move_ && now_us - last_move_at_us_ <= 200'000U) {
        hints.push_back({last_move_->first, last_move_->second});
        // A frame skipped since: the same move twice.
        hints.push_back({last_move_->first * 2, last_move_->second * 2});
    }
    // The move is found against the picture last planned (what the screen
    // was): the mirror is stale where blocks wait for quiet, and the copy is
    // applied to the mirror whatever it holds (plan finds what then differs).
    std::span<const std::byte> before = patcher_->mirror();
    if (const auto& planned = patcher_->planned_frame();
        planned && planned->width == latest.width && planned->height == latest.height &&
        planned->row_stride == latest.width * 4U &&
        planned->bgra.size() == static_cast<std::size_t>(latest.width) * latest.height * 4U)
        before = planned->bgra;
    const auto copy = find_move(before, latest, hints);
    if (!copy) return std::nullopt;
    moved_new_pixels_ = pixels_not_moved(before, latest, *copy);
    patcher_->apply_copy(*copy);
    last_move_ = std::pair{static_cast<std::int32_t>(copy->dst_x) - static_cast<std::int32_t>(copy->src_x),
                           static_cast<std::int32_t>(copy->dst_y) - static_cast<std::int32_t>(copy->src_y)};
    last_move_at_us_ = now_us;
    ++metrics_.surface_copies;
    return copy;
}

void HybridVisualController::pump_patches() {
    const auto& planned = patcher_->planned_frame();
    if (!planned) throw std::logic_error("progressive patches without a plan");
    const auto frame_id = patcher_->planned_frame_id();
    const auto captured_at_us = std::max<std::uint64_t>(1U, planned->captured_at_us);
    bool wrote{};
    sync_flow();
    auto restores = patcher_->take_restores();
    for (std::size_t first = 0; first < restores.size(); first += visual_exact_restore_maximum_rects) {
        const auto count = std::min(visual_exact_restore_maximum_rects, restores.size() - first);
        const VisualExactRestore restore{
            .surface_width = patcher_->width(),
            .surface_height = patcher_->height(),
            .rects = {restores.begin() + static_cast<std::ptrdiff_t>(first),
                      restores.begin() + static_cast<std::ptrdiff_t>(first + count)},
        };
        // All of them count as shown: whole with the last.
        const auto flags = first + count == restores.size() ? whole_flag() : std::uint8_t{};
        write(VisualMessageType::exact_restore, flags, patch_epoch_, frame_id, captured_at_us,
              encode_visual_exact_restore(restore), false);
        metrics_.restore_rects += count;
        wrote = true;
    }
    // Coarse pictures are small: all of them, before the patches.
    while (const auto coarse = patcher_->take_coarse()) {
        write(VisualMessageType::lz4_coarse_rect, whole_flag(), patch_epoch_, frame_id, captured_at_us,
              encode_visual_lz4_coarse_rect(*coarse), false);
        ++metrics_.coarse_blocks;
        wrote = true;
    }
    // Patches while the window allows: video and the cursor written after
    // them wait at most about 30 ms on the link.
    sync_flow();
    while (policy_.coded && flow_->may_write()) {
        const auto batch = patcher_->take_batch();
        if (!batch) break;
        const auto payload = encode_visual_pixel_batch(*batch);
        write(VisualMessageType::pixel_batch, whole_flag(), patch_epoch_, frame_id, captured_at_us, payload, false);
        ++metrics_.patch_batches;
        metrics_.patch_blocks += batch->rects.size();
        metrics_.patch_bytes += payload.size();
        wrote = true;
        sync_flow();
    }
    while (!policy_.coded && flow_->may_write()) {
        const auto patch = patcher_->take_patch();
        if (!patch) break;
        const auto payload = encode_visual_lz4_rect(*patch);
        write(VisualMessageType::lz4_rect, whole_flag(), patch_epoch_, frame_id, captured_at_us, payload, false);
        ++metrics_.patch_blocks;
        metrics_.patch_bytes += payload.size();
        wrote = true;
        sync_flow();
    }
    if (patcher_->complete()) {
        const auto commit = encode_visual_frame_commit({.base_frame_id = frame_id});
        write(VisualMessageType::frame_commit, visual_flag_frame_final, patch_epoch_, frame_id, captured_at_us,
              commit, false);
        wrote = true;
        PendingCommit pending{.frame_id = frame_id, .content_frame_id = patch_content_frame_id_, .sent_at_us = now(),
                              .digest = patcher_->mirror_digest()};
        // Time for what is still on the way, then the Viewer's digest.
        const auto rate = flow_->rate_bytes_per_second();
        pending.timeout_us = policy_.rect_ack_timeout_us +
                                (rate == 0 ? policy_.snapshot_ack_timeout_us
                                           : flow_->in_flight() * 1'000'000U / rate);
        commits_.push_back(pending);
        ++metrics_.patch_commits;
        mode_ = HybridVisualMode::awaiting_patch_ack;
    }
    if (wrote) ports_.wire->flush();
    sync_flow();
}

void HybridVisualController::video_idle() {
    if (mode_ != HybridVisualMode::quiescing) return;
    if (ports_.source == nullptr) throw std::logic_error("hybrid visual snapshot without an exact source");
    const auto queue_stats = ports_.video->queue();
    const auto obsolete_in_flight = snapshot_epoch_ != 0 && snapshot_epoch_ > epoch_;
    if (queue_stats.encoded_queue_current == 0 && (queue_stats.in_flight_current == 0 || obsolete_in_flight)) {
        if (policy_.progressive) {
            begin_patching();
            return;
        }
        auto snapshot = ports_.source->snapshot_latest_source();
        if (snapshot_epoch_ == 0) {
            throw std::logic_error("snapshot representation epoch was not reserved");
        }
        snapshot_frame_id_ = snapshot.frame_id;
        snapshot_content_frame_id_ = snapshot.content_frame_id;
        snapshot_sha256_ = core::sha256(snapshot.bgra);
        snapshot_source_updated_at_us_ = snapshot.source_updated_at_us;
        metrics_.snapshot_readback_ms.push_back(static_cast<double>(snapshot.readback_us) / 1000.0);
        if (!snapshot_wire_drain_.begin(snapshot.content_frame_id, static_cast<std::uint32_t>(snapshot.bgra.size()),
                                        snapshot.row_stride)) {
            throw std::logic_error("snapshot wire drain rejected canonical surface");
        }
        snapshot_wire_started_at_us_ = now();
        pending_snapshot_.emplace(std::move(snapshot));
        snapshot_bytes_written_ = 0;
        snapshot_judged_content_frame_id_ = 0;
        snapshot_judged_small_ = false;
        mode_ = HybridVisualMode::sending;
        report_snapshot_event("sending", snapshot_epoch_, snapshot_frame_id_, metrics_.snapshot_readback_ms.back(),
                              0.0, 0.0, 0.0, 0);
    }
}

std::vector<DirtyTileRect> merge_dirty_tiles(const std::vector<std::uint8_t>& dirty, const std::uint32_t columns,
                                             const std::uint32_t rows, const std::uint32_t surface_width,
                                             const std::uint32_t surface_height) {
    struct ActiveRun {
        std::uint32_t x{};
        std::uint32_t width{};
        std::size_t rectangle_index{};
    };
    std::vector<DirtyTileRect> rectangles;
    std::vector<ActiveRun> previous;
    for (std::uint32_t tile_y = 0; tile_y < rows; ++tile_y) {
        std::vector<ActiveRun> current;
        for (std::uint32_t tile_x = 0; tile_x < columns;) {
            if (dirty[static_cast<std::size_t>(tile_y) * columns + tile_x] == 0) {
                ++tile_x;
                continue;
            }
            const auto start = tile_x;
            while (tile_x < columns && dirty[static_cast<std::size_t>(tile_y) * columns + tile_x] != 0) {
                ++tile_x;
            }
            const auto run_width = tile_x - start;
            const auto continued = std::ranges::find_if(
                previous, [&](const ActiveRun& run) { return run.x == start && run.width == run_width; });
            if (continued != previous.end()) {
                auto& rectangle = rectangles[continued->rectangle_index];
                rectangle.height = std::min(surface_height - rectangle.y, rectangle.height + 16U);
                current.push_back(*continued);
            } else {
                const auto x = start * 16U;
                const auto y = tile_y * 16U;
                rectangles.push_back({
                    .x = x,
                    .y = y,
                    .width = std::min(surface_width - x, run_width * 16U),
                    .height = std::min(surface_height - y, 16U),
                });
                current.push_back({
                    .x = start,
                    .width = run_width,
                    .rectangle_index = rectangles.size() - 1U,
                });
            }
        }
        previous = std::move(current);
    }
    return rectangles;
}

}  // namespace rwn::desktop

namespace rwn::desktop {
namespace {

std::uint64_t elapsed_us(const std::chrono::steady_clock::time_point started) {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - started).count());
}

// `latest` against `base` in 16 px tiles, judged against the three limits:
// the decision, tile counts, ratio and bytes in `result`; the merged
// rectangles when selected.
}  // namespace

std::vector<DirtyTileRect> judge_tiles(const RawFrame& base, const RawFrame& latest,
                                       const std::uint32_t maximum_dirty_ratio_ppm,
                                       const std::uint32_t maximum_rectangles,
                                       const std::size_t maximum_packed_bytes, HybridRectCandidate& result) {
    const auto started = std::chrono::steady_clock::now();
    constexpr std::uint32_t tile = 16;
    const auto columns = (latest.width + tile - 1U) / tile;
    const auto rows = (latest.height + tile - 1U) / tile;
    const auto tile_count = static_cast<std::size_t>(columns) * rows;
    if (base.width != latest.width || base.height != latest.height) {
        // A new surface size: every tile is new.
        result.dirty_tiles = static_cast<std::uint32_t>(tile_count);
        result.dirty_ratio_ppm = 1'000'000U;
        result.compare_us = elapsed_us(started);
        result.decision = HybridRectDecision::ratio_exceeded;
        return {};
    }
    std::vector<std::uint8_t> dirty(tile_count, 0);
    for (std::uint32_t tile_y = 0; tile_y < rows; ++tile_y) {
        const auto top = tile_y * tile;
        const auto bottom = std::min(latest.height, top + tile);
        for (std::uint32_t tile_x = 0; tile_x < columns; ++tile_x) {
            const auto left = tile_x * tile;
            const auto bytes = static_cast<std::size_t>(std::min(latest.width, left + tile) - left) * 4U;
            for (auto y = top; y < bottom; ++y) {
                if (std::memcmp(base.bgra.data() + static_cast<std::size_t>(y) * base.row_stride + left * 4U,
                                latest.bgra.data() + static_cast<std::size_t>(y) * latest.row_stride + left * 4U,
                                bytes) != 0) {
                    dirty[static_cast<std::size_t>(tile_y) * columns + tile_x] = 1;
                    ++result.dirty_tiles;
                    break;
                }
            }
        }
    }
    result.compare_us = elapsed_us(started);
    result.dirty_ratio_ppm = tile_count == 0
        ? 0U
        : static_cast<std::uint32_t>(static_cast<std::uint64_t>(result.dirty_tiles) * 1'000'000U / tile_count);
    if (result.dirty_tiles == 0) {
        result.decision = HybridRectDecision::unchanged;
        return {};
    }
    if (result.dirty_ratio_ppm > maximum_dirty_ratio_ppm) {
        result.decision = HybridRectDecision::ratio_exceeded;
        return {};
    }
    auto merged = merge_dirty_tiles(dirty, columns, rows, latest.width, latest.height);
    result.merged_rectangles = static_cast<std::uint32_t>(merged.size());
    if (merged.empty() || merged.size() > maximum_rectangles) {
        result.decision = HybridRectDecision::rectangle_count_exceeded;
        return {};
    }
    for (const auto& rectangle : merged) {
        const auto bytes = static_cast<std::size_t>(rectangle.width) * rectangle.height * 4U;
        if (bytes > maximum_packed_bytes - result.packed_bytes) {
            result.decision = HybridRectDecision::byte_limit_exceeded;
            return {};
        }
        result.packed_bytes += bytes;
    }
    result.decision = HybridRectDecision::selected;
    return merged;
}

namespace {

bool same_pixels(const RawFrame& a, const RawFrame& b) {
    if (a.width != b.width || a.height != b.height) return false;
    const auto row = static_cast<std::size_t>(a.width) * 4U;
    for (std::uint32_t y = 0; y < a.height; ++y) {
        if (std::memcmp(a.bgra.data() + static_cast<std::size_t>(y) * a.row_stride,
                        b.bgra.data() + static_cast<std::size_t>(y) * b.row_stride, row) != 0)
            return false;
    }
    return true;
}

}  // namespace

CpuHybridExactSource::CpuHybridExactSource(std::function<std::uint64_t()> now_us) : now_us_(std::move(now_us)) {
    if (!now_us_) throw std::invalid_argument("CPU exact source needs a clock");
}

bool CpuHybridExactSource::update(RawFrame frame) {
    if (frame.width == 0 || frame.height == 0 || frame.row_stride < frame.width * 4U ||
        frame.bgra.size() < static_cast<std::size_t>(frame.row_stride) * frame.height)
        throw std::invalid_argument("CPU exact source needs BGRA8 frames");
    const bool changed = !latest_ || !same_pixels(*latest_, frame);
    latest_captured_at_us_ = frame.captured_at_us;
    latest_ = std::make_shared<const RawFrame>(std::move(frame));
    ++latest_frame_id_;
    if (changed) {
        latest_content_frame_id_ = latest_frame_id_;
        latest_updated_at_us_ = now_us_();
    }
    return changed;
}

std::optional<HybridSourceState> CpuHybridExactSource::latest_source_state() const {
    if (!latest_) return std::nullopt;
    return HybridSourceState{
        .frame_id = latest_frame_id_,
        .content_frame_id = latest_content_frame_id_,
        .captured_at_us = latest_captured_at_us_,
        .updated_at_us = latest_updated_at_us_,
        .width = latest_->width,
        .height = latest_->height,
    };
}

HybridExactSnapshot CpuHybridExactSource::snapshot_latest_source() {
    if (!latest_ || pending_) throw std::logic_error("CPU latest source is unavailable");
    const auto started = std::chrono::steady_clock::now();
    const auto& frame = *latest_;
    const auto packed = static_cast<std::size_t>(frame.width) * 4U;
    HybridExactSnapshot result{
        .frame_id = latest_frame_id_,
        .content_frame_id = latest_content_frame_id_,
        .captured_at_us = latest_captured_at_us_,
        .source_updated_at_us = latest_updated_at_us_,
        .readback_us = 0,
        .width = frame.width,
        .height = frame.height,
        .row_stride = static_cast<std::uint32_t>(packed),
        .bgra = std::vector<std::byte>(packed * frame.height),
    };
    for (std::uint32_t y = 0; y < frame.height; ++y) {
        std::memcpy(result.bgra.data() + static_cast<std::size_t>(y) * packed,
                    frame.bgra.data() + static_cast<std::size_t>(y) * frame.row_stride, packed);
    }
    result.readback_us = elapsed_us(started);
    pending_ = Target{latest_, latest_frame_id_, latest_content_frame_id_, latest_captured_at_us_};
    return result;
}

HybridRectCandidate CpuHybridExactSource::evaluate_latest_rect(const std::uint64_t base_frame_id,
                                                               const std::uint32_t maximum_dirty_ratio_ppm,
                                                               const std::uint32_t maximum_rectangles,
                                                               const std::size_t maximum_packed_bytes,
                                                               const bool reserve_target) {
    HybridRectCandidate result{
        .base_frame_id = base_frame_id,
        .target_frame_id = latest_frame_id_,
        .content_frame_id = latest_content_frame_id_,
        .captured_at_us = latest_captured_at_us_,
        .rectangles = {},
    };
    if (!base_ || base_->frame_id != base_frame_id || latest_frame_id_ <= base_frame_id || !latest_ ||
        (reserve_target && pending_)) {
        return result;
    }
    const auto& latest = *latest_;
    const auto merged = judge_tiles(*base_->frame, latest, maximum_dirty_ratio_ppm, maximum_rectangles,
                                    maximum_packed_bytes, result);
    if (result.decision != HybridRectDecision::selected || !reserve_target) return result;
    const auto readback_started = std::chrono::steady_clock::now();
    result.rectangles.reserve(merged.size());
    for (const auto& rectangle : merged) {
        const auto packed = static_cast<std::size_t>(rectangle.width) * 4U;
        VisualRawRect raw{
            .base_frame_id = base_frame_id,
            .surface_width = latest.width,
            .surface_height = latest.height,
            .x = rectangle.x,
            .y = rectangle.y,
            .width = rectangle.width,
            .height = rectangle.height,
            .row_stride = static_cast<std::uint32_t>(packed),
            .pixel_format = CanonicalPixelFormat::bgra8_premultiplied_srgb,
            .bgra = std::vector<std::byte>(packed * rectangle.height),
        };
        for (std::uint32_t row = 0; row < rectangle.height; ++row) {
            std::memcpy(raw.bgra.data() + static_cast<std::size_t>(row) * packed,
                        latest.bgra.data() + static_cast<std::size_t>(rectangle.y + row) * latest.row_stride +
                            static_cast<std::size_t>(rectangle.x) * 4U,
                        packed);
        }
        result.rectangles.push_back(std::move(raw));
    }
    result.readback_us = elapsed_us(readback_started);
    pending_ = Target{latest_, latest_frame_id_, latest_content_frame_id_, latest_captured_at_us_};
    return result;
}

HybridRectCandidate CpuHybridExactSource::evaluate_latest_against_pending(
    const std::uint32_t maximum_dirty_ratio_ppm, const std::uint32_t maximum_rectangles,
    const std::size_t maximum_packed_bytes) {
    HybridRectCandidate result{
        .base_frame_id = pending_ ? pending_->frame_id : 0U,
        .target_frame_id = latest_frame_id_,
        .content_frame_id = latest_content_frame_id_,
        .captured_at_us = latest_captured_at_us_,
        .rectangles = {},
    };
    if (!pending_ || !latest_ || latest_frame_id_ <= pending_->frame_id) return result;
    static_cast<void>(judge_tiles(*pending_->frame, *latest_, maximum_dirty_ratio_ppm, maximum_rectangles,
                                  maximum_packed_bytes, result));
    return result;
}

void CpuHybridExactSource::mark_refined() { refined_ = latest_; }

HybridRectCandidate CpuHybridExactSource::evaluate_latest_against_refined(
    const std::uint32_t maximum_dirty_ratio_ppm, const std::uint32_t maximum_rectangles,
    const std::size_t maximum_packed_bytes) {
    HybridRectCandidate result{
        .base_frame_id = 0U,
        .target_frame_id = latest_frame_id_,
        .content_frame_id = latest_content_frame_id_,
        .captured_at_us = latest_captured_at_us_,
        .rectangles = {},
    };
    if (!refined_ || !latest_) return result;
    static_cast<void>(judge_tiles(*refined_, *latest_, maximum_dirty_ratio_ppm, maximum_rectangles,
                                  maximum_packed_bytes, result));
    return result;
}

bool CpuHybridExactSource::promote_pending_exact(const std::uint64_t frame_id) {
    if (frame_id == 0 || !pending_ || pending_->frame_id != frame_id) return false;
    base_ = std::move(pending_);
    pending_.reset();
    return true;
}

void CpuHybridExactSource::invalidate_exact_base() noexcept {
    base_.reset();
    pending_.reset();
}

}  // namespace rwn::desktop
