#pragma once
// The hybrid visual controller both hosts use, driven with fake platform
// parts: a manual clock, a recording wire and video controls, and the CPU
// exact source. Pins the transition sequence video -> quiescing -> snapshot
// -> exact -> RAW_RECT -> video, its cancels, the cooldown and recovery.
#include "rwn/core/content_hash.hpp"
#include "rwn/desktop/hybrid_visual.hpp"
#include "test_support.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace hybrid_visual_tests {

using namespace rwn::desktop;

struct WrittenMessage {
    VisualMessageType type{};
    std::uint8_t flags{};
    std::uint64_t epoch{};
    std::uint64_t frame_id{};
    std::vector<std::byte> payload;
};

struct RecordingWire final : HybridVisualWire {
    std::vector<WrittenMessage> messages;
    std::size_t flushes{};
    void write(const VisualMessageType type, const std::uint8_t flags, const std::uint64_t epoch,
               const std::uint64_t frame_id, std::uint64_t, const std::span<const std::byte> payload,
               const bool flush) override {
        messages.push_back({type, flags, epoch, frame_id, {payload.begin(), payload.end()}});
        if (flush) ++flushes;
    }
    void flush() override { ++flushes; }
    [[nodiscard]] std::vector<VisualMessageType> types_since(const std::size_t first) const {
        std::vector<VisualMessageType> result;
        for (auto i = first; i < messages.size(); ++i) result.push_back(messages[i].type);
        return result;
    }
};

struct FakeVideo final : HybridVideoControl {
    int locks{};
    bool held{};
    bool submissions{true};
    bool liveness{true};
    int idrs{};
    std::uint64_t epoch{1};
    HybridEncoderQueue stats{};
    // Every call in order, to pin what happens under the submission gate.
    std::vector<std::string> events;
    void lock() override {
        RWN_CHECK(!held);
        held = true;
        ++locks;
        events.emplace_back("lock");
    }
    void unlock() override {
        RWN_CHECK(held);
        held = false;
        events.emplace_back("unlock");
    }
    void set_submissions_enabled(const bool enabled) override {
        submissions = enabled;
        events.emplace_back(enabled ? "submissions on" : "submissions off");
    }
    void set_liveness_enabled(const bool enabled) override {
        liveness = enabled;
        events.emplace_back(enabled ? "liveness on" : "liveness off");
    }
    void force_next_idr() override {
        ++idrs;
        events.emplace_back("idr");
    }
    // Outside the gate only while submissions are off (the RAW_RECT epoch
    // after a snapshot ACK); the event order pins the other cases.
    void publish_epoch(const std::uint64_t value) override {
        RWN_CHECK(held || !submissions);
        epoch = value;
        events.emplace_back("epoch " + std::to_string(value));
    }
    [[nodiscard]] HybridEncoderQueue queue() const override { return stats; }
    [[nodiscard]] std::vector<std::string> take_events() { return std::exchange(events, {}); }
};

constexpr std::uint64_t generation = 41;

RawFrame picture(const std::uint32_t width, const std::uint32_t height, const std::uint8_t shade) {
    RawFrame frame{.frame_id = 0, .captured_at_us = 1, .width = width, .height = height, .row_stride = width * 4U,
                   .bgra = std::vector<std::byte>(static_cast<std::size_t>(width) * height * 4U)};
    for (std::size_t i = 0; i < frame.bgra.size(); ++i)
        frame.bgra[i] = i % 4U == 3U ? std::byte{255} : static_cast<std::byte>((i / 4U + shade) % 251U);
    return frame;
}

// Pixels (x, y) .. (x + w, y + h) changed.
RawFrame with_patch(RawFrame frame, const std::uint32_t x, const std::uint32_t y, const std::uint32_t w,
                    const std::uint32_t h) {
    for (auto row = y; row < y + h; ++row)
        for (auto column = x; column < x + w; ++column)
            frame.bgra[static_cast<std::size_t>(row) * frame.row_stride + column * 4U] ^= std::byte{0x5a};
    return frame;
}

struct Rig {
    std::uint64_t clock{};
    RecordingWire wire;
    FakeVideo video;
    std::vector<std::string> reports;
    CpuHybridExactSource source{[this] { return clock; }};
    std::optional<HybridVisualController> controller;

    explicit Rig(const HybridVisualPolicy policy = HybridVisualPolicy::defaults(false, true)) {
        controller.emplace(policy, generation, 1,
                           HybridVisualPorts{.source = &source, .video = &video, .wire = &wire,
                                             .now_us = [this] { return clock; }, .lifecycle = nullptr,
                                             .report = [this](HybridReportKind kind, std::string_view line) {
                                                 if (kind == HybridReportKind::snapshot_event)
                                                     reports.emplace_back(line);
                                             }});
    }
    bool step(const bool recover = false, const std::optional<FrameCommitAck>& ack = std::nullopt) {
        return controller->step(recover, ack);
    }
    HybridVisualController& operator*() { return *controller; }
    HybridVisualController* operator->() { return &*controller; }
    // The ACK the Viewer sends for the last committed frame (snapshot or
    // RAW_RECT transaction), with the digest the canonical state reaches.
    [[nodiscard]] FrameCommitAck ack_for(const rwn::core::Sha256Digest& digest) const {
        const auto& commit = wire.messages.back();
        return FrameCommitAck{generation, commit.epoch, commit.frame_id, digest};
    }
};

// Sends quiet passes until the snapshot is out, returning its digest.
rwn::core::Sha256Digest snapshot_digest(const Rig& rig, const std::size_t first) {
    rwn::core::Sha256Accumulator hash;
    for (auto i = first; i < rig.wire.messages.size(); ++i) {
        if (rig.wire.messages[i].type != VisualMessageType::full_snapshot) continue;
        const auto chunk = decode_visual_full_snapshot_chunk(rig.wire.messages[i].payload);
        hash.update(chunk.chunk);
    }
    return hash.finish();
}

inline void moves_through_snapshot_exact_and_back_to_video() {
    Rig rig;
    rig.source.update(picture(320, 240, 0));  // 300 tiles: one is 0.33 %
    rig.clock = 100'000;
    RWN_CHECK(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::video && rig.wire.messages.empty());
    static_cast<void>(rig.video.take_events());
    // Quiet for 150 ms: STATE_RESET into a reserved snapshot epoch, video off.
    rig.clock = 150'000;
    RWN_CHECK(rig.step());
    // Submissions stop before the gate is taken, so the producer cannot
    // re-enter; the epoch changes under the gate.
    RWN_CHECK(rig.video.take_events() ==
              (std::vector<std::string>{"submissions off", "lock", "liveness off", "epoch 2", "unlock"}));
    RWN_CHECK(rig->mode() == HybridVisualMode::quiescing && rig->epoch() == 2U && rig.video.epoch == 2U);
    RWN_CHECK(!rig.video.submissions && !rig.video.liveness && rig->metrics().snapshot_attempts == 1U);
    RWN_CHECK(rig.wire.types_since(0) == std::vector{VisualMessageType::state_reset});
    // The encoder has drained: the snapshot starts, then goes out.
    rig->video_idle();
    RWN_CHECK(rig->mode() == HybridVisualMode::sending);
    const auto snapshot_start = rig.wire.messages.size();
    rig.clock += 1'000;
    RWN_CHECK(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_ack);
    // 300 KB in chunks of at most 64 KiB, the last one final, then the commit.
    const auto sent = rig.wire.types_since(snapshot_start);
    RWN_CHECK(sent.size() == 6U && sent.back() == VisualMessageType::frame_commit);
    for (std::size_t i = 0; i + 1 < sent.size(); ++i) {
        RWN_CHECK(sent[i] == VisualMessageType::full_snapshot);
        RWN_CHECK(((rig.wire.messages[snapshot_start + i].flags & visual_flag_frame_final) != 0) == (i == 4U));
    }
    const auto snapshot_ack = rig.ack_for(snapshot_digest(rig, snapshot_start));
    RWN_CHECK(snapshot_ack.representation_epoch == 2U && snapshot_ack.frame_id == 1U);
    // The ACK: exact, with a STATE_RESET into the RAW_RECT epoch.
    rig.clock += 5'000;
    const auto exact_start = rig.wire.messages.size();
    RWN_CHECK(rig.step(false, snapshot_ack));
    RWN_CHECK(rig->mode() == HybridVisualMode::exact && rig->epoch() == 3U);
    RWN_CHECK(rig.wire.types_since(exact_start) == std::vector{VisualMessageType::state_reset});
    RWN_CHECK(rig.reports.back().starts_with("RWN_SNAPSHOT event=exact epoch=2 frame=1 "));
    // A small change: one RAW_RECT transaction against the snapshot.
    const auto base = picture(320, 240, 0);
    rig.source.update(with_patch(base, 3, 3, 4, 2));
    rig.clock += 10'000;
    const auto rect_start = rig.wire.messages.size();
    RWN_CHECK(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_rect_ack && rig->metrics().rect_transactions == 1U);
    RWN_CHECK(rig.wire.types_since(rect_start) ==
              (std::vector{VisualMessageType::raw_rect, VisualMessageType::frame_commit}));
    const auto rectangle = decode_visual_raw_rect(rig.wire.messages[rect_start].payload);
    RWN_CHECK(rectangle.base_frame_id == 1U && rectangle.x == 0U && rectangle.y == 0U &&
              rectangle.width == 16U && rectangle.height == 16U);
    RWN_CHECK(decode_visual_frame_commit(rig.wire.messages.back().payload).base_frame_id == 1U);
    const std::vector<VisualRawRect> patched{rectangle};
    const auto rect_digest = advance_canonical_rect_digest(rwn::core::sha256(base.bgra),
                                                           rig.wire.messages.back().frame_id, patched);
    rig.clock += 5'000;
    RWN_CHECK(rig.step(false, rig.ack_for(rect_digest)));
    RWN_CHECK(rig->mode() == HybridVisualMode::exact);
    // A large change: back to video with an IDR, then the cooldown.
    rig.source.update(picture(320, 240, 90));
    rig.clock += 10'000;
    const auto video_start = rig.wire.messages.size();
    static_cast<void>(rig.video.take_events());
    RWN_CHECK(rig.step());
    // The whole resync under the gate: video resumes in the new epoch with an IDR.
    RWN_CHECK(rig.video.take_events() == (std::vector<std::string>{"lock", "submissions off", "epoch 4", "idr",
                                                                   "submissions on", "liveness on", "unlock"}));
    RWN_CHECK(!rig.video.held);
    RWN_CHECK(rig->mode() == HybridVisualMode::video && rig->epoch() == 4U && rig.video.epoch == 4U);
    RWN_CHECK(rig.video.idrs == 1 && rig.video.submissions && rig.video.liveness);
    RWN_CHECK(rig.wire.types_since(video_start) == std::vector{VisualMessageType::state_reset});
    RWN_CHECK(decode_visual_state_reset(rig.wire.messages.back().payload).reason ==
              VisualStateResetReason::representation_transition);
    RWN_CHECK(rig->metrics().rect_cancels == 1U && rig->metrics().snapshot_cooldown_entries == 1U);
    RWN_CHECK(rig.reports.back().starts_with("RWN_SNAPSHOT event=forced_idr_video epoch=4 "));
}

// Quiet, then the source changes again before the snapshot was taken.
inline void a_change_while_quiescing_cancels_the_snapshot() {
    Rig rig;
    rig.source.update(picture(32, 32, 0));
    rig.clock = 160'000;
    RWN_CHECK(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::quiescing);
    rig.source.update(picture(32, 32, 7));
    rig.clock += 1'000;
    RWN_CHECK(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::video && rig->metrics().snapshot_cancels == 1U);
    RWN_CHECK(rig->epoch() == 3U && rig.video.idrs == 1 && rig.video.submissions);
}

// After a return to video the snapshot waits out the cooldown even when the
// source has been quiet longer than the quiet gate.
inline void the_cooldown_delays_the_next_snapshot() {
    Rig rig;
    rig.source.update(picture(32, 32, 0));
    rig.clock = 160'000;
    RWN_CHECK(rig.step());
    rig.source.update(picture(32, 32, 7));
    rig.clock = 161'000;
    RWN_CHECK(rig.step());  // cancelled at 161 ms: no snapshot before 661 ms
    RWN_CHECK(rig->mode() == HybridVisualMode::video);
    rig.clock = 400'000;
    RWN_CHECK(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::video);
    rig.clock = 661'000;
    RWN_CHECK(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::quiescing && rig->metrics().snapshot_attempts == 2U);
}

// Gets the rig into exact mode with an acknowledged snapshot.
void reach_exact(Rig& rig, const RawFrame& frame) {
    rig.source.update(frame);
    rig.clock += 200'000;
    RWN_CHECK(rig.step());
    rig->video_idle();
    const auto start = rig.wire.messages.size();
    while (rig->mode() == HybridVisualMode::sending) RWN_CHECK(rig.step());
    RWN_CHECK(rig.step(false, rig.ack_for(snapshot_digest(rig, start))));
    RWN_CHECK(rig->mode() == HybridVisualMode::exact);
}

inline void recovery_and_timeouts_return_to_video() {
    {
        Rig rig;
        reach_exact(rig, picture(32, 32, 0));
        RWN_CHECK(rig.step(true));
        RWN_CHECK(rig->mode() == HybridVisualMode::video && rig.video.idrs == 1);
        RWN_CHECK(decode_visual_state_reset(rig.wire.messages.back().payload).reason ==
                  VisualStateResetReason::snapshot_required);
    }
    {
        // The snapshot is never acknowledged: back to video after 1 s.
        Rig rig;
        rig.source.update(picture(32, 32, 0));
        rig.clock = 200'000;
        RWN_CHECK(rig.step());
        rig->video_idle();
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_ack);
        rig.clock += 999'000;
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_ack);
        rig.clock += 1'000;
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::video && rig->metrics().snapshot_cancels == 1U);
    }
    {
        // A RAW_RECT transaction is never acknowledged: back after 100 ms.
        Rig rig;
        const auto base = picture(320, 240, 0);
        reach_exact(rig, base);
        rig.source.update(with_patch(base, 1, 1, 2, 2));
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_rect_ack);
        rig.clock += 100'000;
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::video && rig->metrics().rect_cancels == 1U);
    }
    {
        // An ACK for the frame in flight with another digest.
        Rig rig;
        rig.source.update(picture(32, 32, 0));
        rig.clock = 200'000;
        RWN_CHECK(rig.step());
        rig->video_idle();
        RWN_CHECK(rig.step());
        auto wrong = rig.ack_for({});
        RWN_CHECK(!rig.step(false, wrong) || rig->mode() == HybridVisualMode::video);
        RWN_CHECK(rig->mode() == HybridVisualMode::video && rig->metrics().stale_snapshot_acks == 1U);
        RWN_CHECK(decode_visual_state_reset(rig.wire.messages.back().payload).reason ==
                  VisualStateResetReason::base_mismatch);
    }
}

// A RAW_RECT ACK for the transaction in flight with another digest: the
// Viewer's canonical picture differs, so back to video (base_mismatch).
inline void a_rect_ack_with_another_digest_resyncs() {
    Rig rig;
    const auto base = picture(320, 240, 0);
    reach_exact(rig, base);
    rig.source.update(with_patch(base, 1, 1, 2, 2));
    rig.clock += 1'000;
    RWN_CHECK(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_rect_ack);
    const auto epoch = rig->epoch();
    rig.clock += 1'000;
    static_cast<void>(rig.step(false, rig.ack_for({})));
    RWN_CHECK(rig->mode() == HybridVisualMode::video && rig->epoch() == epoch + 1U);
    RWN_CHECK(rig->metrics().rect_cancels == 1U && rig->metrics().stale_snapshot_acks == 1U);
    RWN_CHECK(decode_visual_state_reset(rig.wire.messages.back().payload).reason ==
              VisualStateResetReason::base_mismatch);
    RWN_CHECK(rig.video.idrs == 1 && rig.video.submissions);
}

// With snapshot_ack_bytes_per_second, a large snapshot's ACK may take as
// long as its bytes need at that rate (never less than the fixed timeout):
// a slow link's late ACK is accepted, with no new snapshot.
inline void a_slow_snapshot_ack_is_accepted() {
    auto policy = HybridVisualPolicy::defaults(false, true);
    policy.snapshot_ack_timeout_us = 4'000'000U;
    policy.snapshot_ack_bytes_per_second = 1024U * 1024U;
    // 1920x1080 BGRA: 8 294 400 bytes, 7.91 s at 1 MiB/s.
    const auto sent_snapshot = [&](Rig& rig) {
        rig.source.update(picture(1920, 1080, 0));
        rig.clock = 200'000;
        RWN_CHECK(rig.step());
        rig->video_idle();
        const auto start = rig.wire.messages.size();
        while (rig->mode() == HybridVisualMode::sending) RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_ack);
        return start;
    };
    {
        Rig rig(policy);
        const auto start = sent_snapshot(rig);
        const auto ack = rig.ack_for(snapshot_digest(rig, start));
        rig.clock += 7'000'000;
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_ack);
        RWN_CHECK(rig.step(false, ack));
        RWN_CHECK(rig->mode() == HybridVisualMode::exact && rig->metrics().snapshot_cancels == 0U &&
                  rig->metrics().snapshot_attempts == 1U);
    }
    {
        // No ACK at all: the scaled timeout still ends the wait.
        Rig rig(policy);
        static_cast<void>(sent_snapshot(rig));
        rig.clock += 7'900'000;
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_ack);
        rig.clock += 20'000;
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::video && rig->metrics().snapshot_cancels == 1U);
    }
    {
        // A small snapshot keeps the fixed timeout.
        Rig rig(policy);
        rig.source.update(picture(32, 32, 0));
        rig.clock = 200'000;
        RWN_CHECK(rig.step());
        rig->video_idle();
        RWN_CHECK(rig.step());
        rig.clock += 3'999'000;
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_ack);
        rig.clock += 1'000;
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::video);
    }
    // The Mac's default: a fixed 1 s, whatever the size.
    RWN_CHECK(HybridVisualPolicy::defaults(false, true).snapshot_ack_bytes_per_second == 0U);
}

// A newer picture while the snapshot is on the wire supersedes it.
inline void a_newer_source_supersedes_the_snapshot_on_the_wire() {
    Rig rig;
    rig.source.update(picture(640, 480, 0));  // 1.2 MB: three bursts
    rig.clock = 200'000;
    RWN_CHECK(rig.step());
    rig->video_idle();
    RWN_CHECK(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::sending);
    rig.source.update(picture(640, 480, 3));
    RWN_CHECK(!rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::video && rig->metrics().snapshot_cancels == 1U);
}

// Without video every resync is a new snapshot, at once and with no cooldown.
inline void exact_only_never_uses_video() {
    Rig rig(HybridVisualPolicy::defaults(true, true));
    rig.video.submissions = rig.video.liveness = false;
    rig.source.update(picture(32, 32, 0));
    RWN_CHECK(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::quiescing);
    rig->video_idle();
    const auto start = rig.wire.messages.size();
    RWN_CHECK(rig.step());
    RWN_CHECK(rig.step(false, rig.ack_for(snapshot_digest(rig, start))));
    RWN_CHECK(rig->mode() == HybridVisualMode::exact);
    // A full-screen change is still RAW_RECT (the selector is opened up).
    rig.source.update(picture(32, 32, 50));
    RWN_CHECK(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_rect_ack);
    RWN_CHECK(rig.step(true));
    RWN_CHECK(rig->mode() == HybridVisualMode::quiescing && rig.video.idrs == 0 && !rig.video.submissions);
    RWN_CHECK(rig.reports.back().starts_with("RWN_SNAPSHOT event=exact_resync "));
}

inline void the_cpu_source_judges_like_the_tile_analyzer() {
    std::uint64_t clock{};
    CpuHybridExactSource source([&] { return clock; });
    const auto base = picture(160, 64, 0);  // 10 x 4 tiles
    RWN_CHECK(source.update(base));
    RWN_CHECK(!source.update(base));
    RWN_CHECK(source.latest_source_state()->content_frame_id == 1U);
    RWN_CHECK(source.evaluate_latest_rect(1, 1'000'000, 8, 1U << 20, false).decision ==
              HybridRectDecision::not_ready);
    auto snapshot = source.snapshot_latest_source();
    rwn::test::require_throws<std::logic_error>([&] { static_cast<void>(source.snapshot_latest_source()); },
                                                "one pending target at a time");
    RWN_CHECK(source.promote_pending_exact(snapshot.frame_id));
    RWN_CHECK(snapshot.bgra == base.bgra && snapshot.row_stride == 640U);
    source.update(base);  // a newer capture, same pixels
    RWN_CHECK(source.evaluate_latest_rect(snapshot.frame_id, 1'000'000, 8, 1U << 20, false).decision ==
              HybridRectDecision::unchanged);
    // Two tiles in one row merge into one rectangle; the next row continues it.
    source.update(with_patch(base, 2, 2, 20, 20));
    auto selected = source.evaluate_latest_rect(snapshot.frame_id, 1'000'000, 8, 1U << 20, true);
    RWN_CHECK(selected.decision == HybridRectDecision::selected && selected.dirty_tiles == 4U &&
              selected.dirty_ratio_ppm == 100'000U && selected.merged_rectangles == 1U);
    RWN_CHECK(selected.rectangles.size() == 1U && selected.rectangles[0].width == 32U &&
              selected.rectangles[0].height == 32U && selected.packed_bytes == 32U * 32U * 4U);
    RWN_CHECK(source.evaluate_latest_rect(snapshot.frame_id, 1'000'000, 8, 1U << 20, true).decision ==
              HybridRectDecision::not_ready);  // a target is pending
    RWN_CHECK(source.evaluate_latest_rect(snapshot.frame_id, 50'000, 8, 1U << 20, false).decision ==
              HybridRectDecision::ratio_exceeded);
    RWN_CHECK(source.evaluate_latest_rect(snapshot.frame_id, 1'000'000, 8, 100, false).decision ==
              HybridRectDecision::byte_limit_exceeded);
    source.update(with_patch(with_patch(base, 0, 0, 1, 1), 40, 40, 1, 1));
    RWN_CHECK(source.evaluate_latest_rect(snapshot.frame_id, 1'000'000, 1, 1U << 20, false).decision ==
              HybridRectDecision::rectangle_count_exceeded);
    // Another surface size: everything changed.
    source.update(picture(96, 64, 0));
    RWN_CHECK(source.evaluate_latest_rect(snapshot.frame_id, 1'000'000, 8, 1U << 20, false).decision ==
              HybridRectDecision::ratio_exceeded);
    source.invalidate_exact_base();
    RWN_CHECK(!source.promote_pending_exact(selected.target_frame_id));
}

inline void dirty_tiles_merge_into_rectangles() {
    // 3 x 3 tiles over a 40 x 40 surface (the last tiles are 8 px).
    const std::vector<std::uint8_t> dirty{1, 1, 0,
                                          1, 1, 0,
                                          0, 0, 1};
    const auto merged = merge_dirty_tiles(dirty, 3, 3, 40, 40);
    RWN_CHECK(merged.size() == 2U);
    RWN_CHECK(merged[0].x == 0U && merged[0].y == 0U && merged[0].width == 32U && merged[0].height == 32U);
    RWN_CHECK(merged[1].x == 32U && merged[1].y == 32U && merged[1].width == 8U && merged[1].height == 8U);
}

}  // namespace hybrid_visual_tests
