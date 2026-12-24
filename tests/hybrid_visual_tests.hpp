#pragma once
// The hybrid visual controller both hosts use, driven with fake platform
// parts: a manual clock, a recording wire and video controls, and the CPU
// exact source. Pins the transition sequence video -> quiescing -> snapshot
// -> exact -> RAW_RECT -> video, its cancels, the cooldown and recovery.
#include "rwn/core/content_hash.hpp"
#include "rwn/desktop/hybrid_visual.hpp"
#include "rwn/desktop/lz4_block.hpp"
#include "progressive_patcher_tests.hpp"
#include "simulated_link.hpp"
#include "test_support.hpp"

#include <cstdint>
#include <iostream>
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
    // Visual bytes written, counted as the Viewer counts them for receipts.
    std::uint64_t bytes{};
    std::size_t flushes{};
    void write(const VisualMessageType type, const std::uint8_t flags, const std::uint64_t epoch,
               const std::uint64_t frame_id, std::uint64_t, const std::span<const std::byte> payload,
               const bool flush) override {
        messages.push_back({type, flags, epoch, frame_id, {payload.begin(), payload.end()}});
        bytes += visual_message_header_size + payload.size();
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
    void request_refine() override {
        ++refines;
        events.emplace_back("refine");
    }
    int refines{};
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
                                             },
                                             .bytes_written = [this] { return wire.bytes; }});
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

// A Viewer that always needs longer than the timeout (a computer busy with
// something else, a slow link) still gets its exact picture: each time the
// host gives up it waits twice as long for the next one, up to a limit. It
// used to give up on every one, for ever, and send the whole picture again.
inline void a_viewer_that_always_answers_late_gets_an_exact_picture() {
    // The Mac's policy: 1 s, whatever the size.
    Rig rig;
    std::uint64_t pictures{};
    // One quiet picture whose ACK comes `answer_us` after it is out; whether
    // the host was still waiting for it.
    const auto offer = [&](const std::uint64_t answer_us) {
        rig.source.update(picture(320, 240, static_cast<std::uint8_t>(++pictures)));
        rig.clock += 9'000'000;  // the quiet gate and any cooldown are over
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::quiescing);
        rig->video_idle();
        const auto start = rig.wire.messages.size();
        while (rig->mode() == HybridVisualMode::quiescing || rig->mode() == HybridVisualMode::sending)
            RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_ack);
        const auto ack = rig.ack_for(snapshot_digest(rig, start));
        rig.clock += answer_us - 1'000;
        RWN_CHECK(rig.step());
        const bool waiting = rig->mode() == HybridVisualMode::awaiting_ack;
        rig.clock += 1'000;
        static_cast<void>(rig.step(false, ack));
        RWN_CHECK(waiting == (rig->mode() == HybridVisualMode::exact));
        return waiting;
    };
    RWN_CHECK(!offer(3'500'000));  // 1 s
    RWN_CHECK(!offer(3'500'000));  // 2 s
    RWN_CHECK(offer(3'500'000));   // 4 s
    RWN_CHECK(rig->metrics().snapshot_cancels == 2U);
}

// The wait for an answer that never comes stays bounded, and an answer that
// came makes the next wait short again.
inline void the_wait_for_a_late_answer_is_bounded() {
    Rig rig;
    std::uint64_t pictures{};
    const auto waited_us = [&](const bool answered) {
        rig.source.update(picture(320, 240, static_cast<std::uint8_t>(++pictures)));
        rig.clock += 9'000'000;
        RWN_CHECK(rig.step());
        rig->video_idle();
        const auto start = rig.wire.messages.size();
        while (rig->mode() == HybridVisualMode::quiescing || rig->mode() == HybridVisualMode::sending)
            RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_ack);
        const auto since = rig.clock;
        if (answered) {
            static_cast<void>(rig.step(false, rig.ack_for(snapshot_digest(rig, start))));
            RWN_CHECK(rig->mode() == HybridVisualMode::exact);
            // Everything changes: back to video.
            rig.source.update(picture(320, 240, static_cast<std::uint8_t>(++pictures)));
            static_cast<void>(rig.step());
            RWN_CHECK(rig->mode() == HybridVisualMode::video);
            return std::uint64_t{};
        }
        while (rig->mode() == HybridVisualMode::awaiting_ack) {
            rig.clock += 100'000;
            static_cast<void>(rig.step());
        }
        return rig.clock - since;
    };
    for (const std::uint64_t expected : {1'000'000U, 2'000'000U, 4'000'000U, 8'000'000U, 8'000'000U, 8'000'000U})
        RWN_CHECK(waited_us(false) == expected);
    static_cast<void>(waited_us(true));
    RWN_CHECK(waited_us(false) == 1'000'000U);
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

// The slow-link options, as the Windows host sets them. The defaults (the
// Mac's) keep every one of them off.
HybridVisualPolicy slow_link_policy() {
    auto policy = HybridVisualPolicy::defaults(false, true);
    policy.snapshot_survives_small_changes = true;
    policy.reentry_cooldown_max_us = 8'000'000U;
    policy.snapshot_transfer_limit_us = 1'500'000U;
    return policy;
}

inline void the_slow_link_options_are_off_by_default() {
    const auto policy = HybridVisualPolicy::defaults(false, true);
    RWN_CHECK(!policy.snapshot_survives_small_changes);
    RWN_CHECK(policy.reentry_cooldown_max_us == policy.reentry_cooldown_us);
    RWN_CHECK(policy.snapshot_transfer_limit_us == 0U);
}

// With snapshot_survives_small_changes, a change the RAW_RECT selector takes
// does not cancel the snapshot on the wire: it commits, and the difference
// follows as one RAW_RECT transaction against it. A larger change still
// goes back to video.
inline void a_small_change_keeps_the_snapshot() {
    {
        Rig rig(slow_link_policy());
        const auto base = picture(640, 480, 0);  // 1.2 MB: three bursts
        rig.source.update(base);
        rig.clock = 200'000;
        RWN_CHECK(rig.step());
        rig->video_idle();
        const auto start = rig.wire.messages.size();
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::sending);
        const auto caret = with_patch(base, 300, 200, 2, 20);
        rig.source.update(caret);
        rig.clock += 1'000;
        while (rig->mode() == HybridVisualMode::sending) RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_ack && rig->metrics().snapshot_cancels == 0U);
        // The ACK makes it the exact base, and the same pass sends the caret
        // against it.
        const auto rect_start = rig.wire.messages.size();
        RWN_CHECK(rig.step(false, rig.ack_for(snapshot_digest(rig, start))));
        RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_rect_ack);
        RWN_CHECK(rig.wire.types_since(rect_start) ==
                  (std::vector{VisualMessageType::state_reset, VisualMessageType::raw_rect,
                               VisualMessageType::frame_commit}));
        RWN_CHECK(decode_visual_raw_rect(rig.wire.messages[rect_start + 1U].payload).base_frame_id ==
                  rig.wire.messages[start].frame_id);
    }
    {
        Rig rig(slow_link_policy());
        rig.source.update(picture(640, 480, 0));
        rig.clock = 200'000;
        RWN_CHECK(rig.step());
        rig->video_idle();
        RWN_CHECK(rig.step());
        rig.source.update(picture(640, 480, 3));
        RWN_CHECK(!rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::video && rig->metrics().snapshot_cancels == 1U);
    }
    {
        // While quiescing (the snapshot is not taken yet) any change waits
        // for it: the snapshot takes the latest picture.
        Rig rig(slow_link_policy());
        rig.source.update(picture(32, 32, 0));
        rig.clock = 160'000;
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::quiescing);
        rig.source.update(picture(32, 32, 7));
        rig.clock += 1'000;
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::quiescing && rig->metrics().snapshot_cancels == 0U);
        rig->video_idle();
        RWN_CHECK(rig->mode() == HybridVisualMode::sending && rig->snapshot_frame_id() == 2U);
    }
}

// Consecutive snapshot cancels double the cooldown: 0.5, 1, 2, 4, 8 s, then
// 8 s; a committed snapshot starts again at 0.5 s.
inline void cancels_back_off_the_next_snapshot() {
    auto policy = HybridVisualPolicy::defaults(false, true);
    policy.reentry_cooldown_max_us = 8'000'000U;
    Rig rig(policy);
    std::uint8_t shade = 0;
    rig.source.update(picture(32, 32, shade));
    rig.clock = 200'000;
    for (const std::uint64_t expected : {500'000U, 1'000'000U, 2'000'000U, 4'000'000U, 8'000'000U, 8'000'000U}) {
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::quiescing);
        rig.source.update(picture(32, 32, ++shade));
        rig.clock += 1'000;
        RWN_CHECK(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::video);
        RWN_CHECK(rig->metrics().snapshot_reentry_not_before_us == rig.clock + expected);
        rig.clock += expected;
    }
    // A commit, then a cancel: 0.5 s again.
    RWN_CHECK(rig.step());
    rig->video_idle();
    const auto start = rig.wire.messages.size();
    RWN_CHECK(rig.step());
    RWN_CHECK(rig.step(false, rig.ack_for(snapshot_digest(rig, start))));
    RWN_CHECK(rig->mode() == HybridVisualMode::exact);
    // The recovery itself waits the base cooldown (as on the Mac).
    RWN_CHECK(rig.step(true));
    rig.clock += 1'000;
    rig.source.update(picture(32, 32, ++shade));
    rig.clock += 600'000;
    RWN_CHECK(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::quiescing);
    rig.source.update(picture(32, 32, ++shade));
    rig.clock += 1'000;
    RWN_CHECK(rig.step());
    RWN_CHECK(rig->metrics().snapshot_reentry_not_before_us == rig.clock + 500'000U);
}

// A Viewer model behind a simulated link: applies what arrives and ACKs
// each commit with the digest it reaches.
struct LinkRig {
    std::uint64_t clock{};
    rwn::test::SimulatedLink link;
    FakeVideo video;
    CpuHybridExactSource source{[this] { return clock; }};
    std::optional<HybridVisualController> controller;
    rwn::core::Sha256Accumulator snapshot_hash;
    std::vector<VisualRawRect> rects;
    rwn::core::Sha256Digest digest{};
    std::uint64_t snapshot_commits{};
    std::uint64_t rect_commits{};

    LinkRig(const rwn::test::LinkShape shape, const HybridVisualPolicy policy) : link(shape, clock) {
        controller.emplace(policy, generation, 1,
                           HybridVisualPorts{.source = &source, .video = &video, .wire = &link,
                                             .now_us = [this] { return clock; }, .lifecycle = nullptr,
                                             .report = [](HybridReportKind, std::string_view) {}});
    }
    void arrive(const rwn::test::LinkMessage& message) {
        switch (message.type) {
        case VisualMessageType::state_reset:
            snapshot_hash = {};
            rects.clear();
            return;
        case VisualMessageType::full_snapshot:
            snapshot_hash.update(decode_visual_full_snapshot_chunk(message.payload).chunk);
            return;
        case VisualMessageType::raw_rect:
            rects.push_back(decode_visual_raw_rect(message.payload));
            return;
        case VisualMessageType::frame_commit:
            if (rects.empty()) {
                digest = snapshot_hash.finish();
                snapshot_hash = {};
                ++snapshot_commits;
            } else {
                digest = advance_canonical_rect_digest(digest, message.frame_id, rects);
                rects.clear();
                ++rect_commits;
            }
            link.send_back(FrameCommitAck{generation, message.epoch, message.frame_id, digest}, message);
            return;
        default:
            return;
        }
    }
    // One host pass, as the Windows host's loop makes them (no video here:
    // the producer is always idle).
    void pass() {
        link.deliver([this](const rwn::test::LinkMessage& message) { arrive(message); });
        static_cast<void>(controller->step(false, link.take_ack()));
        controller->video_idle();
    }
};

struct CaretRun {
    std::uint64_t changes{};
    std::uint64_t snapshot_commits{};
    std::uint64_t rect_commits{};
    std::uint64_t snapshot_cancels{};
    std::uint64_t refines{};
    std::uint64_t idrs{};
    // What the controller wrote in the second half of the run.
    std::uint64_t late_bytes{};
};

// A 1080p desktop whose caret (2 x 20 px) blinks every 530 ms, for 20 s.
CaretRun caret_blinks(const rwn::test::LinkShape shape, const HybridVisualPolicy& policy) {
    LinkRig rig(shape, policy);
    const auto base = picture(1920, 1080, 0);
    const auto caret = with_patch(base, 900, 500, 2, 20);
    CaretRun run;
    rig.source.update(base);
    std::uint64_t next_blink = 530'000;
    bool shown = false;
    std::uint64_t half_bytes{};
    bool half{};
    while (rig.clock < 20'000'000U) {
        if (rig.clock >= next_blink) {
            shown = !shown;
            rig.source.update(shown ? caret : base);
            ++run.changes;
            next_blink += 530'000;
        }
        if (!half && rig.clock >= 10'000'000U) {
            half = true;
            half_bytes = rig.link.bytes_written;
        }
        rig.pass();
        rig.clock += 5'000;
    }
    const auto& metrics = rig.controller->metrics();
    run.snapshot_commits = rig.snapshot_commits;
    run.rect_commits = rig.rect_commits;
    run.snapshot_cancels = metrics.snapshot_cancels;
    run.refines = static_cast<std::uint64_t>(rig.video.refines);
    run.idrs = static_cast<std::uint64_t>(rig.video.idrs);
    run.late_bytes = rig.link.bytes_written - half_bytes;
    return run;
}

void print(const char* name, const CaretRun& run) {
    std::cout << "  " << name << ": changes " << run.changes << ", snapshot commits " << run.snapshot_commits
              << ", rect commits " << run.rect_commits << ", snapshot cancels " << run.snapshot_cancels
              << ", refines " << run.refines << ", IDRs " << run.idrs << ", bytes in the last 10 s "
              << run.late_bytes << "\n";
}

// The field case: a DERP relay (1 MB/s, 80 ms round trip) and a blinking
// caret. Today's policy starts an 8 MB snapshot at every quiet gate and the
// next blink abandons it. The slow-link policy measures the link on its first
// snapshot, gives up on it once its first bytes show it would take over
// 1.5 s, and refines the video picture once instead: the blinks since are
// small against it, so the link is then idle between blinks. On a fast link the snapshot commits and every
// blink is a RAW_RECT transaction.
inline void a_blinking_caret_on_a_slow_link() {
    const rwn::test::LinkShape relay{.bytes_per_second = 1'000'000U, .round_trip_us = 80'000U};
    const rwn::test::LinkShape lan{.bytes_per_second = 100'000'000U, .round_trip_us = 2'000U};
    const auto before = caret_blinks(relay, HybridVisualPolicy::defaults(false, true));
    const auto after = caret_blinks(relay, slow_link_policy());
    const auto fast = caret_blinks(lan, slow_link_policy());
    print("relay, today's policy", before);
    print("relay, slow-link policy", after);
    print("LAN, slow-link policy", fast);
    RWN_CHECK(before.snapshot_commits == 0U && before.snapshot_cancels >= 10U);
    // The slow link: one snapshot measures it, then only refines.
    RWN_CHECK(after.snapshot_cancels <= 1U && after.snapshot_commits == 0U);
    // One refine after the measurement; the blinks since are small against
    // it, and the video P-frames carry them.
    RWN_CHECK(after.refines == 1U);
    RWN_CHECK(after.late_bytes == 0U);
    // The fast link: one snapshot, then the caret as RAW_RECT, never video.
    RWN_CHECK(fast.snapshot_commits == 1U && fast.snapshot_cancels == 0U);
    RWN_CHECK(fast.rect_commits + 1U >= fast.changes && fast.refines == 0U && fast.idrs == 0U);
}

// A Viewer that stands still once for a quarter of a second (a busy
// computer) is not a slow link: the exact picture still goes out. A link
// that really is too slow is still given up on early.
inline void one_stall_is_not_a_slow_link() {
    // The passes of a 1440p picture (14.7 MB, 480 KB a pass): `pass_us` each,
    // the third one `stall_us` more.
    const auto send = [](Rig& rig, const std::uint64_t pass_us, const std::uint64_t stall_us) {
        rig.source.update(picture(2560, 1440, 0));
        rig.clock = 200'000;
        RWN_CHECK(rig.step());
        rig->video_idle();
        for (unsigned passes = 1; rig->mode() == HybridVisualMode::sending; ++passes) {
            rig.clock += pass_us + (passes == 3 ? stall_us : 0U);
            static_cast<void>(rig.step());
        }
    };
    {
        Rig rig(slow_link_policy());
        send(rig, 16'000, 229'000);
        RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_ack);
        RWN_CHECK(rig->metrics().slow_link_snapshot_aborts == 0U && rig->metrics().snapshot_cancels == 0U);
    }
    {
        // 5 MB/s: 2.9 s for this picture.
        Rig rig(slow_link_policy());
        send(rig, 98'000, 0);
        RWN_CHECK(rig->mode() == HybridVisualMode::video && rig->metrics().slow_link_snapshot_aborts == 1U);
        RWN_CHECK(rig->metrics().snapshot_bytes < 2560U * 1440U * 4U / 3U);
    }
}

// The link measurement expires: a link that became fast is measured again
// by the next snapshot, which then commits.
inline void a_link_that_became_fast_gets_exact_pixels_again() {
    auto policy = slow_link_policy();
    policy.link_estimate_lifetime_us = 5'000'000U;
    LinkRig rig({.bytes_per_second = 1'000'000U, .round_trip_us = 80'000U}, policy);
    rig.source.update(picture(1920, 1080, 0));
    while (rig.clock < 2'000'000U) {
        rig.pass();
        rig.clock += 5'000;
    }
    RWN_CHECK(rig.snapshot_commits == 0U && rig.video.refines == 1);
    // The link gets fast (a direct path after the relay).
    rig.link.reshape({.bytes_per_second = 100'000'000U, .round_trip_us = 2'000U});
    while (rig.clock < 6'000'000U) {
        rig.pass();
        rig.clock += 5'000;
    }
    RWN_CHECK(rig.snapshot_commits == 0U);
    // A larger change after the measurement expired: a snapshot, which
    // commits. (A small one would be carried by the video.)
    rig.source.update(picture(1920, 1080, 5));
    while (rig.clock < 8'000'000U) {
        rig.pass();
        rig.clock += 5'000;
    }
    RWN_CHECK(rig.snapshot_commits == 1U && rig.controller->mode() == HybridVisualMode::exact);
}

// ---- 0.4 progressive exact patches ----------------------------------------

[[nodiscard]] inline HybridVisualPolicy progressive_policy() {
    auto policy = HybridVisualPolicy::defaults(false, true);
    policy.progressive = true;
    return policy;
}

// The Viewer as progressive patches see it: what it shows and its retained
// exact picture, both packed BGRA8. Video (any STATE_RESET) scribbles over
// what it shows.
struct ProgressiveModel {
    std::uint32_t width{};
    std::uint32_t height{};
    std::vector<std::byte> shown;
    std::vector<std::byte> exact;
    std::size_t next{};
    std::uint64_t received{};
    std::size_t patches{};
    std::size_t restores{};
    std::size_t commits{};
    std::size_t copies{};
    std::size_t coarse{};
    std::size_t batches{};
    std::optional<FrameCommitAck> ack;
    // After each message it applied.
    std::function<void(const WrittenMessage&)> applied;

    void ensure(const std::uint32_t w, const std::uint32_t h) {
        if (w == width && h == height) return;
        width = w;
        height = h;
        shown.assign(static_cast<std::size_t>(w) * h * 4U, std::byte{0xEE});
        exact.assign(shown.size(), std::byte{0x77});
    }
    // Applies everything written since the last call; returns the ACK of a
    // commit among them.
    std::optional<FrameCommitAck> apply(const RecordingWire& wire) {
        std::optional<FrameCommitAck> result;
        for (; next < wire.messages.size(); ++next) {
            const auto& message = wire.messages[next];
            received += visual_message_header_size + message.payload.size();
            switch (message.type) {
                case VisualMessageType::state_reset:
                    std::ranges::fill(shown, std::byte{0xEE});
                    break;
                case VisualMessageType::exact_restore: {
                    const auto restore = decode_visual_exact_restore(message.payload);
                    ensure(restore.surface_width, restore.surface_height);
                    for (const auto& rect : restore.rects)
                        for (auto y = rect.y; y < rect.y + rect.height; ++y) {
                            const auto offset = (static_cast<std::size_t>(y) * width + rect.x) * 4U;
                            std::copy_n(exact.begin() + offset, rect.width * 4U, shown.begin() + offset);
                        }
                    ++restores;
                    break;
                }
                case VisualMessageType::lz4_rect: {
                    const auto block = decode_visual_lz4_rect(message.payload);
                    ensure(block.surface_width, block.surface_height);
                    const auto pixels = decode_visual_lz4_pixels(block);
                    for (std::uint32_t row = 0; row < block.height; ++row) {
                        const auto offset = (static_cast<std::size_t>(block.y + row) * width + block.x) * 4U;
                        std::copy_n(pixels.begin() + row * block.width * 4U, block.width * 4U, exact.begin() + offset);
                        std::copy_n(pixels.begin() + row * block.width * 4U, block.width * 4U, shown.begin() + offset);
                    }
                    ++patches;
                    break;
                }
                case VisualMessageType::pixel_batch: {
                    const auto batch = decode_visual_pixel_batch(message.payload);
                    ensure(batch.surface_width, batch.surface_height);
                    const auto pixels = decode_visual_pixel_batch_pixels(batch);
                    auto from = pixels.begin();
                    for (const auto& rect : batch.rects)
                        for (std::uint32_t row = 0; row < rect.height; ++row, from += rect.width * 4U) {
                            const auto offset = (static_cast<std::size_t>(rect.y + row) * width + rect.x) * 4U;
                            std::copy_n(from, rect.width * 4U, exact.begin() + offset);
                            std::copy_n(from, rect.width * 4U, shown.begin() + offset);
                        }
                    ++batches;
                    break;
                }
                case VisualMessageType::surface_copy: {
                    // As the Viewer: the source read whole, then written to the
                    // exact picture and to what is shown.
                    const auto copy = decode_visual_surface_copy(message.payload);
                    validate_visual_surface_copy(copy, width, height);
                    std::vector<std::byte> block(static_cast<std::size_t>(copy.width) * copy.height * 4U);
                    for (std::uint32_t row = 0; row < copy.height; ++row)
                        std::copy_n(exact.begin() + ((copy.src_y + row) * static_cast<std::size_t>(width) + copy.src_x) * 4U,
                                    copy.width * 4U, block.begin() + row * copy.width * 4U);
                    for (std::uint32_t row = 0; row < copy.height; ++row) {
                        const auto offset = ((copy.dst_y + row) * static_cast<std::size_t>(width) + copy.dst_x) * 4U;
                        std::copy_n(block.begin() + row * copy.width * 4U, copy.width * 4U, exact.begin() + offset);
                        std::copy_n(block.begin() + row * copy.width * 4U, copy.width * 4U, shown.begin() + offset);
                    }
                    ++copies;
                    break;
                }
                case VisualMessageType::lz4_coarse_rect: {
                    const auto rect = decode_visual_lz4_coarse_rect(message.payload);
                    const auto big = upscale_coarse_pixels(rect, decode_visual_lz4_coarse_pixels(rect));
                    for (std::uint32_t row = 0; row < rect.height; ++row)
                        std::copy_n(big.begin() + row * rect.width * 4U, rect.width * 4U,
                                    shown.begin() + ((rect.y + row) * static_cast<std::size_t>(width) + rect.x) * 4U);
                    ++coarse;
                    break;
                }
                case VisualMessageType::frame_commit:
                    RWN_CHECK(shown == exact);
                    ++commits;
                    result = FrameCommitAck{generation, message.epoch, message.frame_id, rwn::core::sha256(exact)};
                    break;
                default:
                    break;
            }
            if (applied) applied(message);
        }
        return result;
    }
    [[nodiscard]] bool shows(const RawFrame& frame) const { return shown == frame.bgra && exact == frame.bgra; }
};

inline bool wrote_any(const RecordingWire& wire, const std::size_t first, const VisualMessageType type) {
    for (auto i = first; i < wire.messages.size(); ++i)
        if (wire.messages[i].type == type) return true;
    return false;
}

// Quiet after a change: into patching. Returns the first message index.
inline std::size_t quiet_into_patching(Rig& rig) {
    rig.clock += 700'000;
    const auto first = rig.wire.messages.size();
    RWN_CHECK(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::quiescing);
    rig->video_idle();
    RWN_CHECK(rig->mode() == HybridVisualMode::patching);
    return first;
}

// Steps with every receipt and ACK delivered until exact (at most `passes`).
inline void run_to_exact(Rig& rig, ProgressiveModel& model, const int passes = 200) {
    for (int i = 0; i < passes && rig->mode() != HybridVisualMode::exact; ++i) {
        const auto ack = model.apply(rig.wire);
        rig->receipt(model.received);
        rig.clock += 1'000;
        static_cast<void>(rig.step(false, ack));
    }
    RWN_CHECK(rig->mode() == HybridVisualMode::exact);
}

inline void progressive_moves_from_video_to_exact_through_patches() {
    Rig rig(progressive_policy());
    ProgressiveModel model;
    const auto frame = picture(320, 240, 0);
    rig.source.update(frame);
    rig.clock = 100'000;
    RWN_CHECK(rig.step());
    const auto first = quiet_into_patching(rig);
    run_to_exact(rig, model);
    RWN_CHECK(model.shows(frame) && model.commits == 1U && model.patches == 5U * 4U);
    RWN_CHECK(!wrote_any(rig.wire, first, VisualMessageType::full_snapshot));
    RWN_CHECK(!wrote_any(rig.wire, first, VisualMessageType::raw_rect));
    RWN_CHECK(rig->metrics().patch_commits == 1U && rig->metrics().patch_blocks == 20U);
    RWN_CHECK(rig->metrics().patch_quiet_to_exact_ms.size() == 1U);
}

inline void patches_stay_within_the_budget() {
    Rig rig(progressive_policy());
    ProgressiveModel model;
    rig.source.update(progressive_patcher_tests::noise_frame(1920, 1080));
    rig.clock = 100'000;
    RWN_CHECK(rig.step());
    static_cast<void>(quiet_into_patching(rig));
    const auto before = rig.wire.bytes;
    rig.clock += 1'000;
    RWN_CHECK(rig.step());
    const auto one_block = visual_message_header_size + 28U + lz4_maximum_raw_block + 1024U;
    RWN_CHECK(rig.wire.bytes - before <= 64U * 1024U + one_block);
    // Without a receipt nothing more goes out.
    const auto held = rig.wire.bytes;
    rig.clock += 1'000;
    RWN_CHECK(rig.step());
    RWN_CHECK(rig.wire.bytes == held);
    // A receipt for everything releases the next window.
    static_cast<void>(model.apply(rig.wire));
    rig->receipt(model.received);
    rig.clock += 1'000;
    RWN_CHECK(rig.step());
    RWN_CHECK(rig.wire.bytes > held);
    run_to_exact(rig, model, 2'000);
}

inline void a_wrong_digest_repaints_everything() {
    Rig rig(progressive_policy());
    ProgressiveModel model;
    const auto frame = picture(320, 240, 0);
    rig.source.update(frame);
    rig.clock = 100'000;
    RWN_CHECK(rig.step());
    static_cast<void>(quiet_into_patching(rig));
    std::optional<FrameCommitAck> ack;
    for (int i = 0; i < 20 && !ack; ++i) {
        ack = model.apply(rig.wire);
        rig->receipt(model.received);
        rig.clock += 1'000;
        if (!ack) static_cast<void>(rig.step());
    }
    RWN_CHECK(ack.has_value());
    ack->canonical_sha256[0] ^= std::byte{1};
    static_cast<void>(rig.step(false, ack));
    RWN_CHECK(rig->mode() == HybridVisualMode::video && rig->metrics().patch_digest_mismatches == 1U);
    model.patches = 0;
    static_cast<void>(quiet_into_patching(rig));
    run_to_exact(rig, model);
    RWN_CHECK(model.patches == 20U && model.shows(frame));
}

inline void a_large_change_returns_to_video_and_keeps_the_mirror() {
    Rig rig(progressive_policy());
    ProgressiveModel model;
    auto frame = picture(320, 240, 0);
    rig.source.update(frame);
    rig.clock = 100'000;
    RWN_CHECK(rig.step());
    static_cast<void>(quiet_into_patching(rig));
    run_to_exact(rig, model);
    // A large change: back to video, the Viewer shows video.
    const auto idrs = rig.video.idrs;
    frame = with_patch(frame, 0, 0, 320, 100);
    rig.source.update(frame);
    rig.clock += 1'000;
    static_cast<void>(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::video && rig.video.idrs == idrs + 1);
    static_cast<void>(model.apply(rig.wire));
    // Quiet again: only the two changed block rows are patched, the rest
    // restored.
    model.patches = 0;
    model.restores = 0;
    static_cast<void>(quiet_into_patching(rig));
    run_to_exact(rig, model);
    RWN_CHECK(model.patches == 10U && model.restores >= 1U && model.shows(frame));
}

inline void typing_in_exact_patches_without_video() {
    Rig rig(progressive_policy());
    ProgressiveModel model;
    auto frame = picture(320, 240, 0);
    rig.source.update(frame);
    rig.clock = 100'000;
    RWN_CHECK(rig.step());
    static_cast<void>(quiet_into_patching(rig));
    run_to_exact(rig, model);
    const auto epoch = rig->epoch();
    const auto idrs = rig.video.idrs;
    const auto first = rig.wire.messages.size();
    frame = with_patch(frame, 100, 100, 6, 9);
    rig.source.update(frame);
    rig.clock += 1'000;
    static_cast<void>(rig.step());
    RWN_CHECK(wrote_any(rig.wire, first, VisualMessageType::lz4_rect));
    RWN_CHECK(wrote_any(rig.wire, first, VisualMessageType::frame_commit));
    RWN_CHECK(!wrote_any(rig.wire, first, VisualMessageType::state_reset));
    RWN_CHECK(rig->epoch() == epoch && rig.video.idrs == idrs);
    run_to_exact(rig, model);
    RWN_CHECK(model.shows(frame) && model.commits == 2U);
}

inline void recovery_repaints_everything() {
    Rig rig(progressive_policy());
    ProgressiveModel model;
    const auto frame = picture(320, 240, 0);
    rig.source.update(frame);
    rig.clock = 100'000;
    RWN_CHECK(rig.step());
    static_cast<void>(quiet_into_patching(rig));
    run_to_exact(rig, model);
    static_cast<void>(rig.step(true));
    RWN_CHECK(rig->mode() == HybridVisualMode::video);
    model.patches = 0;
    static_cast<void>(quiet_into_patching(rig));
    run_to_exact(rig, model);
    RWN_CHECK(model.patches == 20U && model.shows(frame));
}

// Receipts for video written before patching (the flow window had not seen
// those bytes yet) still count: patching starts at once, never deadlocks.
inline void receipts_for_earlier_video_open_the_window() {
    Rig rig(progressive_policy());
    ProgressiveModel model;
    const auto frame = picture(320, 240, 0);
    rig.source.update(frame);
    rig.clock = 100'000;
    RWN_CHECK(rig.step());
    // Video the controller did not write: 1 MB on the same wire.
    rig.wire.write(VisualMessageType::h264_access_unit, visual_flag_keyframe, rig->epoch(), 1, 1,
                   std::vector<std::byte>(1'000'000), false);
    static_cast<void>(model.apply(rig.wire));
    rig->receipt(model.received);
    static_cast<void>(quiet_into_patching(rig));
    const auto before = rig.wire.messages.size();
    rig.clock += 1'000;
    static_cast<void>(rig.step());
    RWN_CHECK(wrote_any(rig.wire, before, VisualMessageType::lz4_rect));
    run_to_exact(rig, model);
}


// Patches on a 1 MB/s link (receipts never run ahead of what that link
// could have delivered) until exact.
inline void patch_over_a_one_megabyte_link(Rig& rig, ProgressiveModel& model) {
    rig.source.update(progressive_patcher_tests::noise_frame(640, 480));
    rig.clock = 100'000;
    RWN_CHECK(rig.step());
    static_cast<void>(quiet_into_patching(rig));
    static_cast<void>(model.apply(rig.wire));
    const auto start = rig.clock;
    const auto received_at_start = model.received;
    for (int i = 0; i < 5'000 && rig->mode() != HybridVisualMode::exact; ++i) {
        const auto ack = model.apply(rig.wire);
        rig->receipt(std::min<std::uint64_t>(model.received, received_at_start + (rig.clock - start)));
        rig.clock += 1'000;
        static_cast<void>(rig.step(false, ack));
    }
    RWN_CHECK(rig->mode() == HybridVisualMode::exact);
}

inline void capacity_is_learned_while_patching() {
    Rig rig(progressive_policy());
    ProgressiveModel model;
    RWN_CHECK(rig->link_capacity_bytes_per_second() == 0U);
    patch_over_a_one_megabyte_link(rig, model);
    const auto capacity = rig->link_capacity_bytes_per_second();
    RWN_CHECK(capacity >= 800'000U && capacity <= 1'200'000U);
}

inline void video_receipts_do_not_raise_capacity() {
    Rig rig(progressive_policy());
    ProgressiveModel model;
    rig.source.update(picture(320, 240, 0));
    rig.clock = 100'000;
    RWN_CHECK(rig.step());
    for (int i = 0; i < 20; ++i) {
        rig.wire.write(VisualMessageType::h264_access_unit, 0, rig->epoch(), 1, 1, std::vector<std::byte>(50'000),
                       false);
        static_cast<void>(model.apply(rig.wire));
        rig->receipt(model.received);
        rig.clock += 1'000;
    }
    RWN_CHECK(rig->mode() == HybridVisualMode::video);
    RWN_CHECK(rig->link_capacity_bytes_per_second() == 0U);
}

inline void forget_clears_capacity() {
    Rig rig(progressive_policy());
    ProgressiveModel model;
    patch_over_a_one_megabyte_link(rig, model);
    RWN_CHECK(rig->link_capacity_bytes_per_second() != 0U);
    rig->forget_link_capacity();
    RWN_CHECK(rig->link_capacity_bytes_per_second() == 0U);
}

// ---- Objects (phase 2): moved blocks are copied ---------------------------

[[nodiscard]] inline HybridVisualPolicy objects_policy() {
    auto policy = progressive_policy();
    policy.objects = true;
    return policy;
}

// A 640 x 480 noise desktop whose region (100, 60, 400 x 300) shows a tall
// page from row `top` (a scroll moves `top`), with `extra` new rows of noise
// at (340, 360, 300 x extra) when asked.
inline RawFrame scroll_frame(const std::uint32_t top, const std::uint32_t extra = 0) {
    static const auto desk = progressive_patcher_tests::noise_frame(640, 480, 3);
    static const auto page = progressive_patcher_tests::noise_frame(400, 1200, 77);
    auto frame = desk;
    for (std::uint32_t row = 0; row < 300; ++row)
        std::copy_n(page.bgra.begin() + (top + row) * page.row_stride, 400U * 4U,
                    frame.bgra.begin() + (60U + row) * frame.row_stride + 100U * 4U);
    if (extra != 0) {
        const auto fresh = progressive_patcher_tests::noise_frame(300, extra, 1234U + top);
        for (std::uint32_t row = 0; row < extra; ++row)
            std::copy_n(fresh.bgra.begin() + row * fresh.row_stride, 300U * 4U,
                        frame.bgra.begin() + (360U + row) * frame.row_stride + 340U * 4U);
    }
    return frame;
}

// The window (300 x 200 of noise) at (x, y) on a noise photo.
inline RawFrame drag_frame(const std::uint32_t x, const std::uint32_t y) {
    static const auto photo = progressive_patcher_tests::noise_frame(640, 480, 5);
    static const auto window = progressive_patcher_tests::noise_frame(300, 200, 9);
    auto frame = photo;
    for (std::uint32_t row = 0; row < 200; ++row)
        std::copy_n(window.bgra.begin() + row * window.row_stride, 300U * 4U,
                    frame.bgra.begin() + (y + row) * frame.row_stride + x * 4U);
    return frame;
}

// `frame` exact on the Viewer.
inline void settle(Rig& rig, ProgressiveModel& model, const RawFrame& frame) {
    rig.source.update(frame);
    rig.clock = 100'000;
    RWN_CHECK(rig.step());
    static_cast<void>(quiet_into_patching(rig));
    run_to_exact(rig, model);
    RWN_CHECK(model.shows(frame));
}

inline void a_scroll_is_copied_not_sent_as_video() {
    Rig rig(objects_policy());
    ProgressiveModel model;
    settle(rig, model, scroll_frame(0));
    const auto idrs = rig.video.idrs;
    const auto first = rig.wire.messages.size();
    const auto next = scroll_frame(2);
    rig.source.update(next);
    rig.clock += 16'000;
    static_cast<void>(rig.step());
    RWN_CHECK(wrote_any(rig.wire, first, VisualMessageType::surface_copy));
    RWN_CHECK(rig->mode() != HybridVisualMode::video && rig.video.idrs == idrs);
    run_to_exact(rig, model);
    RWN_CHECK(model.shows(next) && model.copies == 1U && rig->metrics().surface_copies == 1U);
}

inline void a_drag_uses_the_pointer_hint() {
    Rig rig(objects_policy());
    ProgressiveModel model;
    rig->hint_pointer(250, 110, false);
    settle(rig, model, drag_frame(100, 100));
    rig->hint_pointer(250, 110, true);
    rig->hint_pointer(255, 112, true);
    const auto first = rig.wire.messages.size();
    const auto next = drag_frame(105, 102);
    rig.source.update(next);
    rig.clock += 16'000;
    static_cast<void>(rig.step());
    RWN_CHECK(wrote_any(rig.wire, first, VisualMessageType::surface_copy));
    run_to_exact(rig, model);
    RWN_CHECK(model.shows(next));
}


// The button goes up with the drag's last move: that move is still a drag.
inline void a_drag_released_with_its_last_move_is_copied() {
    Rig rig(objects_policy());
    ProgressiveModel model;
    rig->hint_pointer(250, 110, false);
    settle(rig, model, drag_frame(100, 100));
    rig->hint_pointer(250, 110, true);
    rig->hint_pointer(255, 112, true);
    rig->hint_pointer(255, 112, false);
    const auto first = rig.wire.messages.size();
    const auto next = drag_frame(105, 102);
    rig.source.update(next);
    rig.clock += 16'000;
    static_cast<void>(rig.step());
    RWN_CHECK(wrote_any(rig.wire, first, VisualMessageType::surface_copy));
    run_to_exact(rig, model);
    RWN_CHECK(model.shows(next));
}
inline void no_moves_without_objects() {
    Rig rig(progressive_policy());
    ProgressiveModel model;
    settle(rig, model, scroll_frame(0));
    const auto idrs = rig.video.idrs;
    rig.source.update(scroll_frame(2));
    rig.clock += 16'000;
    static_cast<void>(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::video && rig.video.idrs == idrs + 1);
    RWN_CHECK(!wrote_any(rig.wire, 0, VisualMessageType::surface_copy));
}

inline void no_moves_while_detection_is_off() {
    Rig rig(objects_policy());
    ProgressiveModel model;
    settle(rig, model, scroll_frame(0));
    rig->set_object_detection(false);
    rig.source.update(scroll_frame(2));
    rig.clock += 16'000;
    static_cast<void>(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::video);
    RWN_CHECK(!wrote_any(rig.wire, 0, VisualMessageType::surface_copy));
}

inline void a_big_residual_still_goes_to_video() {
    Rig rig(objects_policy());
    ProgressiveModel model;
    settle(rig, model, scroll_frame(0));
    // The scroll, and 300 x 120 px of new noise beside it (over 10%).
    rig.source.update(scroll_frame(2, 120));
    rig.clock += 16'000;
    static_cast<void>(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::video);
    // The copy went out before the residual was judged: the mirror kept it,
    // and quiet patches still end exact.
    static_cast<void>(model.apply(rig.wire));
    static_cast<void>(quiet_into_patching(rig));
    run_to_exact(rig, model);
    RWN_CHECK(model.shows(scroll_frame(2, 120)));
}

inline void commits_pipeline_with_objects() {
    Rig rig(objects_policy());
    ProgressiveModel model;
    settle(rig, model, scroll_frame(0));
    // Two scroll steps, no ACK in between.
    for (std::uint32_t step = 1; step <= 2; ++step) {
        rig.source.update(scroll_frame(step * 2U));
        rig.clock += 16'000;
        static_cast<void>(rig.step());
        RWN_CHECK(rig->mode() == HybridVisualMode::awaiting_patch_ack);
    }
    std::size_t commits{};
    for (const auto& message : rig.wire.messages)
        if (message.type == VisualMessageType::frame_commit) ++commits;
    // The settle's commit, then one for each step.
    RWN_CHECK(commits == 3U);
    // The Viewer's latest ACK covers both.
    const auto ack = model.apply(rig.wire);
    RWN_CHECK(ack.has_value());
    rig.clock += 1'000;
    static_cast<void>(rig.step(false, ack));
    RWN_CHECK(rig->mode() == HybridVisualMode::exact && model.shows(scroll_frame(4)));
}

inline void a_digest_mismatch_still_starts_over() {
    Rig rig(objects_policy());
    ProgressiveModel model;
    settle(rig, model, scroll_frame(0));
    rig.source.update(scroll_frame(2));
    rig.clock += 16'000;
    static_cast<void>(rig.step());
    auto ack = model.apply(rig.wire);
    RWN_CHECK(ack.has_value());
    ack->canonical_sha256[0] ^= std::byte{1};
    rig.clock += 1'000;
    static_cast<void>(rig.step(false, ack));
    RWN_CHECK(rig->mode() == HybridVisualMode::video && rig->metrics().patch_digest_mismatches == 1U);
}

inline void slow_links_get_coarse_then_exact() {
    Rig rig(objects_policy());
    ProgressiveModel model;
    // Exact over a 1 MB/s link: the flow window learns its rate.
    rig.source.update(scroll_frame(0));
    rig.clock = 100'000;
    RWN_CHECK(rig.step());
    static_cast<void>(quiet_into_patching(rig));
    // Receipts never run ahead of 1 byte a microsecond from here.
    static_cast<void>(model.apply(rig.wire));
    const auto start = rig.clock;
    const auto received_at_start = model.received;
    const auto run_slowly = [&](const int passes) {
        for (int i = 0; i < passes; ++i) {
            const auto ack = model.apply(rig.wire);
            rig->receipt(std::min<std::uint64_t>(model.received, received_at_start + (rig.clock - start)));
            rig.clock += 1'000;
            static_cast<void>(rig.step(false, ack));
            if (rig->mode() == HybridVisualMode::exact) return;
        }
    };
    run_slowly(5'000);
    RWN_CHECK(rig->mode() == HybridVisualMode::exact);
    // A 70-row jump: 112 KB of new rows, over 100 ms of the link.
    const auto next = scroll_frame(70);
    rig.source.update(next);
    rig.clock += 16'000;
    static_cast<void>(rig.step());
    RWN_CHECK(rig->metrics().surface_copies == 1U && rig->metrics().coarse_blocks > 0U);
    RWN_CHECK(rig->mode() == HybridVisualMode::patching);
    // Quiet: the coarse blocks are patched exactly.
    run_slowly(5'000);
    RWN_CHECK(rig->mode() == HybridVisualMode::exact && model.shows(next));
}

inline void a_full_pipeline_waits_instead_of_video() {
    Rig rig(objects_policy());
    ProgressiveModel model;
    settle(rig, model, scroll_frame(0));
    const auto idrs = rig.video.idrs;
    // Eight scroll steps within the ACK timeout and no ACK: more commits
    // than may wait.
    for (std::uint32_t step = 1; step <= 8; ++step) {
        rig.source.update(scroll_frame(step * 2U));
        rig.clock += 10'000;
        static_cast<void>(rig.step());
        RWN_CHECK(rig->mode() != HybridVisualMode::video);
    }
    RWN_CHECK(rig.video.idrs == idrs);
    run_to_exact(rig, model);
    RWN_CHECK(model.shows(scroll_frame(16)));
}

inline void a_busy_link_stays_a_scroll() {
    Rig rig(objects_policy());
    ProgressiveModel model;
    rig.source.update(scroll_frame(0));
    rig.clock = 100'000;
    RWN_CHECK(rig.step());
    static_cast<void>(quiet_into_patching(rig));
    static_cast<void>(model.apply(rig.wire));
    // A 1 MB/s link: receipts never run ahead of 1 byte a microsecond.
    const auto start = rig.clock;
    const auto received_at_start = model.received;
    const auto pass = [&] {
        const auto ack = model.apply(rig.wire);
        rig->receipt(std::min<std::uint64_t>(model.received, received_at_start + (rig.clock - start)));
        rig.clock += 1'000;
        static_cast<void>(rig.step(false, ack));
    };
    for (int i = 0; i < 5'000 && rig->mode() != HybridVisualMode::exact; ++i) pass();
    RWN_CHECK(rig->mode() == HybridVisualMode::exact);
    // 12-row steps every 16 ms: each fits in the link, together they are
    // more than it carries. What waits is sent exactly, in turn: no video,
    // no coarse pictures (they would be sent exactly again later).
    const auto idrs = rig.video.idrs;
    for (std::uint32_t step = 1; step <= 20; ++step) {
        rig.source.update(scroll_frame(step * 12U));
        for (int i = 0; i < 16; ++i) pass();
    }
    RWN_CHECK(rig->metrics().surface_copies >= 10U && rig->metrics().coarse_blocks == 0U);
    RWN_CHECK(rig.video.idrs == idrs);
    for (int i = 0; i < 10'000 && rig->mode() != HybridVisualMode::exact; ++i) pass();
    RWN_CHECK(rig->mode() == HybridVisualMode::exact && model.shows(scroll_frame(240)));
}

// A text window scrolled sideways: text on the left of a white page (white
// matches any shift), the ACKs late, a frame skipped now and then. What is
// shown is the exact picture at every commit (the model checks).
inline RawFrame page_frame_at(const std::uint32_t shift) {
    static const auto desk = progressive_patcher_tests::noise_frame(640, 480, 3);
    static const auto page = [] {
        auto image = progressive_patcher_tests::noise_frame(900, 400, 11);
        for (std::uint32_t y = 0; y < 400; ++y)
            for (std::uint32_t x = 0; x < 900; ++x) {
                const bool text = x < 400 && (y % 30) >= 10 && (y % 30) < 20 && (x % 9) < 6;
                if (!text)
                    std::fill_n(image.bgra.begin() + (y * image.row_stride + x * 4U), 4U, std::byte{0xFF});
            }
        return image;
    }();
    auto frame = desk;
    for (std::uint32_t row = 0; row < 400; ++row)
        std::copy_n(page.bgra.begin() + row * page.row_stride + shift * 4U, 520U * 4U,
                    frame.bgra.begin() + (40U + row) * frame.row_stride + 60U * 4U);
    return frame;
}

inline void a_sideways_scroll_with_late_acks_stays_exact() {
    Rig rig(objects_policy());
    ProgressiveModel model;
    settle(rig, model, page_frame_at(0));
    std::uint32_t shift = 0;
    std::uint32_t pass = 0;
    for (std::uint32_t step = 1; step <= 60; ++step) {
        shift += step % 7 == 0 ? 6U : 3U;
        rig.source.update(page_frame_at(shift));
        for (int i = 0; i < 16; ++i, ++pass) {
            // The Viewer's side lags 25 ms behind.
            std::optional<FrameCommitAck> ack;
            if (pass % 25 == 0) {
                ack = model.apply(rig.wire);
                rig->receipt(model.received);
            }
            rig.clock += 1'000;
            static_cast<void>(rig.step(false, ack));
        }
    }
    RWN_CHECK(rig->mode() != HybridVisualMode::video);
    run_to_exact(rig, model, 2'000);
    RWN_CHECK(model.shows(page_frame_at(shift)) && rig->metrics().surface_copies > 10U);
}
// ---- Coded batches (phase 3) ----------------------------------------------

[[nodiscard]] inline HybridVisualPolicy coded_policy() {
    auto policy = objects_policy();
    policy.coded = true;
    return policy;
}

// A 640 x 480 white page of strokes in a few shades; another `page` changes
// every block.
inline RawFrame text_page(const std::uint32_t page) {
    auto frame = progressive_patcher_tests::noise_frame(640, 480, 3);
    std::ranges::fill(frame.bgra, std::byte{0xFF});
    std::uint32_t random = page * 7919U + 1U;
    for (std::uint32_t line = 6; line + 14U < 480U; line += 22U)
        for (std::uint32_t cell = 8; cell + 8U < 640U; cell += 8U) {
            random = random * 1664525U + 1013904223U;
            const auto shape = random >> 8U;
            for (std::uint32_t y = 0; y < 14U; ++y)
                for (std::uint32_t x = 0; x < 6U; ++x) {
                    if (((shape >> ((x / 2U) + (y / 5U) * 3U)) & 1U) == 0) continue;
                    const auto shade = static_cast<std::byte>(x % 2U == 0 ? 0x20U : 0x90U);
                    std::fill_n(frame.bgra.begin() + static_cast<std::ptrdiff_t>((line + y) * frame.row_stride + (cell + x) * 4U),
                                3U, shade);
                }
        }
    return frame;
}

inline void a_text_page_switch_stays_exact() {
    for (const bool coded : {false, true}) {
        Rig rig(coded ? coded_policy() : objects_policy());
        ProgressiveModel model;
        settle(rig, model, text_page(0));
        const auto idrs = rig.video.idrs;
        const auto first = rig.wire.messages.size();
        const auto next = text_page(1);
        rig.source.update(next);
        rig.clock += 16'000;
        static_cast<void>(rig.step());
        RWN_CHECK((rig->mode() == HybridVisualMode::video) == !coded);
        if (!coded) continue;
        RWN_CHECK(wrote_any(rig.wire, first, VisualMessageType::pixel_batch));
        RWN_CHECK(!wrote_any(rig.wire, 0, VisualMessageType::lz4_rect));
        run_to_exact(rig, model);
        RWN_CHECK(model.shows(next) && rig.video.idrs == idrs && rig->metrics().exact_changes == 1U);
    }
}

inline void a_photo_page_still_goes_to_video() {
    Rig rig(coded_policy());
    ProgressiveModel model;
    settle(rig, model, text_page(0));
    const auto next = progressive_patcher_tests::noise_frame(640, 480, 21);
    rig.source.update(next);
    rig.clock += 16'000;
    static_cast<void>(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::video);
    static_cast<void>(quiet_into_patching(rig));
    run_to_exact(rig, model, 2'000);
    RWN_CHECK(model.shows(next));
}

// `frame` exact over a link of 0.25 bytes a microsecond, ACKs included; pass()
// is a millisecond of it.
struct SlowLinkRig {
    Rig rig;
    ProgressiveModel model;
    std::uint64_t bytes_per_ms;
    std::uint64_t carried{}, held_at{};
    std::optional<FrameCommitAck> held;

    explicit SlowLinkRig(const RawFrame& frame, const HybridVisualPolicy& policy = coded_policy(),
                         const std::uint64_t link_bytes_per_ms = 250U)
        : rig(policy), bytes_per_ms(link_bytes_per_ms) {
        // Where a drag starts, if one follows.
        rig->hint_pointer(250, 110, false);
        rig.source.update(frame);
        rig.clock = 100'000;
        RWN_CHECK(rig.step());
        static_cast<void>(quiet_into_patching(rig));
        static_cast<void>(model.apply(rig.wire));
        carried = model.received;
        for (int i = 0; i < 5'000 && rig->mode() != HybridVisualMode::exact; ++i) pass();
        RWN_CHECK(rig->mode() == HybridVisualMode::exact);
    }
    void pass() {
        if (const auto ack = model.apply(rig.wire)) held = ack, held_at = model.received;
        // What it does not carry now is lost: an idle link saves nothing up.
        carried = std::min<std::uint64_t>(model.received, carried + bytes_per_ms);
        rig->receipt(carried);
        const auto due = held && carried >= held_at ? std::exchange(held, std::nullopt) : std::nullopt;
        rig.clock += 1'000;
        static_cast<void>(rig.step(false, due));
    }
};

// Pages turned every `gap_us` on that link; whether video ever took over.
inline bool pages_reach_video(const std::uint64_t gap_us) {
    SlowLinkRig slow(text_page(0));
    auto& rig = slow.rig;
    bool video{};
    for (std::uint32_t page = 1; page <= 30 && !video; ++page) {
        rig.source.update(text_page(page));
        for (std::uint64_t i = 0; i < gap_us / 1'000U && !video; ++i) {
            slow.pass();
            video = rig->mode() == HybridVisualMode::video;
        }
    }
    return video;
}

inline void pages_turned_faster_than_the_link_go_to_video() {
    RWN_CHECK(!pages_reach_video(500'000));
    RWN_CHECK(pages_reach_video(16'000));
}

inline void a_scroll_is_still_copied_when_coded() {
    Rig rig(coded_policy());
    ProgressiveModel model;
    settle(rig, model, scroll_frame(0));
    const auto next = scroll_frame(2);
    rig.source.update(next);
    rig.clock += 16'000;
    static_cast<void>(rig.step());
    RWN_CHECK(rig->mode() != HybridVisualMode::video);
    run_to_exact(rig, model);
    RWN_CHECK(model.shows(next) && model.copies == 1U && model.batches >= 1U);
}

// A picture playing in part of the page: exact for a moment, then video.
inline void a_playing_picture_goes_to_video() {
    Rig rig(coded_policy());
    ProgressiveModel model;
    settle(rig, model, text_page(0));
    int frames = 0;
    for (; frames < 10 && rig->mode() != HybridVisualMode::video; ++frames) {
        auto next = text_page(0);
        const auto picture = progressive_patcher_tests::noise_frame(200, 200, 100U + static_cast<std::uint32_t>(frames));
        for (std::uint32_t row = 0; row < 200; ++row)
            std::copy_n(picture.bgra.begin() + static_cast<std::ptrdiff_t>(row * picture.row_stride), 800U,
                        next.bgra.begin() + static_cast<std::ptrdiff_t>((100U + row) * next.row_stride + 400U));
        rig.source.update(next);
        for (int i = 0; i < 33; ++i) {
            const auto ack = model.apply(rig.wire);
            rig->receipt(model.received);
            rig.clock += 1'000;
            static_cast<void>(rig.step(false, ack));
        }
    }
    RWN_CHECK(frames >= 2 && frames <= 5 && rig->mode() == HybridVisualMode::video);
}

inline void one_character_is_one_small_batch() {
    Rig rig(coded_policy());
    ProgressiveModel model;
    settle(rig, model, text_page(0));
    auto next = text_page(0);
    std::fill_n(next.bgra.begin() + static_cast<std::ptrdiff_t>(200U * next.row_stride + 300U * 4U), 20U, std::byte{0x20});
    for (std::size_t i = 3; i < 20U; i += 4U) next.bgra[200U * next.row_stride + 300U * 4U + i] = std::byte{0xFF};
    const auto first = rig.wire.messages.size();
    rig.source.update(next);
    rig.clock += 16'000;
    static_cast<void>(rig.step());
    std::size_t bytes{};
    for (auto i = first; i < rig.wire.messages.size(); ++i)
        if (rig.wire.messages[i].type == VisualMessageType::pixel_batch) bytes += rig.wire.messages[i].payload.size();
    RWN_CHECK(bytes > 0U && bytes < 64U);
    run_to_exact(rig, model);
    RWN_CHECK(model.shows(next));
}

// 60 changes a second on a round trip of 130 ms: eight are on the way.
inline void eight_commits_wait_for_their_acks() {
    Rig rig(coded_policy());
    ProgressiveModel model;
    settle(rig, model, text_page(0));
    const auto commits = [&] {
        return std::ranges::count_if(rig.wire.messages, [](const auto& message) {
            return message.type == VisualMessageType::frame_commit;
        });
    };
    const auto before = commits();
    auto next = text_page(0);
    for (std::uint32_t i = 0; i < 9U; ++i) {
        next.bgra[(200U * 640U + 300U + i) * 4U] ^= std::byte{0x40};
        rig.source.update(next);
        rig.clock += 16'000;
        static_cast<void>(rig.step());
    }
    RWN_CHECK(commits() == before + 8);
    run_to_exact(rig, model);
    RWN_CHECK(model.shows(next));
}

// A text page scrolled by a third of its height: the new rows are over a
// tenth of the screen, and cheap. No video.
inline void a_long_scroll_of_text_stays_exact() {
    const auto at = [](const std::uint32_t top) {
        static const auto first = text_page(3);
        static const auto second = text_page(4);
        auto frame = first;
        const auto stride = frame.row_stride;
        for (std::uint32_t row = 0; row < 480U; ++row) {
            const auto& page = row + top < 480U ? first : second;
            std::copy_n(page.bgra.begin() + static_cast<std::ptrdiff_t>((row + top) % 480U * stride), stride,
                        frame.bgra.begin() + static_cast<std::ptrdiff_t>(row * stride));
        }
        return frame;
    };
    for (const bool coded : {false, true}) {
        Rig rig(coded ? coded_policy() : objects_policy());
        ProgressiveModel model;
        settle(rig, model, at(0));
        rig.source.update(at(160));
        rig.clock += 16'000;
        static_cast<void>(rig.step());
        RWN_CHECK((rig->mode() == HybridVisualMode::video) == !coded);
        if (!coded) continue;
        run_to_exact(rig, model);
        RWN_CHECK(model.shows(at(160)) && model.copies == 1U);
    }
}

// The same with a photograph in the new rows: video.
inline void a_scroll_that_uncovers_a_photo_goes_to_video() {
    SlowLinkRig slow(scroll_frame(0));
    auto& rig = slow.rig;
    auto& model = slow.model;
    rig.source.update(scroll_frame(2, 120));
    rig.clock += 16'000;
    static_cast<void>(rig.step());
    RWN_CHECK(rig->mode() == HybridVisualMode::video);
    static_cast<void>(model.apply(rig.wire));
    static_cast<void>(quiet_into_patching(rig));
    run_to_exact(rig, model, 2'000);
    RWN_CHECK(model.shows(scroll_frame(2, 120)));
}

// A fast drag over a photograph on a slow link: the strip it uncovers is
// more than 50 ms of the link, and still a small part of the screen.
inline void a_fast_drag_over_a_photo_is_copied() {
    SlowLinkRig slow(drag_frame(100, 100));
    auto& rig = slow.rig;
    rig->hint_pointer(250, 110, true);
    rig->hint_pointer(320, 140, true);
    const auto idrs = rig.video.idrs;
    rig.source.update(drag_frame(170, 130));
    slow.pass();
    RWN_CHECK(rig->mode() != HybridVisualMode::video && rig.video.idrs == idrs);
    for (int i = 0; i < 5'000 && rig->mode() != HybridVisualMode::exact; ++i) slow.pass();
    RWN_CHECK(rig->mode() == HybridVisualMode::exact && slow.model.shows(drag_frame(170, 130)));
    RWN_CHECK(slow.model.copies == 1U && rig.video.idrs == idrs);
}

}  // namespace hybrid_visual_tests
