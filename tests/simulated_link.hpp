#pragma once
// A slow link between a host's visual wire and a model of the Viewer, on a
// manual clock: a bottleneck of `bytes_per_second`, a send buffer of
// `send_buffer_bytes` and a round trip of `round_trip_us`. Writing is what a
// blocking TLS write does: it returns once the message fits in the send
// buffer, so the writer's clock moves on while the link drains. A message
// arrives half a round trip after its last byte left; the Viewer's ACK is
// back half a round trip after that.
#include "rwn/desktop/desktop.hpp"
#include "rwn/desktop/hybrid_visual.hpp"

#include <algorithm>
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <span>
#include <vector>

namespace rwn::test {

struct LinkShape {
    std::uint64_t bytes_per_second{};
    std::uint64_t round_trip_us{};
    std::uint64_t send_buffer_bytes{128U * 1024U};
};

struct LinkMessage {
    desktop::VisualMessageType type{};
    std::uint8_t flags{};
    std::uint64_t epoch{};
    std::uint64_t frame_id{};
    std::uint64_t captured_at_us{};
    std::vector<std::byte> payload;
    std::uint64_t written_at_us{};
    std::uint64_t arrives_at_us{};
};

class SimulatedLink final : public desktop::HybridVisualWire {
public:
    SimulatedLink(const LinkShape shape, std::uint64_t& clock_us) : shape_(shape), clock_(clock_us) {}

    void write(const desktop::VisualMessageType type, const std::uint8_t flags, const std::uint64_t epoch,
               const std::uint64_t frame_id, const std::uint64_t captured_at_us,
               const std::span<const std::byte> payload, bool) override {
        const auto bytes = payload.size() + desktop::visual_message_header_size;
        const auto start = std::max(clock_, drained_at_us_);
        drained_at_us_ = start + bytes * 1'000'000U / shape_.bytes_per_second;
        // Blocks until no more than the send buffer is still to go.
        const auto buffer_us = shape_.send_buffer_bytes * 1'000'000U / shape_.bytes_per_second;
        if (drained_at_us_ > buffer_us) clock_ = std::max(clock_, drained_at_us_ - buffer_us);
        bytes_written += bytes;
        in_flight_.push_back(LinkMessage{type, flags, epoch, frame_id, captured_at_us,
                                         {payload.begin(), payload.end()}, clock_,
                                         drained_at_us_ + shape_.round_trip_us / 2U});
    }
    void flush() override {}
    // The link changes (a relay gives way to a direct path) for what is
    // written from now on.
    void reshape(const LinkShape shape) noexcept { shape_ = shape; }

    // Hands every message that has arrived by now to `arrive`, in order.
    void deliver(const std::function<void(const LinkMessage&)>& arrive) {
        while (!in_flight_.empty() && in_flight_.front().arrives_at_us <= clock_) {
            arrive(in_flight_.front());
            in_flight_.pop_front();
        }
    }
    // An ACK the Viewer sent when `message` arrived: back at the host half a
    // round trip later.
    void send_back(const desktop::FrameCommitAck& ack, const LinkMessage& message) {
        acks_.push_back({message.arrives_at_us + shape_.round_trip_us / 2U, ack});
    }
    // The latest ACK that is back by now (older ones are superseded, as the
    // host's reader keeps only the latest).
    [[nodiscard]] std::optional<desktop::FrameCommitAck> take_ack() {
        std::optional<desktop::FrameCommitAck> latest;
        while (!acks_.empty() && acks_.front().first <= clock_) {
            latest = acks_.front().second;
            acks_.pop_front();
        }
        return latest;
    }
    // A visual_receipt the Viewer sent when `message` arrived (its total bytes
    // received): back at the host half a round trip later.
    void send_receipt(const std::uint64_t total, const LinkMessage& message) {
        receipts_.push_back({message.arrives_at_us + shape_.round_trip_us / 2U, total});
    }
    // The latest receipt that is back by now.
    [[nodiscard]] std::optional<std::uint64_t> take_receipt() {
        std::optional<std::uint64_t> latest;
        while (!receipts_.empty() && receipts_.front().first <= clock_) {
            latest = receipts_.front().second;
            receipts_.pop_front();
        }
        return latest;
    }
    [[nodiscard]] bool idle() const noexcept { return in_flight_.empty() && drained_at_us_ <= clock_; }

    std::uint64_t bytes_written{};

private:
    LinkShape shape_;
    std::uint64_t& clock_;
    std::uint64_t drained_at_us_{};
    std::deque<LinkMessage> in_flight_;
    std::deque<std::pair<std::uint64_t, desktop::FrameCommitAck>> acks_;
    std::deque<std::pair<std::uint64_t, std::uint64_t>> receipts_;
};

}  // namespace rwn::test
