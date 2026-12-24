#pragma once

#include "rwn/transport/certificate_identity.hpp"
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace rwn::transport {
inline constexpr std::string_view desktop_tcp_alpn = "lanpilot/tcp/1";
inline constexpr std::size_t tls_channel_write_limit = 64U * 1024U;

// How long a running session's connection may make no progress before a side
// gives it up. Wi-Fi that roams and a VPN that changes its path stand still
// for several seconds; the session then goes on where it was, which a new
// one cannot. Both people's decisions (close, Disconnect, revoke) act at
// once all the same: they interrupt a blocked read or write.
inline constexpr std::chrono::milliseconds connection_stall_limit{20'000};

// Only an interrupted transport may be retried by a new authenticated session.
// Certificate, TLS integrity, admission and application parsing errors are NOT
// this type. Cancellation of a sibling worker is not a new failure.
class TlsTransportInterrupted final : public std::runtime_error {
public:
    // not_secured: the other computer took the connection, then closed it
    // before it was secure. It is on and reachable: what is wrong is there or
    // in the pairing, not in the network.
    // unanswered: the paired computer proved that it is the one, and the
    // connection ended before its first message.
    enum class Reason { closed, timeout, unavailable, cancelled, not_secured, unanswered };
    TlsTransportInterrupted(Reason reason,std::string message)
        :std::runtime_error(std::move(message)),reason_(reason){}
    Reason reason()const noexcept{return reason_;}
private:Reason reason_;
};

// The peer completed the TLS handshake with a certificate that is not the
// pinned one: another identity answered at that address (final review m7).
// Never retried as an interruption; the caller may tell the user to pair
// again.
class TlsPeerNotPinned final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// The network under one channel, as the system counts it.
struct ConnectionHealth {
    std::uint32_t round_trip_us{};
    std::uint32_t unanswered_bytes{};  // sent, not yet acknowledged
    std::uint32_t resent_bytes{};
    std::uint32_t resend_timeouts{};
    std::uint64_t sent_bytes{};
    std::uint64_t received_bytes{};
};

// For the log: what the connection carried since `before`, and how it fared.
[[nodiscard]] inline std::string describe(const ConnectionHealth& now, const ConnectionHealth& before = {}) {
    const auto kilobytes = [](const std::uint64_t bytes) { return std::to_string((bytes + 512U) / 1024U) + " KB"; };
    return "round trip " + std::to_string(now.round_trip_us / 1000U) + "." + std::to_string(now.round_trip_us / 100U % 10U) +
           " ms, sent " + kilobytes(now.sent_bytes - before.sent_bytes) + ", received " +
           kilobytes(now.received_bytes - before.received_bytes) + ", sent again " +
           std::to_string(now.resent_bytes - before.resent_bytes) + " bytes, " +
           std::to_string(now.resend_timeouts - before.resend_timeouts) + " timeouts";
}

// How long the other side has acknowledged nothing of what was sent to it:
// the network stands still, however little there is to send.
class AcknowledgementWatch {
public:
    using Clock = std::chrono::steady_clock;
    std::chrono::milliseconds silent_for(const ConnectionHealth& health, const Clock::time_point now) noexcept {
        // Whether sent_bytes counts bytes sent again is not documented: only
        // when both readings of it moved on was something acknowledged.
        const auto pending = static_cast<std::int64_t>(health.unanswered_bytes);
        const auto once = static_cast<std::int64_t>(health.sent_bytes) - pending;
        const auto again = once - static_cast<std::int64_t>(health.resent_bytes);
        if (!since_ || pending == 0 || (once > once_ && again > again_)) {
            since_ = now;
            once_ = once;
            again_ = again;
        }
        return std::chrono::duration_cast<std::chrono::milliseconds>(now - *since_);
    }

private:
    std::optional<Clock::time_point> since_;
    std::int64_t once_{};
    std::int64_t again_{};
};

// One instance owns ONE TCP socket / TLS context, not a multiplexed stream.
// One reader and one writer may run concurrently. No application message
// boundaries are implied by TLS records; callers must assemble bounded frames.
// cancel() interrupts IO; join callers before destroying the channel.
class TlsByteChannel {
public:
    virtual ~TlsByteChannel() = default;
    [[nodiscard]] virtual const AuthenticatedPeerEvidence& peer() const noexcept = 0;
    virtual void write(std::span<const std::byte> bytes,
                       std::chrono::milliseconds timeout) = 0;
    [[nodiscard]] virtual std::vector<std::byte> read_some(
        std::chrono::milliseconds timeout) = 0;
    virtual void cancel() noexcept = 0;
    // Any thread; nothing when the system does not say.
    [[nodiscard]] virtual std::optional<ConnectionHealth> health() const noexcept { return std::nullopt; }
    // Optional non-consuming wait, only at an application message boundary.
    // Partial encrypted records count as ready and retain their read deadline.
    // EOF/cancel wakes or throws. False means idle, not EOF. One reader only.
    [[nodiscard]] virtual bool wait_readable(std::chrono::milliseconds) {
        throw std::logic_error("TLS channel does not support idle readiness");
    }
};
} // namespace rwn::transport
