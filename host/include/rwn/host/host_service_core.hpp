#pragma once

#include "rwn/host/session_policy.hpp"
#include "rwn/host/trust_registry.hpp"
#include "rwn/transport/pairing_selector.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace rwn::host {

// The LanPilotHost service's platform-free state: the one SessionPolicy and
// PairingGate (so a grace or a cooldown survives a helper restart), every
// trusted-devices.json write, the event stream and the management commands.
// The Windows service serves it over \\.\pipe\LanPilot.Helper (the helper's
// requests) and \\.\pipe\LanPilot.Host (management); fixture runs of the
// helper use it in process.

// Application log event ids (source LanPilot).
enum class HostEvent : std::uint16_t {
    request = 100,
    accepted = 101,
    rejected = 102,
    session_started = 110,
    session_ended = 111,
    trust_changed = 120,
    paired = 121,
    // The service or helper would not run (its image is not protected).
    refused = 130,
    // A service problem it recovers from by itself (a pipe name held).
    service_warning = 131,
};

// One event: the device name as in the registry (UTF-8, empty for a change
// of the whole host) and a short detail. Neither ever holds a key, a
// certificate, a pairing code or a path.
using HostEventSink = std::function<void(HostEvent event, std::string_view device, std::string_view detail)>;

// ---- \\.\pipe\LanPilot.Helper wire format ------------------------------------
//
// One pipe message is one frame, at most 512 bytes:
//   request: "LHP1" | u8 op     | u16 payload length (big-endian) | payload
//   reply:   "LHP1" | u8 status | u16 payload length (big-endian) | payload
// Decoding is strict: the magic, a known op or status, a length equal to the
// bytes that follow, every field in range, and no trailing data. Anything
// else throws std::invalid_argument and the reader drops the connection.
//
// Request payloads (integers big-endian, booleans are 0 or 1):
//   decide (1)                  tag[12] | u8 tray_available
//   consent (2)                 tag[12] | u8 ConsentOutcome (1..5)
//   session_start (3)           tag[12]
//   activity (4), expired (5), session_lost (7), secure_attention (12): empty
//   session_end (6)             u8 EndReason (1..6)
//   upsert_device (8)           tag[12] | u8 flags (bit 0 always_accept,
//                               bit 1 allow_input, bit 2 allow_audio,
//                               bit 3 allow_clipboard) |
//                               u64 paired_at seconds | u8 name length | name
//   remember_always_accept (9)  tag[12]
//   pairing_begin (10)          ipv4[4]
//   pairing_end (11)            ipv4[4] | u8 approved
//   renewal_failed (13)         tag[12]
// Reply payload: empty, or one byte (decide: the Admission; expired,
// remember_always_accept, pairing_begin, secure_attention: 0 or 1).
inline constexpr std::size_t maximum_helper_frame_bytes = 512;
inline constexpr std::size_t helper_frame_header_bytes = 7;

// How a consent prompt ended (spec 5.8), as the event log tells them apart.
// declined, timeout and dropped (the tray went away while it was shown)
// start the 10 s cooldown; no_tray (no tray to show it on) does not.
enum class ConsentOutcome : std::uint8_t {
    accepted = 1,
    declined = 2,
    timeout = 3,
    no_tray = 4,
    dropped = 5,
};

enum class HelperOp : std::uint8_t {
    decide = 1,
    consent = 2,
    session_start = 3,
    activity = 4,
    expired = 5,
    session_end = 6,
    session_lost = 7,
    upsert_device = 8,
    remember_always_accept = 9,
    pairing_begin = 10,
    pairing_end = 11,
    secure_attention = 12,
    // Final review I2: a device's pairing credentials could not be renewed
    // (sent once per failure run; the helper retries on its own).
    renewal_failed = 13,
};

struct HelperRequest {
    HelperOp op{HelperOp::activity};
    transport::PairingTag tag{};          // decide, consent, session_start, remember_always_accept,
                                          // renewal_failed
    bool flag{};                          // decide: tray; pairing_end: approved
    ConsentOutcome consent{ConsentOutcome::accepted};  // consent
    EndReason reason{EndReason::idle};    // session_end
    std::array<std::byte, 4> source{};    // pairing_begin, pairing_end
    TrustedDevice device{};               // upsert_device

    friend bool operator==(const HelperRequest&, const HelperRequest&) = default;
};

// ok carries the result; busy is SessionPolicy's "another session started
// first" (session_start only); error is any other failure, which the helper
// treats as a refusal (no session, no trust).
enum class HelperStatus : std::uint8_t { ok = 0, busy = 1, error = 2 };

struct HelperReply {
    HelperStatus status{HelperStatus::ok};
    std::optional<std::uint8_t> value;

    friend bool operator==(const HelperReply&, const HelperReply&) = default;
};

[[nodiscard]] std::vector<std::byte> encode_helper_request(const HelperRequest& request);
[[nodiscard]] HelperRequest decode_helper_request(std::span<const std::byte> frame);
[[nodiscard]] std::vector<std::byte> encode_helper_reply(const HelperReply& reply);
[[nodiscard]] HelperReply decode_helper_reply(std::span<const std::byte> frame);

// ---- Management (\\.\pipe\LanPilot.Host) --------------------------------------

// One command per connection, one line of ASCII words separated by single
// spaces (a rename's name is the rest of the line, UTF-8), at most 512
// bytes:
//   list                                     -> JSON array of the devices
//   set <id> always_accept|allow_input|allow_audio|allow_clipboard 0|1
//   remove <id>
//   rename <id> <name>                       (valid_device_name rules)
//   hosting                                  -> "1" or "0"
//   hosting 0|1
//   audio                                    -> "1" or "0"
//   audio 0|1                                (分享系統聲音: "audio" in the file;
//                                             a device's allow_audio applies
//                                             only while it is 1)
//   code                                     -> the first 8 hex digits of the
//                                             host device id (never more)
//   log [<end>]                              -> "log <start>\n" and the host
//                                             log's text before byte <end>
//                                             (none: its newest); <start> is
//                                             the next request's <end>, 0 at
//                                             the log's beginning
// <id> is the 24 lowercase hex pairing id. Every other command, and every
// command that fails, gets "error: <reason>"; a change gets "ok".
inline constexpr std::size_t maximum_management_command_bytes = 512;
// The text of one `log` reply (the pipe's message holds 64 KiB).
inline constexpr std::size_t maximum_log_reply_bytes = 60U * 1024U;

// Whole lines of the host log that begin at byte `start`.
struct HostLogPart {
    std::uint64_t start{};
    std::string text;
};

// Who sent a management command, as the service saw it on the pipe.
struct ManagementCaller {
    std::uint32_t session_id{};   // GetNamedPipeClientSessionId
    bool interactive{};           // the impersonated token holds INTERACTIVE (S-1-5-4) enabled
    bool service_account{};       // LocalSystem, LocalService, NetworkService or SERVICE (S-1-5-6)
    bool console_user{};          // its token user is the user signed in at the console (WTSQueryUserToken)
};

// R9.2: only the interactive user of the active console session may manage
// the host. A caller in any other session, a service account, a caller
// without the INTERACTIVE group, another user than the one signed in at the
// console (M8), and an unknown console session (0xFFFFFFFF) are refused.
// The reply to a caller management_caller_allowed() refuses (clients
// recognise it to say why nothing can be changed).
inline constexpr std::string_view management_console_refusal =
    "error: only the user signed in at this computer's console may manage it";
[[nodiscard]] bool management_caller_allowed(const ManagementCaller& caller, std::uint32_t console_session) noexcept;

// ---- Service state ---------------------------------------------------------------

struct HostServiceHooks {
    HostEventSink events;
    // Called for an allowed secure_attention (the service: SendSAS(FALSE)).
    std::function<void()> send_secure_attention;
    // M9: after `remove <id>` has saved the registry without that device,
    // deletes its pairing's journal, certificate and keys. False or a throw:
    // something was left behind (logged; the removal stands).
    std::function<bool(const transport::PairingTag&)> forget_pairing{};
    // The host device id (32 lowercase hex), for `code`. Only its first 8
    // digits ever leave the service; unset or malformed: `code` is an error.
    std::function<std::string()> device_id{};
    // The host log before byte `end` (0: its newest lines), at most
    // maximum_log_reply_bytes, for `log`; unset: `log` is an error. Like
    // every event, the log holds no key, certificate or pairing code.
    std::function<HostLogPart(std::uint64_t end)> log_part{};
};

// Thread-safe; every public call takes one mutex. Times are steady_clock
// values passed in by the caller.
class HostServiceCore {
public:
    using time_point = std::chrono::steady_clock::time_point;
    // Refuse a secure_attention sooner than this after the last one sent.
    static constexpr std::chrono::seconds secure_attention_interval{1};

    explicit HostServiceCore(std::filesystem::path registry_path, HostServiceHooks hooks = {});

    // The helper's requests. Each reads trusted-devices.json as it is now
    // and throws when it cannot be read; decide and session_start also throw
    // (std::runtime_error) for a device that is no longer trusted.
    [[nodiscard]] Admission decide(const transport::PairingTag& tag, bool tray_available, time_point now);
    void on_consent(const transport::PairingTag& tag, ConsentOutcome outcome, time_point now);
    // Throws std::logic_error, like SessionPolicy, when a session is active.
    void on_session_start(const transport::PairingTag& tag, time_point now);
    void on_activity(time_point now);
    // 15 minutes without activity, for a device that has to ask. One that is
    // always accepted may come back at any time without a prompt, so its
    // session is not ended for that: read from the registry when the 15
    // minutes are over, and an unreadable one keeps nothing.
    [[nodiscard]] bool expired(time_point now);
    void on_session_end(EndReason reason, time_point now);
    void on_session_lost(time_point now);
    void upsert_device(TrustedDevice device);
    // Sets only always_accept on the registry as it is now; false (nothing
    // written) when the device is gone, so a removal is never undone.
    [[nodiscard]] bool remember_always_accept(const transport::PairingTag& tag);
    [[nodiscard]] bool pairing_begin(PairingGate::Source source, time_point now);
    void pairing_end(PairingGate::Source source, bool approved, time_point now);
    // R9.3: true, after send_secure_attention ran, only while a session is
    // active and its device (in the registry now) allows input, and at most
    // once per second.
    [[nodiscard]] bool secure_attention(time_point now);
    // I2: logs one service_warning naming the device (a fixed text, never
    // the error). Throws std::runtime_error for a device not listed.
    void renewal_failed(const transport::PairingTag& tag);
    // The helper went away (exit, restart, broken pipe): an active session
    // is an unexpected drop (its grace is kept) and an in-flight pairing
    // ends without a cooldown.
    void on_helper_lost(time_point now);
    // m4, at service start (no helper running): of the pairing directory
    // names given, each pairing id (24 lowercase hex) whose device is not in
    // the registry is forgotten through forget_pairing, and one event says
    // how many. Other names (pending) and listed devices are left alone, and
    // nothing is forgotten when the registry is missing or unreadable.
    // Returns how many were forgotten (fully or not). Never throws.
    std::size_t forget_unlisted_pairings(std::span<const std::string> directory_names) noexcept;
    // One decoded helper request. Never throws: failures become error.
    [[nodiscard]] HelperReply handle(const HelperRequest& request, time_point now) noexcept;

    // One management command (see above). Never throws. `hosting 0` ends
    // the active session as EndReason::host_disconnect (no grace).
    [[nodiscard]] std::string manage(std::string_view command) noexcept;
    [[nodiscard]] std::string manage(std::string_view command, time_point now) noexcept;

    // The registry's hosting flag; false when the registry cannot be read
    // (fail closed: no helper, no advertising).
    [[nodiscard]] bool hosting() noexcept;
    [[nodiscard]] const std::filesystem::path& registry_path() const noexcept { return registry_path_; }

private:
    struct Active {
        transport::PairingTag tag{};
        std::string name;
        time_point started{};
    };

    [[nodiscard]] TrustRegistry load() const;
    [[nodiscard]] TrustedDevice trusted(const TrustRegistry& registry, const transport::PairingTag& tag) const;
    void emit(HostEvent event, std::string_view device, std::string_view detail) noexcept;
    void end_active(std::string_view reason, time_point now);
    [[nodiscard]] std::string manage_locked(std::string_view command, time_point now);

    std::filesystem::path registry_path_;
    HostServiceHooks hooks_;
    std::mutex mutex_;
    SessionPolicy policy_;
    PairingGate gate_;
    std::optional<PairingGate::Source> pairing_;
    std::optional<Active> active_;
    std::optional<time_point> last_secure_attention_;
};

// SERVICE_CONTROL_SESSIONCHANGE event types (the WTS_* values).
enum class SessionChange : std::uint32_t {
    console_connect = 1,
    console_disconnect = 2,
    remote_connect = 3,
    remote_disconnect = 4,
    logon = 5,
    logoff = 6,
    lock = 7,
    unlock = 8,
    remote_control = 9,
    create = 10,
    terminate = 11,
};

// Whether a session change restarts the running helper (in helper_session):
// a logon, logoff or console connect in the active console session. The
// helper takes its tray user and consent pipe when it starts, so it must
// start again for the user now signed in; the grace survives in the service.
// A move of the console to another session is handled by the caller.
[[nodiscard]] bool should_restart_helper(std::uint32_t event, std::uint32_t event_session,
                                         std::uint32_t console_session,
                                         std::optional<std::uint32_t> helper_session) noexcept;

// N4: the session changes the service's control handler queues for the
// supervisor. Thread-safe; push never allocates (capacity is reserved), so
// the handler cannot fail. Past `capacity` between two drains, changes are
// lost and the drain reports the overflow.
class SessionEventQueue {
public:
    static constexpr std::size_t capacity = 64;
    struct Drained {
        std::vector<std::pair<std::uint32_t, std::uint32_t>> events;  // (event, session)
        bool overflowed{};
    };
    SessionEventQueue() { events_.reserve(capacity); }
    void push(std::uint32_t event, std::uint32_t session) noexcept;
    [[nodiscard]] Drained take();

private:
    std::mutex mutex_;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> events_;
    bool overflowed_{};
};

// Over one drain: should_restart_helper for any queued change, or an
// overflow (a lost change might have been a logon) when there is a helper.
[[nodiscard]] bool should_restart_helper(const SessionEventQueue::Drained& drained, std::uint32_t console_session,
                                         std::optional<std::uint32_t> helper_session) noexcept;

// The service's restart delay for the helper: 1 s, doubling to 30 s. reset()
// after a session change or a helper that ran long enough.
class HelperBackoff {
public:
    static constexpr std::chrono::seconds first{1};
    static constexpr std::chrono::seconds maximum{30};
    [[nodiscard]] std::chrono::seconds next() noexcept;
    void reset() noexcept { next_ = first; }

private:
    std::chrono::seconds next_{first};
};

// Final review m6: one service_warning per failure run of the helper. A
// failure is a launch that throws or a helper that stops by itself within
// a minute of starting (a port in use, say); a helper that ran long enough,
// or one the service stopped on purpose, ends the run. record() is true
// when this outcome is the run's first failure, to be reported.
class HelperFailureReport {
public:
    enum class Outcome { launch_failed, exited_early, ran_long_enough, stopped };
    [[nodiscard]] bool record(Outcome outcome) noexcept;

private:
    bool reported_{};
};

// The warning's text: fixed, with only the helper's exit code.
[[nodiscard]] std::string helper_failure_detail(HelperFailureReport::Outcome outcome,
                                                std::optional<std::uint32_t> exit_code);

// Final review I2: the helper's next reload after a pairing's credentials
// could not be renewed: 30 s, doubling to 5 min (the hourly reload
// otherwise). reset() once every pairing renews.
class RenewalBackoff {
public:
    static constexpr std::chrono::seconds first{30};
    static constexpr std::chrono::seconds maximum{300};
    [[nodiscard]] std::chrono::seconds next() noexcept;
    void reset() noexcept { next_ = first; }

private:
    std::chrono::seconds next_{first};
};

}  // namespace rwn::host
