#pragma once

// `rwn-desktop-agent --host-session`: the unattended host's helper. The
// LanPilotHost service (Task 9) starts it as SYSTEM in the console session;
// for development it can run elevated from a console.
//
//  - TCP 45443, every interface: one selector listener holds the credentials
//    of every trusted device. A connection's channels are served only after
//    TLS, the selector lookup and the policy decision (consent included).
//  - TCP 45444, every interface: the first four bytes choose. "LPP1" is a
//    pairing, shown to the signed-in user through the tray; anything else is
//    a status request, answered only for the pairing it matches.
//  - The tray on \\.\pipe\LanPilot.Consent.<session>: consent prompts,
//    pairing comparisons and the "being controlled" bar.
//
// The helper creates no window or other UI: every prompt is the tray's.
// Session policy, grace, the pairing gate, Ctrl+Alt+Del and registry writes
// go through HostPolicyChannel: in the release helper, to the LanPilotHost
// service over \\.\pipe\LanPilot.Helper.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wtsapi32.h>

#include "windows_lan_host.hpp"
#include "rwn/core/accept_gate.hpp"
#include "rwn/core/enrollment_status.hpp"
#include "rwn/host/consent_wire.hpp"
#include "rwn/host/host_service_core.hpp"
#include "rwn/host/session_policy.hpp"
#include "rwn/host/trust_registry.hpp"
#include "rwn/platform/enrollment_tcp.hpp"
#include "rwn/platform/windows/debug_log.hpp"
#include "rwn/platform/windows/enrollment_identity.hpp"
#include "rwn/platform/windows/enrollment_journal.hpp"
#include "rwn/platform/windows/enrollment_key.hpp"
#include "rwn/platform/windows/host_install.hpp"
#include "rwn/platform/windows/host_paths.hpp"
#include "rwn/platform/windows/host_service.hpp"
#include "rwn/platform/windows/schannel_transport.hpp"
#include "rwn/platform/windows/secure_pipe.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <functional>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace rwn::preview {

// ---- Policy seam --------------------------------------------------------------

// Admission, grace, idle expiry, the pairing gate, Ctrl+Alt+Del and registry
// writes for the helper. The release helper uses PipeHostPolicy: the
// LanPilotHost service holds this state (host::HostServiceCore), so a grace
// or a cooldown survives a helper restart. Fixture runs and probes use the
// same core in process. Every call may throw; the helper then refuses (no
// session, no pairing).
class HostPolicyChannel {
public:
    virtual ~HostPolicyChannel() = default;
    [[nodiscard]] virtual host::Admission decide(const host::TrustedDevice& device, bool tray_available) = 0;
    // How the prompt ended (M7: the event log tells the outcomes apart).
    virtual void on_consent(const transport::PairingTag& tag, host::ConsentOutcome outcome) = 0;
    // Throws std::logic_error when another session started first.
    virtual void on_session_start(const transport::PairingTag& tag) = 0;
    virtual void on_activity() = 0;
    [[nodiscard]] virtual bool expired() = 0;
    virtual void on_session_end(host::EndReason reason) = 0;
    // The session ended without a reason (transport error, helper stopping):
    // the unexpected drop that keeps the device's grace.
    virtual void on_session_lost() = 0;
    // A new pairing's entry.
    virtual void upsert_device(host::TrustedDevice device) = 0;
    // The tray's "Always accept": sets only that flag, on the registry as it
    // is now. False (nothing written) when the device is no longer there, so
    // a removal made meanwhile is never undone.
    [[nodiscard]] virtual bool remember_always_accept(const transport::PairingTag& tag) = 0;
    // PairingGate: false when a pairing is in flight or `source` cools down.
    [[nodiscard]] virtual bool pairing_begin(host::PairingGate::Source source) = 0;
    // `approved` false starts the source's cooldown.
    virtual void pairing_end(host::PairingGate::Source source, bool approved) = 0;
    // Ctrl+Alt+Del for the active input session; true when it was sent.
    [[nodiscard]] virtual bool secure_attention() = 0;
    // I2: a device's credentials could not be renewed (its first failure in
    // a run); the service logs a warning naming the device.
    virtual void renewal_failed(const transport::PairingTag& tag) = 0;
};

namespace detail {

class InProcessHostPolicy final : public HostPolicyChannel {
public:
    explicit InProcessHostPolicy(std::filesystem::path registry_path) : core_(std::move(registry_path)) {}

    host::Admission decide(const host::TrustedDevice& device, const bool tray_available) override {
        return core_.decide(device.tag, tray_available, Clock::now());
    }
    void on_consent(const transport::PairingTag& tag, const host::ConsentOutcome outcome) override {
        core_.on_consent(tag, outcome, Clock::now());
    }
    void on_session_start(const transport::PairingTag& tag) override { core_.on_session_start(tag, Clock::now()); }
    void on_activity() override { core_.on_activity(Clock::now()); }
    bool expired() override { return core_.expired(Clock::now()); }
    void on_session_end(const host::EndReason reason) override { core_.on_session_end(reason, Clock::now()); }
    void on_session_lost() override { core_.on_session_lost(Clock::now()); }
    void upsert_device(host::TrustedDevice device) override { core_.upsert_device(std::move(device)); }
    bool remember_always_accept(const transport::PairingTag& tag) override {
        return core_.remember_always_accept(tag);
    }
    bool pairing_begin(const host::PairingGate::Source source) override {
        return core_.pairing_begin(source, Clock::now());
    }
    void pairing_end(const host::PairingGate::Source source, const bool approved) override {
        core_.pairing_end(source, approved, Clock::now());
    }
    // No service in process: never sent.
    bool secure_attention() override { return core_.secure_attention(Clock::now()); }
    void renewal_failed(const transport::PairingTag& tag) override { core_.renewal_failed(tag); }

private:
    using Clock = std::chrono::steady_clock;
    host::HostServiceCore core_;
};

// The helper's end of \\.\pipe\LanPilot.Helper: one request at a time, each
// answered within 5 s. Any transport failure, timeout or malformed reply
// leaves it broken: every later call throws and `on_broken` runs once, so the
// helper stops and the service restarts it. A refusal (status error or busy)
// throws for that call only.
class PipeHostPolicy final : public HostPolicyChannel {
public:
    PipeHostPolicy(std::wstring pipe_name, const platform::windows::PipeServerExpectation& expected,
                   std::function<void()> on_broken)
        : on_broken_(std::move(on_broken)) {
        pipe_ = platform::windows::connect_secure_pipe(std::move(pipe_name), std::chrono::seconds{5},
                                                       host::maximum_helper_frame_bytes);
        if (!pipe_) throw std::runtime_error("the LanPilot host service is not running");
        // R9.1 the other way round: only the service may hold the policy.
        if (!platform::windows::pipe_server_matches(*pipe_, expected))
            throw std::runtime_error("the helper pipe is not served by the LanPilot host service");
    }

    host::Admission decide(const host::TrustedDevice& device, const bool tray_available) override {
        const auto value = call({.op = host::HelperOp::decide, .tag = device.tag, .flag = tray_available}, true);
        if (*value < static_cast<std::uint8_t>(host::Admission::admit) ||
            *value > static_cast<std::uint8_t>(host::Admission::reject_no_tray))
            fail("host service admission out of range");
        return static_cast<host::Admission>(*value);
    }
    void on_consent(const transport::PairingTag& tag, const host::ConsentOutcome outcome) override {
        static_cast<void>(call({.op = host::HelperOp::consent, .tag = tag, .consent = outcome}, false));
    }
    void on_session_start(const transport::PairingTag& tag) override {
        static_cast<void>(call({.op = host::HelperOp::session_start, .tag = tag}, false));
    }
    void on_activity() override { static_cast<void>(call({.op = host::HelperOp::activity}, false)); }
    bool expired() override { return flag(call({.op = host::HelperOp::expired}, true)); }
    void on_session_end(const host::EndReason reason) override {
        static_cast<void>(call({.op = host::HelperOp::session_end, .reason = reason}, false));
    }
    void on_session_lost() override { static_cast<void>(call({.op = host::HelperOp::session_lost}, false)); }
    void upsert_device(host::TrustedDevice device) override {
        static_cast<void>(call({.op = host::HelperOp::upsert_device, .device = std::move(device)}, false));
    }
    bool remember_always_accept(const transport::PairingTag& tag) override {
        return flag(call({.op = host::HelperOp::remember_always_accept, .tag = tag}, true));
    }
    bool pairing_begin(const host::PairingGate::Source source) override {
        return flag(call({.op = host::HelperOp::pairing_begin, .source = source}, true));
    }
    void pairing_end(const host::PairingGate::Source source, const bool approved) override {
        static_cast<void>(call({.op = host::HelperOp::pairing_end, .flag = approved, .source = source}, false));
    }
    bool secure_attention() override { return flag(call({.op = host::HelperOp::secure_attention}, true)); }
    void renewal_failed(const transport::PairingTag& tag) override {
        static_cast<void>(call({.op = host::HelperOp::renewal_failed, .tag = tag}, false));
    }

private:
    [[noreturn]] void fail(const char* what) {
        if (!broken_.exchange(true) && on_broken_) on_broken_();
        throw std::runtime_error(what);
    }
    [[nodiscard]] bool flag(const std::optional<std::uint8_t> value) {
        if (*value > 1U) fail("host service reply out of range");
        return *value == 1U;
    }
    // The reply's value; `valued` requires one, otherwise none is allowed.
    std::optional<std::uint8_t> call(const host::HelperRequest& request, const bool valued) {
        const auto frame = host::encode_helper_request(request);
        std::lock_guard lock(mutex_);
        if (broken_) throw std::runtime_error("the LanPilot host service connection was lost");
        host::HelperReply reply;
        try {
            pipe_->write(frame, std::chrono::seconds{5});
            const auto message = pipe_->read(std::chrono::seconds{5});
            if (!message) fail("the LanPilot host service did not answer");
            reply = host::decode_helper_reply(*message);
        } catch (const std::exception& error) {
            if (!broken_.exchange(true) && on_broken_) on_broken_();
            throw std::runtime_error(std::string("the LanPilot host service connection failed: ") + error.what());
        }
        if (reply.status == host::HelperStatus::busy) throw std::logic_error("another session started first");
        if (reply.status != host::HelperStatus::ok) throw std::runtime_error("the LanPilot host service refused");
        if (reply.value.has_value() != valued) fail("host service reply has the wrong shape");
        return reply.value;
    }

    std::unique_ptr<platform::windows::SecurePipe> pipe_;
    std::function<void()> on_broken_;
    std::mutex mutex_;
    std::atomic_bool broken_{};
};

// What the session that runs here does when `device` connects. The same
// device's makes room at any time (replaced). One that nobody has used for
// `unattended_after` makes room for a device that may come in unasked: a
// window left open on the owner's other computer, whose session no idle time
// ends, would lock the owner out otherwise. A device that has to ask never
// ends another's session, and neither does a window that comes back by itself
// (`returning`): it may be the one left open, and who is there now may only
// be watching.
enum class EarlierSession { stays, replaced, unattended };
[[nodiscard]] inline EarlierSession earlier_session(const transport::PairingTag& running,
                                                    const std::chrono::steady_clock::duration since_input,
                                                    const host::TrustedDevice& device, const bool returning,
                                                    const std::chrono::seconds unattended_after) noexcept {
    if (running == device.tag) return EarlierSession::replaced;
    return device.always_accept && !returning && since_input >= unattended_after ? EarlierSession::unattended
                                                                                 : EarlierSession::stays;
}

// When a session that starts now was last used. Somebody has just started it,
// unless its window is back by itself: then it was in the device's earlier
// session (`before`), or nobody knows when, and nobody holds the computer.
[[nodiscard]] inline std::chrono::steady_clock::time_point last_used_at_start(
    const bool returning, const std::optional<std::chrono::steady_clock::time_point> before,
    const std::chrono::steady_clock::time_point now, const std::chrono::seconds unattended_after) noexcept {
    return returning ? before.value_or(now - unattended_after) : now;
}

// How an admitted session's end reaches the policy. `reason` is empty when
// the session threw; `by_user` is the tray's Disconnect; `stopping` is this
// helper stopping. The Disconnect is final however the session then ends: a
// throw after it (an ACK timeout, a transport error before should_end was
// polled again), or the same device taking the session over at that moment,
// is still host_disconnect, which cancels the grace and sets the 10 s
// cooldown, never an end that keeps the grace.
inline void record_session_end(HostPolicyChannel& policy, const std::optional<host::EndReason> reason,
                               const bool by_user, const bool stopping) {
    if (by_user) {
        policy.on_session_end(host::EndReason::host_disconnect);
        return;
    }
    // An admitted session that ended without a reason is an unexpected drop,
    // and so is one this helper ended by stopping: the device keeps its grace.
    if (!reason || (*reason == host::EndReason::host_disconnect && stopping))
        policy.on_session_lost();
    else
        policy.on_session_end(*reason);
}

}  // namespace detail

[[nodiscard]] inline std::unique_ptr<HostPolicyChannel> make_in_process_policy(std::filesystem::path registry_path) {
    return std::make_unique<detail::InProcessHostPolicy>(std::move(registry_path));
}

// ---- Settings -----------------------------------------------------------------

struct HostSessionSettings {
    std::filesystem::path data_root;
    std::string bind_ipv4{"0.0.0.0"};
    std::uint16_t desktop_port{45443};
    std::uint16_t pairing_port{platform::enrollment::pairing_port};
    // The session this helper serves. Only a consent-pipe client in it is
    // used; with require_console_session it must also be the active console
    // session at the time.
    DWORD session_id{};
    bool require_console_session{true};
    // The active console session; empty means WTSGetActiveConsoleSessionId.
    std::function<DWORD()> console_session;
    // Final review m10: whether the input desktop is Default (not the lock
    // screen or another secure desktop, where the tray's prompt would not be
    // seen). Empty means platform::windows::input_desktop_is_default.
    std::function<bool()> input_desktop_is_default;
    // How long a prompt waits for the user before it counts as a reject.
    std::chrono::seconds consent_prompt_timeout{host::consent_prompt_timeout};
    std::chrono::seconds pairing_prompt_timeout{host::pairing_prompt_timeout};
    // How long a session has had no input when a device that may come in
    // unasked takes its place.
    std::chrono::seconds unattended_after{host::session_idle_timeout};
    // Empty: no tray (nobody signed in), so every prompt counts as a reject.
    std::wstring consent_pipe;
    std::vector<platform::windows::OwnedSid> consent_clients;
    // Granted PROCESS_QUERY_LIMITED_INFORMATION so its tray can verify us.
    std::optional<platform::windows::OwnedSid> tray_user;
    // Honoured only in fixture builds: current-user stores and journals under
    // data_root instead of the machine-scope ones.
    bool fixture{};
    // Observers for probes and logs.
    std::function<void(std::uint16_t desktop_port, std::uint16_t pairing_port)> ready;
    std::function<void(std::size_t served_devices)> reloaded;
};

// The release settings: %ProgramData%\LanPilot\host, machine-scope stores,
// 0.0.0.0:45443/45444, and the tray of the user signed in to this console
// session. Fixture builds alone (LANPILOT_TEST_FIXTURES) read
// LANPILOT_HOST_DATA_ROOT and then use loopback, automatic ports,
// current-user stores and a per-process consent pipe.
[[nodiscard]] inline HostSessionSettings host_session_settings() {
    namespace win = platform::windows;
    HostSessionSettings settings;
    DWORD session{};
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session))
        throw std::runtime_error("host session id unavailable");
    settings.session_id = session;
#if defined(LANPILOT_TEST_FIXTURES)
    if (const auto* fixture_root = _wgetenv(L"LANPILOT_HOST_DATA_ROOT"); fixture_root && *fixture_root) {
        settings.data_root = fixture_root;
        if (!settings.data_root.is_absolute() || !std::filesystem::is_directory(settings.data_root))
            throw std::invalid_argument("fixture host data root must be an existing absolute directory");
        settings.fixture = true;
        settings.bind_ipv4 = "127.0.0.1";
        settings.desktop_port = 0;
        settings.pairing_port = 0;
        settings.require_console_session = false;
        settings.consent_pipe = L"\\\\.\\pipe\\LanPilot.Consent.Fixture." + std::to_wstring(GetCurrentProcessId());
        settings.consent_clients.push_back(win::OwnedSid::current_user());
        return settings;
    }
#endif
    settings.data_root = win::host_data_root();
    // No signed-in user (logon screen) or not the console: no tray.
    if (session != 0 && session == WTSGetActiveConsoleSessionId()) {
        try {
            settings.consent_clients = win::consent_pipe_allowed_sids(session);
            settings.tray_user.emplace(settings.consent_clients.at(1));
            settings.consent_pipe = win::consent_pipe_name(session);
        } catch (const std::exception&) {
            settings.consent_clients.clear();
            settings.tray_user.reset();
            std::cerr << "LanPilot host: no signed-in user in this session; prompts count as rejected\n";
        }
    }
    return settings;
}

namespace detail {

// ---- Pairing-port sockets -----------------------------------------------------

class WinsockRuntime {
public:
    WinsockRuntime() {
        WSADATA data{};
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0) throw std::runtime_error("Winsock unavailable");
    }
    ~WinsockRuntime() { WSACleanup(); }
    WinsockRuntime(const WinsockRuntime&) = delete;
    WinsockRuntime& operator=(const WinsockRuntime&) = delete;
};

// An abortive close: what every refused pairing-port peer gets.
inline void reset_socket(const SOCKET value) noexcept {
    const linger abortive{1, 0};
    static_cast<void>(setsockopt(value, SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&abortive),
                                 sizeof(abortive)));
    closesocket(value);
}

// The enrollment channel over one pairing-port socket (owns it).
class HostSocketChannel final : public core::enrollment::EnrollmentChannel {
public:
    explicit HostSocketChannel(const SOCKET value) : socket_(value) {}
    ~HostSocketChannel() override { close(); }
    HostSocketChannel(const HostSocketChannel&) = delete;
    HostSocketChannel& operator=(const HostSocketChannel&) = delete;

    Read read(const std::span<std::byte> bytes, const std::chrono::milliseconds timeout) override {
        if (socket_ == INVALID_SOCKET || bytes.empty() || bytes.size() > maximum_io_bytes ||
            timeout < std::chrono::milliseconds::zero() || timeout > std::chrono::seconds{120})
            throw std::runtime_error("pairing connection unavailable");
        if (!wait(false, timeout)) return {};
        const auto received = recv(socket_, reinterpret_cast<char*>(bytes.data()),
                                   static_cast<int>(std::min<std::size_t>(bytes.size(), 65536)), 0);
        if (received == SOCKET_ERROR) {
            const auto error = WSAGetLastError();
            if (error == WSAEWOULDBLOCK || error == WSAEINTR) return {};
            throw std::runtime_error("pairing connection failed");
        }
        return {static_cast<std::size_t>(received), received == 0};
    }
    void write(const std::span<const std::byte> bytes, const core::PairingConsent::Clock::time_point deadline,
               const std::atomic_bool& cancelled) override {
        if (bytes.empty() || bytes.size() > maximum_io_bytes) throw std::runtime_error("pairing write out of bounds");
        std::size_t offset{};
        while (offset < bytes.size()) {
            if (cancelled || socket_ == INVALID_SOCKET || core::PairingConsent::Clock::now() >= deadline)
                throw std::runtime_error("pairing connection unavailable or timed out");
            if (!wait(true, std::chrono::milliseconds{20})) continue;
            const auto sent = send(socket_, reinterpret_cast<const char*>(bytes.data() + offset),
                                   static_cast<int>(std::min<std::size_t>(bytes.size() - offset, 65536)), 0);
            if (sent == SOCKET_ERROR) {
                const auto error = WSAGetLastError();
                if (error == WSAEWOULDBLOCK || error == WSAEINTR) continue;
                throw std::runtime_error("pairing connection failed");
            }
            offset += static_cast<std::size_t>(sent);
        }
    }
    void close() noexcept override {
        if (socket_ != INVALID_SOCKET) closesocket(std::exchange(socket_, INVALID_SOCKET));
    }
    // Closes with a reset (nothing read, nothing told), as admission does.
    void reset() noexcept {
        if (socket_ != INVALID_SOCKET) reset_socket(std::exchange(socket_, INVALID_SOCKET));
    }

private:
    // The enrollment stream's own frame cap (as the shared TCP channel).
    static constexpr std::size_t maximum_io_bytes = 131104;

    [[nodiscard]] bool wait(const bool writing, const std::chrono::milliseconds timeout) const {
        fd_set set;
        FD_ZERO(&set);
        FD_SET(socket_, &set);
        timeval limit{};
        limit.tv_sec = static_cast<long>(timeout.count() / 1000);
        limit.tv_usec = static_cast<long>((timeout.count() % 1000) * 1000);
        const auto ready = select(0, writing ? nullptr : &set, writing ? &set : nullptr, nullptr, &limit);
        if (ready == SOCKET_ERROR) throw std::runtime_error("pairing connection wait failed");
        return ready > 0;
    }

    SOCKET socket_{INVALID_SOCKET};
};

// Gives back the bytes the helper already read to choose a handler, then
// reads on. `before_read` runs on the reading thread before every read.
class ReplayChannel final : public core::enrollment::EnrollmentChannel {
public:
    ReplayChannel(core::enrollment::EnrollmentChannel& inner, std::vector<std::byte> prefix,
                  std::function<void()> before_read = {})
        : inner_(inner), prefix_(std::move(prefix)), before_read_(std::move(before_read)) {}
    Read read(const std::span<std::byte> bytes, const std::chrono::milliseconds timeout) override {
        if (before_read_) before_read_();
        if (offset_ < prefix_.size()) {
            const auto count = std::min(bytes.size(), prefix_.size() - offset_);
            std::memcpy(bytes.data(), prefix_.data() + offset_, count);
            offset_ += count;
            return {count, false};
        }
        return inner_.read(bytes, timeout);
    }
    void write(const std::span<const std::byte> bytes, const core::PairingConsent::Clock::time_point deadline,
               const std::atomic_bool& cancelled) override {
        inner_.write(bytes, deadline, cancelled);
    }
    void close() noexcept override { inner_.close(); }

private:
    core::enrollment::EnrollmentChannel& inner_;
    std::vector<std::byte> prefix_;
    std::function<void()> before_read_;
    std::size_t offset_{};
};

struct PairingPeer {
    std::unique_ptr<HostSocketChannel> channel;
    std::array<std::byte, 4> source{};
    std::array<std::byte, 4> local{};  // the address the controller reached
};

// TCP 45444. Peers that are not a unicast IPv4 (admissible_source_ipv4) are reset before
// a byte is read.
class PairingPortListener {
public:
    PairingPortListener(const std::string_view bind_ipv4, const std::uint16_t port) {
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        const std::string host(bind_ipv4);
        if (InetPtonA(AF_INET, host.c_str(), &address.sin_addr) != 1)
            throw std::invalid_argument("pairing listener requires an IPv4 address");
        socket_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (socket_ == INVALID_SOCKET) throw std::runtime_error("pairing listener socket unavailable");
        const BOOL exclusive = TRUE;
        u_long nonblocking = 1;
        int length = sizeof(address);
        if (setsockopt(socket_, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive),
                       sizeof(exclusive)) != 0 ||
            ioctlsocket(socket_, FIONBIO, &nonblocking) != 0 ||
            !SetHandleInformation(reinterpret_cast<HANDLE>(socket_), HANDLE_FLAG_INHERIT, 0) ||
            bind(socket_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 ||
            listen(socket_, 16) != 0 ||
            getsockname(socket_, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
            closesocket(std::exchange(socket_, INVALID_SOCKET));
            throw std::runtime_error("pairing listener bind failed");
        }
        port_ = ntohs(address.sin_port);
    }
    ~PairingPortListener() {
        if (socket_ != INVALID_SOCKET) closesocket(socket_);
    }
    PairingPortListener(const PairingPortListener&) = delete;
    PairingPortListener& operator=(const PairingPortListener&) = delete;

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

    [[nodiscard]] std::optional<PairingPeer> accept(const std::chrono::milliseconds timeout) {
        fd_set set;
        FD_ZERO(&set);
        FD_SET(socket_, &set);
        timeval limit{};
        limit.tv_sec = static_cast<long>(timeout.count() / 1000);
        limit.tv_usec = static_cast<long>((timeout.count() % 1000) * 1000);
        const auto ready = select(0, &set, nullptr, nullptr, &limit);
        if (ready == SOCKET_ERROR) throw std::runtime_error("pairing listener wait failed");
        if (ready == 0) return std::nullopt;
        sockaddr_in peer{};
        int peer_length = sizeof(peer);
        const auto accepted = ::accept(socket_, reinterpret_cast<sockaddr*>(&peer), &peer_length);
        if (accepted == INVALID_SOCKET) {
            const auto error = WSAGetLastError();
            if (error == WSAEWOULDBLOCK || error == WSAEINTR || error == WSAECONNRESET) return std::nullopt;
            throw std::runtime_error("pairing listener accept failed");
        }
        const auto source = std::bit_cast<std::array<std::byte, 4>>(peer.sin_addr);
        if (peer_length != static_cast<int>(sizeof(peer)) || peer.sin_family != AF_INET ||
            !platform::enrollment::admissible_source_ipv4(source)) {
            reset_socket(accepted);
            return std::nullopt;
        }
        PairingPeer result{std::make_unique<HostSocketChannel>(accepted), source, {}};
        sockaddr_in local{};
        int local_length = sizeof(local);
        u_long nonblocking = 1;
        if (ioctlsocket(accepted, FIONBIO, &nonblocking) != 0 ||
            !SetHandleInformation(reinterpret_cast<HANDLE>(accepted), HANDLE_FLAG_INHERIT, 0) ||
            getsockname(accepted, reinterpret_cast<sockaddr*>(&local), &local_length) != 0 ||
            local.sin_family != AF_INET)
            return std::nullopt;  // closed by the channel
        result.local = std::bit_cast<std::array<std::byte, 4>>(local.sin_addr);
        return result;
    }

private:
    WinsockRuntime winsock_;
    SOCKET socket_{INVALID_SOCKET};
    std::uint16_t port_{};
};

// Reads exactly bytes.size() bytes before `deadline`; false on close,
// timeout, error or once `abandon` answers true (checked every 100 ms).
inline bool read_exactly(core::enrollment::EnrollmentChannel& channel, const std::span<std::byte> bytes,
                         const std::chrono::steady_clock::time_point deadline,
                         const std::function<bool()>& abandon = {}) {
    std::size_t offset{};
    try {
        while (offset < bytes.size()) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline || (abandon && abandon())) return false;
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - now);
            const auto read = channel.read(bytes.subspan(offset), std::min(remaining, std::chrono::milliseconds{100}));
            if (read.eof) return false;
            offset += read.bytes;
        }
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

inline std::string ipv4_text(const std::array<std::byte, 4>& address) {
    std::string text;
    for (const auto octet : address) {
        if (!text.empty()) text += '.';
        text += std::to_string(std::to_integer<unsigned>(octet));
    }
    return text;
}

// The name a new pairing gets: the controller's NetBIOS or DNS name, or
// "Device <first 4 hex of the pairing id>". A name that valid_device_name
// refuses (too long, control or bidi characters) is not used.
inline std::string paired_device_name(const std::array<std::byte, 4>& source, const transport::PairingTag& tag) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    std::memcpy(&address.sin_addr, source.data(), source.size());
    std::array<wchar_t, NI_MAXHOST> name{};
    if (GetNameInfoW(reinterpret_cast<const sockaddr*>(&address), sizeof(address), name.data(),
                     static_cast<DWORD>(name.size()), nullptr, 0, NI_NAMEREQD | NI_NOFQDN) == 0) {
        const auto length = static_cast<int>(wcsnlen(name.data(), name.size()));
        const auto bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name.data(), length, nullptr, 0,
                                               nullptr, nullptr);
        if (bytes > 0 && static_cast<std::size_t>(bytes) <= host::maximum_device_name_bytes) {
            std::string utf8(static_cast<std::size_t>(bytes), '\0');
            if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name.data(), length, utf8.data(), bytes,
                                    nullptr, nullptr) == bytes &&
                host::valid_device_name(utf8))
                return utf8;
        }
    }
    return "Device " + transport::pairing_id(tag).substr(0, 4);
}

// ---- Consent pipe -------------------------------------------------------------

// reject is the user's Decline; timeout is no answer in time; dropped is a tray
// that went away while the prompt was shown. A desktop prompt treats all
// three as a reject; a pairing cools its source down only after the first
// two (a human decision or the full pairing time).
enum class ConsentAnswer { accept, accept_always, reject, timeout, dropped, no_tray, busy, cancelled };

// What the service logs for a prompt's answer (busy and cancelled never
// reach it).
[[nodiscard]] inline host::ConsentOutcome consent_outcome(const ConsentAnswer answer) noexcept {
    switch (answer) {
        case ConsentAnswer::accept:
        case ConsentAnswer::accept_always: return host::ConsentOutcome::accepted;
        case ConsentAnswer::timeout: return host::ConsentOutcome::timeout;
        case ConsentAnswer::dropped: return host::ConsentOutcome::dropped;
        case ConsentAnswer::no_tray: return host::ConsentOutcome::no_tray;
        case ConsentAnswer::reject:
        case ConsentAnswer::busy:
        case ConsentAnswer::cancelled: break;
    }
    return host::ConsentOutcome::declined;
}

// The helper's end of the consent pipe: one tray at a time, one prompt at a
// time. A tray that is not in this session is dropped before anything is
// sent to it.
class ConsentBroker {
public:
    explicit ConsentBroker(const HostSessionSettings& settings)
        : server_(settings.consent_pipe, sids(settings.consent_clients)), session_(settings.session_id),
          require_console_(settings.require_console_session), console_(settings.console_session),
          consent_timeout_(settings.consent_prompt_timeout), pairing_timeout_(settings.pairing_prompt_timeout) {
        if (!console_) console_ = [] { return WTSGetActiveConsoleSessionId(); };
        if (consent_timeout_ <= std::chrono::seconds::zero() || pairing_timeout_ <= std::chrono::seconds::zero())
            throw std::invalid_argument("consent prompts need a positive timeout");
    }

    void on_disconnect(std::function<void()> action) { disconnect_ = std::move(action); }

    [[nodiscard]] bool available() {
        std::lock_guard lock(mutex_);
        return pipe_ != nullptr;
    }

    // Runs until `stop`: takes a tray, reads its replies, drops it on any
    // error or malformed frame.
    void run(const core::CancellationToken stop) {
        using namespace std::chrono_literals;
        bool reported{};
        while (!stop.stop_requested()) {
            std::shared_ptr<platform::windows::SecurePipe> pipe;
            {
                std::lock_guard lock(mutex_);
                pipe = pipe_;
            }
            if (!pipe) {
                std::unique_ptr<platform::windows::SecurePipe> client;
                try {
                    client = server_.accept(250ms);
                } catch (const std::exception& error) {
                    if (!std::exchange(reported, true))
                        std::cerr << "LanPilot host: consent pipe unavailable: " << error.what() << '\n';
                    std::this_thread::sleep_for(1s);
                    continue;
                }
                if (!client || !in_session(*client)) continue;  // dropped before anything is sent
                std::shared_ptr<platform::windows::SecurePipe> installed = std::move(client);
                {
                    std::lock_guard lock(mutex_);
                    pipe_ = installed;
                }
                // A tray that connects while a session runs (it started
                // late, or this helper restarted) shows the bar at once.
                replay_notice(installed);
                continue;
            }
            try {
                const auto frame = pipe->read(250ms);
                if (frame) receive(host::decode_consent_reply(*frame));
            } catch (const std::exception&) {
                drop(pipe);
            }
        }
        std::lock_guard lock(mutex_);
        drop_locked();
    }

    // One prompt, at most the consent or the pairing timeout. no_tray when
    // no tray could be sent the prompt; busy when another prompt is open, or
    // when a session started meanwhile (cancel_prompts); once shown: the
    // reply, or timeout (no answer in time), or dropped (the tray went away).
    [[nodiscard]] ConsentAnswer ask(host::ConsentRequest request, const core::CancellationToken stop) {
        using namespace std::chrono_literals;
        std::shared_ptr<platform::windows::SecurePipe> pipe;
        {
            std::lock_guard lock(mutex_);
            if (!pipe_) return ConsentAnswer::no_tray;
            if (pending_) return ConsentAnswer::busy;
            // Ruling 4, again for every prompt: a tray whose session is no
            // longer the console (switched user, disconnected) is dropped
            // before it is sent anything.
            if (!in_session(*pipe_)) {
                drop_locked();
                return ConsentAnswer::no_tray;
            }
            request.id = ++next_id_;
            pending_.emplace(Pending{request.id, {}, false, false});
            pipe = pipe_;
        }
        struct Clear {
            ConsentBroker& broker;
            ~Clear() {
                std::lock_guard lock(broker.mutex_);
                broker.pending_.reset();
            }
        } clear{*this};
        try {
            pipe->write(host::encode_consent_message(request), 2s);
        } catch (const std::invalid_argument&) {
            throw;  // not a valid prompt: no session
        } catch (const std::exception&) {
            drop(pipe);
            return ConsentAnswer::no_tray;
        }
        // A pairing comparison is the length of the pairing attempt (120 s);
        // a desktop prompt is 30 s. The tray counts down the same.
        const auto deadline =
            std::chrono::steady_clock::now() + (request.pairing ? pairing_timeout_ : consent_timeout_);
        std::unique_lock lock(mutex_);
        for (;;) {
            if (pending_->cancelled) return ConsentAnswer::busy;
            if (pending_->reply)
                return !pending_->reply->accept ? ConsentAnswer::reject
                     : pending_->reply->always_accept ? ConsentAnswer::accept_always : ConsentAnswer::accept;
            if (pending_->dropped) return ConsentAnswer::dropped;
            if (stop.stop_requested()) return ConsentAnswer::cancelled;
            if (std::chrono::steady_clock::now() >= deadline) return ConsentAnswer::timeout;
            changed_.wait_for(lock, 100ms);
        }
    }

    // A session started: the prompt still open (another device's) answers
    // nothing any more. Its ask() returns busy at once (no cooldown: not the
    // user's answer); a late reply is ignored. The tray closes it on the
    // session's notice.
    void cancel_prompts() noexcept {
        std::lock_guard lock(mutex_);
        if (pending_ && !pending_->reply && !pending_->dropped) {
            pending_->cancelled = true;
            changed_.notify_all();
        }
    }

    // Best effort: the bar is a notice, not a decision. The session it
    // describes is remembered, so a tray that connects later is sent it.
    void notice(const host::SessionNotice& message) noexcept {
        std::lock_guard serial(notice_mutex_);
        std::shared_ptr<platform::windows::SecurePipe> pipe;
        try {
            std::lock_guard lock(mutex_);
            active_notice_.reset();
            if (message.started) active_notice_ = message;
            if (pipe_ && !in_session(*pipe_)) drop_locked();  // ruling 4, as for prompts
            pipe = pipe_;
        } catch (const std::exception&) {
            return;  // out of memory: no bar
        }
        if (!pipe) return;
        send_notice(pipe, message);
    }

private:
    struct Pending {
        std::uint64_t id{};
        std::optional<host::ConsentReply> reply;
        bool dropped{};
        bool cancelled{};  // cancel_prompts: a session started
    };

    void send_notice(const std::shared_ptr<platform::windows::SecurePipe>& pipe,
                     const host::SessionNotice& message) noexcept {
        try {
            pipe->write(host::encode_consent_message(message), std::chrono::seconds{2});
        } catch (const std::exception&) {
            drop(pipe);
        }
    }

    // The running session's bar, for a tray that has just connected. Under
    // notice_mutex_, so it never lands after the session's end notice.
    void replay_notice(const std::shared_ptr<platform::windows::SecurePipe>& pipe) noexcept {
        std::lock_guard serial(notice_mutex_);
        std::optional<host::SessionNotice> message;
        try {
            std::lock_guard lock(mutex_);
            if (pipe_ != pipe) return;  // already dropped
            message = active_notice_;
        } catch (const std::exception&) {
            return;
        }
        if (message) send_notice(pipe, *message);
    }

    static std::vector<PSID> sids(const std::vector<platform::windows::OwnedSid>& clients) {
        std::vector<PSID> result;
        for (const auto& sid : clients) result.push_back(sid.get());
        return result;
    }

    [[nodiscard]] bool in_session(const platform::windows::SecurePipe& client) const noexcept {
        try {
            return client.client_session_id() == session_ && (!require_console_ || console_() == session_);
        } catch (const std::exception&) {
            return false;
        }
    }

    void receive(const host::ConsentReply& reply) {
        if (reply.id == 0) {
            // The bar's Disconnect (decoding guarantees accept is false).
            if (disconnect_) disconnect_();
            return;
        }
        std::lock_guard lock(mutex_);
        // A late or unknown id is ignored: it answers nothing pending.
        if (pending_ && pending_->id == reply.id && !pending_->reply && !pending_->dropped &&
            !pending_->cancelled) {
            pending_->reply = reply;
            changed_.notify_all();
        }
    }

    void drop(const std::shared_ptr<platform::windows::SecurePipe>& pipe) {
        std::lock_guard lock(mutex_);
        if (pipe_ == pipe) drop_locked();
    }
    void drop_locked() {
        pipe_.reset();
        if (pending_) pending_->dropped = true;
        changed_.notify_all();
    }

    platform::windows::SecurePipeServer server_;
    const DWORD session_;
    const bool require_console_;
    std::function<DWORD()> console_;
    const std::chrono::seconds consent_timeout_;
    const std::chrono::seconds pairing_timeout_;
    std::function<void()> disconnect_;
    std::mutex mutex_;
    std::condition_variable changed_;
    std::shared_ptr<platform::windows::SecurePipe> pipe_;
    std::optional<Pending> pending_;
    std::uint64_t next_id_{};
    // Serialises notices and the replay to a new tray, so a replayed
    // "started" never follows the session's "ended".
    std::mutex notice_mutex_;
    std::optional<host::SessionNotice> active_notice_;  // under mutex_
};

// ---- Desktop channel routing ----------------------------------------------------

// Hands each accepted desktop channel to the connection of its pairing.
// The first channel of a pairing with no connection collecting channels
// starts one; later channels of that pairing go to it until it completes.
class ChannelRouter {
public:
    using Channel = std::unique_ptr<platform::windows::SchannelDesktopChannel>;
    // Returns false when it did not take the channel (closed, then).
    using Start = std::function<bool(Channel&&)>;

    explicit ChannelRouter(Start start) : start_(std::move(start)) {}

    void route(Channel channel) {
        const auto tag = channel->pairing_tag();
        {
            std::lock_guard lock(mutex_);
            if (const auto claim = claims_.find(tag); claim != claims_.end()) {
                if (claim->second.size() < maximum_queued_channels) {
                    claim->second.push_back(std::move(channel));
                    changed_.notify_all();
                } else {
                    std::cerr << "LanPilot host: desktop connection refused: more channels than a session has\n";
                }
                return;  // over the cap: closed here
            }
            if (claims_.size() >= maximum_claims) return;
            claims_.emplace(tag, std::deque<Channel>{});
        }
        if (!start_(std::move(channel))) release(tag);
    }

    [[nodiscard]] Channel next(const transport::PairingTag& tag, const std::chrono::milliseconds timeout,
                               const core::CancellationToken stop, const std::function<void()>& still_there) {
        using Interrupted = transport::TlsTransportInterrupted;
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        for (;;) {
            {
                std::unique_lock lock(mutex_);
                if (const auto claim = claims_.find(tag); claim != claims_.end() && !claim->second.empty()) {
                    auto channel = std::move(claim->second.front());
                    claim->second.pop_front();
                    return channel;
                }
                if (stop.stop_requested())
                    throw Interrupted(Interrupted::Reason::cancelled, "desktop channel cancelled");
                if (std::chrono::steady_clock::now() >= deadline)
                    throw Interrupted(Interrupted::Reason::timeout, "desktop channel timed out");
                if (changed_.wait_for(lock, std::chrono::milliseconds{100}) == std::cv_status::no_timeout) continue;
            }
            if (still_there) still_there();
        }
    }

    // The connection of `tag` takes no more channels. Any it did not take
    // start the next connection.
    void release(const transport::PairingTag& tag) noexcept {
        std::deque<Channel> leftover;
        {
            std::lock_guard lock(mutex_);
            if (const auto claim = claims_.find(tag); claim != claims_.end()) {
                leftover = std::move(claim->second);
                claims_.erase(claim);
            }
        }
        for (auto& channel : leftover) route(std::move(channel));
    }

private:
    // A connection has at most three channels; more queued for one pairing
    // are closed.
    static constexpr std::size_t maximum_queued_channels = 2;
    static constexpr std::size_t maximum_claims = host::maximum_trusted_devices;

    Start start_;
    std::mutex mutex_;
    std::condition_variable changed_;
    std::map<transport::PairingTag, std::deque<Channel>> claims_;
};

class RoutedChannelSource final : public DesktopChannelSource {
public:
    RoutedChannelSource(ChannelRouter& router, const transport::PairingTag& tag, ChannelRouter::Channel first)
        : router_(router), tag_(tag), first_(std::move(first)) {}
    ~RoutedChannelSource() override { complete(); }
    RoutedChannelSource(const RoutedChannelSource&) = delete;
    RoutedChannelSource& operator=(const RoutedChannelSource&) = delete;

    [[nodiscard]] ChannelRouter::Channel next(const std::chrono::milliseconds timeout,
                                              const core::CancellationToken stop,
                                              const std::function<void()>& still_there) override {
        if (first_) return std::move(first_);
        if (completed_) throw std::logic_error("desktop connection already complete");
        return router_.next(tag_, timeout, stop, still_there);
    }
    void complete() noexcept override {
        if (!std::exchange(completed_, true)) router_.release(tag_);
    }

private:
    ChannelRouter& router_;
    transport::PairingTag tag_;
    ChannelRouter::Channel first_;
    bool completed_{};
};

// Holds PairingGate's one in-flight slot (kept by the policy, so in the
// service); every exit ends it. Only reject() starts the source's cooldown:
// pair() calls it for an attempt that ended without a pairing after its
// comparison was put to the user, and not when no person saw a prompt (busy,
// no tray, or the helper stopping).
class PairingSlot {
public:
    [[nodiscard]] static std::optional<PairingSlot> begin(HostPolicyChannel& policy,
                                                          const host::PairingGate::Source source) {
        if (!policy.pairing_begin(source)) return std::nullopt;
        return PairingSlot(policy, source);
    }
    PairingSlot(PairingSlot&& other) noexcept
        : policy_(other.policy_), source_(other.source_), rejected_(other.rejected_),
          active_(std::exchange(other.active_, false)) {}
    PairingSlot& operator=(PairingSlot&&) = delete;
    PairingSlot(const PairingSlot&) = delete;
    ~PairingSlot() {
        if (!active_) return;
        try {
            // PairingGate::end's `approved` only decides the cooldown.
            policy_->pairing_end(source_, !rejected_);
        } catch (const std::exception& error) {
            // The service is gone (the pipe policy then stops this helper,
            // and the service ends the slot itself) or refused.
            std::cerr << "LanPilot host: pairing slot not released: " << error.what() << '\n';
        }
    }
    void reject() noexcept { rejected_ = true; }

private:
    PairingSlot(HostPolicyChannel& policy, const host::PairingGate::Source source)
        : policy_(&policy), source_(source) {}
    HostPolicyChannel* policy_;
    host::PairingGate::Source source_{};
    bool rejected_{};
    bool active_{true};
};

// ---- The helper ---------------------------------------------------------------

class HostSession {
public:
    HostSession(HostSessionSettings settings, std::unique_ptr<HostPolicyChannel> policy)
        : settings_(std::move(settings)), policy_(std::move(policy)),
          router_([this](ChannelRouter::Channel&& channel) { return start_connection(std::move(channel)); }) {
        if (!policy_) throw std::invalid_argument("host session needs a policy");
    }
    ~HostSession() { shutdown(); }
    HostSession(const HostSession&) = delete;
    HostSession& operator=(const HostSession&) = delete;

    int run(const core::CancellationToken stop) {
        using namespace std::chrono_literals;
        core::CancellationCallback link(stop, [this]() noexcept { stop_.request_stop(); });
        try {
            listener_ = std::make_unique<platform::windows::SchannelDesktopListener>(
                platform::windows::SchannelDesktopListener::HostListener{},
                std::vector<platform::windows::SchannelDesktopServerOptions>{}, settings_.bind_ipv4,
                settings_.desktop_port);
            desktop_port_ = listener_->listen_port();
            pairing_listener_ = std::make_unique<PairingPortListener>(settings_.bind_ipv4, settings_.pairing_port);
            if (!settings_.consent_pipe.empty()) {
                try {
                    // The tray talks only to a helper it can verify.
                    if (settings_.tray_user) platform::windows::allow_process_verification(*settings_.tray_user);
                    broker_ = std::make_unique<ConsentBroker>(settings_);
                    broker_->on_disconnect([this] { disconnect_active(); });
                } catch (const std::exception& error) {
                    // No tray: every prompt counts as rejected.
                    broker_.reset();
                    std::cerr << "LanPilot host: consent pipe unavailable, prompts count as rejected: "
                              << error.what() << '\n';
                }
            }
            auto registry_bytes = registry_snapshot();
            auto next_reload = std::chrono::steady_clock::now() + reload_delay(reload());
            if (broker_) consent_thread_ = std::jthread([this] { broker_->run(stop_.token()); });
            desktop_thread_ = std::jthread([this] { accept_desktop(); });
            pairing_thread_ = std::jthread([this] { accept_pairing_port(); });
            std::cerr << "LanPilot host session is listening on " << settings_.bind_ipv4 << ':' << desktop_port_
                      << " (pairing and status on port " << pairing_listener_->port() << ")\n";
            if (settings_.ready) settings_.ready(desktop_port_, pairing_listener_->port());
            while (!stop_.token().stop_requested()) {
                bool requested{};
                {
                    std::unique_lock lock(reload_signal_mutex_);
                    reload_signal_.wait_for(lock, 500ms, [this] {
                        return reload_requested_ || stop_.token().stop_requested();
                    });
                    requested = std::exchange(reload_requested_, false);
                }
                if (stop_.token().stop_requested()) break;
                // Hot reload: the registry file changed (a device paired,
                // removed or edited), or an hour passed (credential renewal),
                // or sooner after a failure (I2: 30 s, backing off to 5 min).
                auto bytes = registry_snapshot();
                if (requested || bytes != registry_bytes || std::chrono::steady_clock::now() >= next_reload) {
                    registry_bytes = std::move(bytes);
                    next_reload = std::chrono::steady_clock::now() + reload_delay(reload());
                }
            }
        } catch (...) {
            shutdown();
            throw;
        }
        shutdown();
        return 0;
    }

private:
    using Clock = std::chrono::steady_clock;
    // Connections in flight at once: the session, a refusal and a prompt.
    // Each holds one registration on the helper's stop token (at most 8).
    static constexpr std::size_t maximum_connections = 3;
    // How long a device waits for a session to end that makes room for it: a
    // second to interrupt a blocked write, and the linger.
    static constexpr std::chrono::seconds replaced_session_wait{5};
    // How long a device waits for another device's session to be over before
    // it reads busy.
    static constexpr std::chrono::seconds closing_session_wait{1};
    // The same for a pairing that is over.
    static constexpr std::chrono::seconds closing_pairing_wait{1};
    // "LPQ1" and the pairing scope: the only status request a controller sends.
    static constexpr std::size_t status_request_bytes = 164;

    // A pairing that is not a completed host pairing, or no longer matches
    // its trust entry or selector: never transient, so never served.
    struct PairingIntegrityError final : std::runtime_error {
        using std::runtime_error::runtime_error;
    };
    // One trusted device as served: what the listener presents for its
    // selector and what the status port answers for it.
    struct ServedPairing {
        host::TrustedDevice device;
        core::enrollment::Bytes status_request;
        core::enrollment::StatusSnapshot installed;
        platform::windows::SchannelDesktopServerOptions credentials;
    };
    struct ActiveSession {
        transport::PairingTag tag{};
        std::uint64_t number{};
        // The tray's Disconnect was pressed: should_end ends the session as
        // host_disconnect, so the Viewer reads it and does not reconnect.
        bool disconnect{};
        // Another connection takes its place: should_end ends the session,
        // as busy when it is the same device's and as idle when it is not.
        detail::EarlierSession when_another_connects{detail::EarlierSession::stays};
        Clock::time_point last_input{};
    };
    struct Connection {
        std::jthread thread;
        std::shared_ptr<std::atomic_bool> done;
    };

    [[nodiscard]] bool stopping() const { return stop_.token().stop_requested(); }

    // ---- stores ----

    [[nodiscard]] platform::windows::EnrollmentScope scope() const {
#if defined(LANPILOT_TEST_FIXTURES)
        if (settings_.fixture) return platform::windows::EnrollmentScope::user;
#endif
        return platform::windows::EnrollmentScope::machine;
    }
    [[nodiscard]] std::filesystem::path pairings_root() const {
        const auto path = settings_.data_root / L"pairings";
#if defined(LANPILOT_TEST_FIXTURES)
        if (settings_.fixture) {
            std::error_code created;
            std::filesystem::create_directory(path, created);
            if (created) throw std::runtime_error("fixture pairings directory unavailable");
            return path;
        }
#endif
        platform::windows::detail::ensure_protected_directory(path);
        return path;
    }
    [[nodiscard]] std::filesystem::path pairing_path(const transport::PairingTag& tag) const {
#if defined(LANPILOT_TEST_FIXTURES)
        if (settings_.fixture) return pairings_root() / transport::pairing_id(tag);
#endif
        return platform::windows::pairing_directory(tag);
    }
    [[nodiscard]] std::unique_ptr<core::enrollment::FileEnrollmentJournal> open_journal(
        const std::filesystem::path& directory) const {
#if defined(LANPILOT_TEST_FIXTURES)
        if (settings_.fixture)
            return platform::windows::enrollment_journal_fixture(directory,
                                                                 platform::windows::EnrollmentSlot::windows_host);
#endif
        return platform::windows::enrollment_journal_at(directory, platform::windows::EnrollmentScope::machine);
    }
    [[nodiscard]] std::filesystem::path registry_path() const { return settings_.data_root / L"trusted-devices.json"; }
    // What the reload poll compares: the registry file's last-write time
    // (100 ns units), size and creation time, read with GetFileAttributesExW
    // so no handle is ever held. A held handle, even one sharing delete,
    // makes the writer's MoveFileExW(REPLACE_EXISTING) fail. Every save is a
    // new file moved into place, so its creation time changes as well, even
    // when two saves land in one timestamp tick with the same size. Empty
    // when the file cannot be queried (no file, or unreadable).
    struct RegistryStamp {
        std::uint64_t written{};
        std::uint64_t created{};
        std::uint64_t size{};
        friend bool operator==(const RegistryStamp&, const RegistryStamp&) = default;
    };
    [[nodiscard]] std::optional<RegistryStamp> registry_snapshot() const {
        WIN32_FILE_ATTRIBUTE_DATA data{};
        if (!GetFileAttributesExW(registry_path().c_str(), GetFileExInfoStandard, &data)) return std::nullopt;
        const auto join = [](const DWORD high, const DWORD low) {
            return (static_cast<std::uint64_t>(high) << 32U) | low;
        };
        return RegistryStamp{join(data.ftLastWriteTime.dwHighDateTime, data.ftLastWriteTime.dwLowDateTime),
                             join(data.ftCreationTime.dwHighDateTime, data.ftCreationTime.dwLowDateTime),
                             join(data.nFileSizeHigh, data.nFileSizeLow)};
    }

    // ---- trusted devices ----

    // As stream_windows_lan_with_pairing's renew(), with this helper's stores.
    [[nodiscard]] ServedPairing renew(const host::TrustedDevice& device) const {
        namespace e = core::enrollment;
        namespace win = platform::windows;
        const auto directory = pairing_path(device.tag);
        // Opening a journal creates its directory; a missing one is an error.
        std::error_code missing;
        if (!std::filesystem::is_directory(directory, missing)) throw std::runtime_error("pairing directory missing");
        auto file = open_journal(directory);
        auto keys = win::enrollment_key_store(scope());
        auto identities = win::enrollment_identity_store(scope());
        auto verifier = win::enrollment_pairing_verifier();
        const auto record = e::DurablePairing::inspect(*file, *verifier);
        if (!record || record->staged.role != e::PairRole::host || record->receipts[4].empty() ||
            !record->receipts[5].empty())
            throw PairingIntegrityError("not a completed host pairing");
        if (transport::pairing_tag(record->staged.bundle.root) != device.tag)
            throw PairingIntegrityError("pairing does not match its trust entry");
        const auto time = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
        auto status = e::EnrollmentStatus::issue(*file, *keys, *identities, *verifier, time, true);
        const auto local = e::CredentialInstaller::install(*file, *keys, *identities, *verifier, time);
        ServedPairing served{device, e::status_request(*record), {}, {}};
        auto& credentials = served.credentials;
        if (local.native_reference.size() != credentials.server_certificate_sha1.size())
            throw std::runtime_error("host identity is unavailable");
        for (std::size_t i = 0; i < local.native_reference.size(); ++i)
            credentials.server_certificate_sha1[i] = std::to_integer<std::uint8_t>(local.native_reference[i]);
        const auto hash = core::sha256(status.bundle.client);
        for (std::size_t i = 0; i < hash.size(); ++i)
            credentials.paired_client_sha256[i] = std::to_integer<std::uint8_t>(hash[i]);
        credentials.root_der = status.bundle.root;
        credentials.crl_der = status.bundle.crl;
        credentials.certificate_in_machine_store = scope() == win::EnrollmentScope::machine;
        // The listener selects by the tag of the root it presents.
        if (transport::pairing_tag(credentials.root_der) != device.tag)
            throw PairingIntegrityError("renewed pairing root no longer matches its selector");
        served.installed = std::move(status);
        return served;
    }

    // Loads the registry and renews every device's credentials. A registry
    // that cannot be read serves no device (logged once per failure). A
    // device whose renewal fails for a transient reason (a store or file
    // briefly unavailable) keeps what it was served with, or is left out if
    // it never was. One whose pairing fails an integrity check
    // (PairingIntegrityError) is not served at all. The others are served
    // either way. True when something failed (the registry, or a pairing's
    // renewal), so the next reload comes sooner (reload_delay).
    bool reload() {
        std::lock_guard serial(reload_mutex_);
        std::vector<host::TrustedDevice> devices;
        std::string failure;
        // Read twice, 250 ms apart, before serving none (m5): a save in
        // progress or a briefly locked file is not an empty trust list.
        // As granted: no device gets sound while 分享系統聲音 is off.
        for (int attempt = 0; attempt < 2; ++attempt) {
            try {
                devices = host::TrustRegistry::load(registry_path()).granted_devices();
                failure.clear();
                break;
            } catch (const std::exception& error) {
                failure = error.what();
                if (attempt == 0) std::this_thread::sleep_for(std::chrono::milliseconds{250});
            }
        }
        if (failure != registry_failure_) {
            if (!failure.empty())
                std::cerr << "LanPilot host: trusted devices unreadable, serving none: " << failure << '\n';
            else
                std::cerr << "LanPilot host: trusted devices readable again\n";
            registry_failure_ = failure;
        }
        std::vector<ServedPairing> previous;
        {
            std::lock_guard lock(state_mutex_);
            previous = served_;
        }
        std::vector<ServedPairing> served;
        std::vector<platform::windows::SchannelDesktopServerOptions> credentials;
        std::map<transport::PairingTag, std::string> failures;
        for (const auto& device : devices) {
            try {
                served.push_back(renew(device));
                credentials.push_back(served.back().credentials);
            } catch (const std::exception& error) {
                // Logged when the failure first appears or changes, not on
                // every reload.
                const std::string reason = error.what();
                if (const auto logged = renewal_failures_.find(device.tag);
                    logged == renewal_failures_.end() || logged->second != reason)
                    std::cerr << "LanPilot host: pairing " << transport::pairing_id(device.tag)
                              << " not renewed: " << reason << '\n';
                failures.emplace(device.tag, reason);
                // Fail closed: a pairing that is not complete or no longer
                // matches its trust entry or selector is not served, also
                // not with the credentials it had.
                if (dynamic_cast<const PairingIntegrityError*>(&error)) continue;
                // Still trusted: a transient renewal failure (a store or file briefly
                // unavailable) keeps the credentials it was served with, so a
                // running session is not ended as revoked. Only removal from
                // the registry revokes a device.
                const auto kept = std::ranges::find(previous, device.tag,
                                                    [](const ServedPairing& entry) { return entry.device.tag; });
                if (kept == previous.end()) continue;
                served.push_back(*kept);
                served.back().device = device;  // the registry's current name and grants
                credentials.push_back(served.back().credentials);
            }
        }
        // I2: a device's first failure in a run is reported to the service
        // (a warning naming the device; never the error text).
        for (const auto& entry : failures) {
            if (renewal_failures_.contains(entry.first)) continue;
            try {
                policy_->renewal_failed(entry.first);
            } catch (const std::exception&) {
                // Logged above; the retry does not depend on the warning.
            }
        }
        const bool failed = !failures.empty() || !failure.empty();
        renewal_failures_ = std::move(failures);
        // A key Windows will not serve with (one an earlier version made in
        // the TPM) lets nobody connect, and no retry changes that. Served all
        // the same: the other computer then learns that this one is there and
        // that the two have to pair again.
        std::map<transport::PairingTag, std::string> unusable;
        for (const auto& pairing : served) {
            const auto tag = pairing.device.tag;
            try {
                platform::windows::check_desktop_server_credentials(pairing.credentials);
            } catch (const std::exception& error) {
                if (const auto logged = unusable_.find(tag); logged == unusable_.end() || logged->second != error.what())
                    std::cerr << "LanPilot host: pairing " << transport::pairing_id(tag)
                              << " cannot be connected with, remove the device and pair it again: " << error.what()
                              << '\n';
                unusable.emplace(tag, error.what());
            }
        }
        unusable_ = std::move(unusable);
        try {
            listener_->update_credentials(std::move(credentials));
        } catch (const std::exception& error) {
            std::cerr << "LanPilot host: credentials refused, serving none: " << error.what() << '\n';
            served.clear();
            listener_->update_credentials(std::vector<platform::windows::SchannelDesktopServerOptions>{});
        }
        const auto count = served.size();
        {
            std::lock_guard lock(state_mutex_);
            served_ = std::move(served);
        }
        if (settings_.reloaded) settings_.reloaded(count);
        return failed;
    }

    // The wait before the next reload: an hour, or after a failure 30 s,
    // doubling to 5 min while it keeps failing.
    [[nodiscard]] std::chrono::seconds reload_delay(const bool failed) noexcept {
        if (!failed) {
            renewal_backoff_.reset();
            return std::chrono::hours{1};
        }
        return renewal_backoff_.next();
    }

    void request_reload() {
        {
            std::lock_guard lock(reload_signal_mutex_);
            reload_requested_ = true;
        }
        reload_signal_.notify_all();
    }

    [[nodiscard]] std::optional<host::TrustedDevice> served_device(const transport::PairingTag& tag) {
        std::lock_guard lock(state_mutex_);
        const auto found = std::ranges::find(served_, tag, [](const ServedPairing& entry) { return entry.device.tag; });
        if (found == served_.end()) return std::nullopt;
        return found->device;
    }

    // Final review m5: a device that is no longer served is revoked only
    // when the registry, read now, no longer lists it. A registry that
    // cannot be read (twice, 250 ms apart: a save in progress, a file
    // briefly locked) confirms nothing, and neither does a device still
    // listed but not served (its pairing failed a check): the caller then
    // ends the session as an unexpected drop, never as revoked.
    [[nodiscard]] bool device_confirmed_absent(const transport::PairingTag& tag) const noexcept {
        for (int attempt = 0; attempt < 2; ++attempt) {
            try {
                return !host::TrustRegistry::load(registry_path()).find_by_tag(tag);
            } catch (const std::exception&) {
                if (attempt == 0) std::this_thread::sleep_for(std::chrono::milliseconds{250});
            }
        }
        return false;
    }

    // A served device that is gone: revoked when confirmed absent, else an
    // unexpected drop (thrown, so no session_end is sent and the device
    // keeps its grace).
    [[nodiscard]] host::EndReason revoked_or_drop(const transport::PairingTag& tag) const {
        if (device_confirmed_absent(tag)) return host::EndReason::revoked;
        throw std::runtime_error("trusted devices unconfirmed: session dropped");
    }

    // A prompt can be answered: a tray is connected and the input desktop
    // is Default. On the lock screen (or another secure desktop) the tray's
    // prompt would not be seen, so it counts as no tray: a device that is
    // not always-accept is rejected at once, with no cooldown (m10).
    [[nodiscard]] bool tray_available() {
        if (!broker_ || !broker_->available()) return false;
        try {
            return settings_.input_desktop_is_default ? settings_.input_desktop_is_default()
                                                      : platform::windows::input_desktop_is_default();
        } catch (const std::exception&) {
            return false;
        }
    }

    // ---- desktop sessions ----

    void accept_desktop() noexcept {
        using Interrupted = transport::TlsTransportInterrupted;
        try {
            core::CancellationSource accept_stop;
            core::CancellationCallback link(stop_.token(), [&]() noexcept { accept_stop.request_stop(); });
            while (!stopping()) {
                try {
                    // A slow or silent peer holds only this thread (up to the
                    // 5 s selector window), never a running session.
                    if (auto channel = listener_->accept(std::chrono::seconds{1}, accept_stop.token()))
                        router_.route(std::move(channel));
                } catch (const Interrupted& error) {
                    if (stopping()) break;
                    if (error.reason() != Interrupted::Reason::timeout && error.reason() != Interrupted::Reason::closed)
                        std::cerr << "LanPilot host: desktop connection refused: " << error.what() << '\n';
                } catch (const std::exception& error) {
                    if (stopping()) break;
                    // A failed handshake closes only that connection.
                    std::cerr << "LanPilot host: desktop connection refused: " << error.what() << '\n';
                    std::this_thread::sleep_for(std::chrono::milliseconds{100});
                }
            }
        } catch (const std::exception& error) {
            std::cerr << "LanPilot host: desktop listener stopped: " << error.what() << '\n';
        }
    }

    [[nodiscard]] bool start_connection(ChannelRouter::Channel&& channel) noexcept {
        try {
            std::lock_guard lock(connections_mutex_);
            reap_connections();
            if (closing_ || stopping()) return false;
            if (connections_.size() >= maximum_connections) {
                std::cerr << "LanPilot host: desktop connection refused: " << connections_.size() << " are open\n";
                return false;
            }
            auto done = std::make_shared<std::atomic_bool>();
            connections_.push_back({std::jthread([this, done, first = std::move(channel)]() mutable {
                serve_connection(std::move(first));
                done->store(true);
            }), done});
            return true;
        } catch (const std::exception&) {
            return false;
        }
    }

    // Joins finished connection threads. Called with connections_mutex_.
    void reap_connections() {
        for (auto entry = connections_.begin(); entry != connections_.end();) {
            if (entry->done->load()) {
                entry->thread.join();
                entry = connections_.erase(entry);
            } else {
                ++entry;
            }
        }
    }

    void serve_connection(ChannelRouter::Channel first) noexcept {
        using Interrupted = transport::TlsTransportInterrupted;
        const auto tag = first->pairing_tag();
        try {
            RoutedChannelSource channels(router_, tag, std::move(first));
            core::CancellationSource session_stop;
            core::CancellationCallback link(stop_.token(), [&]() noexcept { session_stop.request_stop(); });
            std::optional<host::TrustedDevice> admitted;
            host::EndReason reason{};
            try {
                reason = serve_windows_lan_connection(
                    channels,
                    [&](const transport::PairingTag& selected, const bool returning) {
                        return admit(selected, returning, session_stop, admitted);
                    },
                    session_stop.token(), std::chrono::seconds{1},
                    [this] {
                        note_input();
                        policy_->on_activity();
                    },
                    [this, tag]() -> std::optional<host::EndReason> {
                        // The person at this computer pressed Disconnect.
                        if (disconnect_requested()) return host::EndReason::host_disconnect;
                        if (const auto reason = making_room()) return reason;
                        // Removed from the trust list while connected; a
                        // registry that cannot be read is not a removal.
                        if (!served_device(tag)) return revoked_or_drop(tag);
                        if (policy_->expired()) return host::EndReason::idle;
                        return std::nullopt;
                    },
                    {}, &encoder_threads_);
            } catch (...) {
                if (admitted) finish_session(*admitted, std::nullopt);
                throw;
            }
            if (admitted) finish_session(*admitted, reason);
            std::cerr << "LanPilot host: connection from pairing " << transport::pairing_id(tag) << " ended ("
                      << static_cast<unsigned>(reason) << ")\n";
        } catch (const Interrupted& error) {
            if (error.reason() != Interrupted::Reason::timeout && error.reason() != Interrupted::Reason::closed &&
                error.reason() != Interrupted::Reason::cancelled)
                std::cerr << "LanPilot host: desktop connection ended: " << error.what() << '\n';
            else
                platform::windows::debug_log("desktop connection from pairing " + transport::pairing_id(tag) +
                                             " dropped: " + error.what());
        } catch (const std::exception& error) {
            std::cerr << "LanPilot host: desktop connection ended: " << error.what() << '\n';
        } catch (...) {
            std::cerr << "LanPilot host: desktop connection ended\n";
        }
    }

    [[nodiscard]] static std::string_view admission_text(const host::Admission admission) noexcept {
        switch (admission) {
            case host::Admission::admit: return "admitted";
            case host::Admission::ask: return "asking the user";
            case host::Admission::reject_busy: return "refused, another session is active";
            case host::Admission::reject_cooldown: return "refused, just declined or disconnected here";
            case host::Admission::reject_no_tray: return "refused, nobody can answer";
        }
        return "refused";
    }

    // The policy decision for one connection, after TLS, the selector lookup
    // and the channel hellos, before any session data. May wait up to 30 s
    // on the tray.
    [[nodiscard]] WindowsLanAdmission admit(const transport::PairingTag& tag, const bool returning,
                                            core::CancellationSource& session_stop,
                                            std::optional<host::TrustedDevice>& admitted) {
        auto device = served_device(tag);
        if (!device) return revoked_or_drop(tag);
        // Ruling 3, the other way round: while a pairing is in progress no
        // session starts, on any path (always-accept and grace included), so
        // a controller's input can never reach the pairing comparison.
        wait_for_closing_pairing();
        if (pairing_running_) return host::EndReason::busy;
        wait_for_earlier_session(*device, returning, session_stop.token());
        const bool tray = tray_available();
        auto admission = policy_->decide(*device, tray);
        platform::windows::debug_log("admission for " + device->name + (returning ? ", back by itself: " : ": ") +
                                     std::string(admission_text(admission)) + (tray ? "" : ", no tray to ask on"));
        bool remember_always = false;
        if (admission == host::Admission::ask) {
            const auto answer = broker_
                ? broker_->ask({.id = 0, .device_name = device->name, .wants_input = device->allow_input,
                                .pairing = false, .comparison = {}},
                               session_stop.token())
                : ConsentAnswer::no_tray;
            if (answer == ConsentAnswer::cancelled)
                throw transport::TlsTransportInterrupted(transport::TlsTransportInterrupted::Reason::cancelled,
                                                         "host session stopping");
            // Another prompt is open, or another device's session started
            // while this one was open: not this user's answer, so no cooldown.
            if (answer == ConsentAnswer::busy) return host::EndReason::busy;
            // The tray went away before the prompt was sent: no tray (logged,
            // no cooldown).
            if (answer == ConsentAnswer::no_tray) {
                policy_->on_consent(tag, host::ConsentOutcome::no_tray);
                return host::EndReason::rejected;
            }
            const bool accepted = answer == ConsentAnswer::accept || answer == ConsentAnswer::accept_always;
            policy_->on_consent(tag, consent_outcome(answer));
            if (!accepted) {
                std::cerr << "LanPilot host: " << device->name << " was not admitted\n";
                return host::EndReason::rejected;
            }
            // Removed while the prompt was open.
            device = served_device(tag);
            if (!device) return revoked_or_drop(tag);
            // Saved only once the session has started (below).
            remember_always = answer == ConsentAnswer::accept_always;
            admission = host::Admission::admit;
        }
        if (admission == host::Admission::reject_busy) return host::EndReason::busy;
        if (admission != host::Admission::admit) return host::EndReason::rejected;
        {
            // With start_pairing: either the pairing sees this session, or
            // this session sees the pairing (it may have begun during a
            // prompt above).
            std::lock_guard exclusive(exclusive_mutex_);
            if (pairing_running_) return host::EndReason::busy;
            try {
                policy_->on_session_start(tag);
            } catch (const std::logic_error&) {
                return host::EndReason::busy;  // another device started meanwhile
            } catch (const std::runtime_error&) {
                // The service refused the start: the device was removed
                // (during the prompt, before this helper's next reload) ends
                // as revoked; anything else is no session, with no reason.
                if (device_confirmed_absent(tag)) return host::EndReason::revoked;
                throw;
            }
            admitted = *device;
            std::lock_guard lock(state_mutex_);
            const auto before = last_inputs_.find(tag);
            active_ = ActiveSession{.tag = tag, .number = ++sessions_started_,
                                    .last_input = detail::last_used_at_start(
                                        returning,
                                        before != last_inputs_.end() ? std::optional(before->second) : std::nullopt,
                                        Clock::now(), settings_.unattended_after)};
        }
        // Another device's prompt still open answers nothing now.
        if (broker_) broker_->cancel_prompts();
        // Only an admitted session saves the prompt's Always accept: a start
        // refused (busy, or the device removed meanwhile) saves nothing.
        if (remember_always) remember_always_accept(tag);
        if (broker_) broker_->notice({.device_name = device->name, .started = true});
        std::cerr << "LanPilot host: session started for " << device->name << '\n';
        SessionGrants grants{.input = device->allow_input, .audio = device->allow_audio,
                             .clipboard = device->allow_input && device->allow_clipboard,
                             .follow_input_desktop = !settings_.fixture, .secure_attention = {}};
        if (device->allow_input) {
            grants.secure_attention = [this] {
                try {
                    return policy_->secure_attention();
                } catch (const std::exception& error) {
                    // Refused: not sent. A lost service also stops this helper.
                    std::cerr << "LanPilot host: Ctrl+Alt+Del not sent: " << error.what() << '\n';
                    return false;
                }
            };
        }
        return grants;
    }

    void remember_always_accept(const transport::PairingTag& tag) {
        try {
            // Not the served copy, which may be a reload behind: a device
            // removed or edited meanwhile must stay removed or edited.
            if (!policy_->remember_always_accept(tag))
                std::cerr << "LanPilot host: always-accept not saved: device no longer trusted\n";
        } catch (const std::exception& error) {
            // The user admitted this session; only the setting is lost.
            std::cerr << "LanPilot host: always-accept not saved: " << error.what() << '\n';
        }
    }

    // An admitted session is over; no reason: it threw.
    void finish_session(const host::TrustedDevice& device, const std::optional<host::EndReason> reason) {
        // The policy learns it before active_ is cleared: a connection of the
        // same device that waits for that asks the policy next. A throw after
        // the tray's Disconnect (an ACK timeout, a transport error before
        // should_end was polled) still ends the session for good. Stopping
        // the helper (logoff, restart) is not the user's Disconnect (which
        // ends the session through should_end, with session_end sent): the
        // device keeps its grace.
        struct End {
            HostSession& host;
            const host::TrustedDevice& device;
            ~End() { host.end_active(device); }
        } end{*this, device};
        detail::record_session_end(*policy_, reason, disconnect_requested(), stopping());
    }

    void end_active(const host::TrustedDevice& device) noexcept {
        {
            std::lock_guard lock(state_mutex_);
            if (active_) {
                try {
                    last_inputs_.insert_or_assign(active_->tag, active_->last_input);
                } catch (...) {
                    // Then nobody knows (last_used_at_start).
                }
            }
            active_.reset();
        }
        session_over_.notify_all();
        if (broker_) broker_->notice({.device_name = device.name, .started = false});
    }

    // The device whose session is still held here connects again: its Viewer
    // gave the old connection up (it slept, its network changed) before this
    // side noticed. The old session ends and the new one is decided after
    // it; the device keeps its grace, so nobody is asked. An old Viewer that
    // still lives (a second window) reads busy, which it does not follow with
    // a reconnect. One that does not end in time leaves the new one busy.
    //
    // Another device's session ends only when it is unattended and this
    // device may come in unasked, somebody being there (earlier_session).
    // Otherwise it is left alone, but it may be over already and only be
    // closing its devices here (some 300 ms): the policy says busy only when
    // it is still there after a moment.
    void wait_for_earlier_session(const host::TrustedDevice& device, const bool returning,
                                  const core::CancellationToken stop) {
        using detail::EarlierSession;
        std::unique_lock lock(state_mutex_);
        if (!active_) return;
        const auto number = active_->number;
        const auto becomes = detail::earlier_session(active_->tag, Clock::now() - active_->last_input, device,
                                                     returning, settings_.unattended_after);
        if (becomes != EarlierSession::stays) {
            active_->when_another_connects = becomes;
            platform::windows::debug_log(
                device.name + (becomes == EarlierSession::replaced
                                   ? " connected again: its session here ends first"
                                   : " connected: the session here has had no input for a while and ends first"));
        }
        const auto until =
            Clock::now() + (becomes == EarlierSession::stays ? closing_session_wait : replaced_session_wait);
        while (active_ && active_->number == number && !stop.stop_requested() && Clock::now() < until)
            session_over_.wait_for(lock, std::chrono::milliseconds{100});
    }

    [[nodiscard]] std::optional<host::EndReason> making_room() {
        using detail::EarlierSession;
        std::lock_guard lock(state_mutex_);
        if (!active_ || active_->when_another_connects == EarlierSession::stays) return std::nullopt;
        return active_->when_another_connects == EarlierSession::replaced ? host::EndReason::busy
                                                                          : host::EndReason::idle;
    }

    // Input reached the session here: somebody uses it.
    void note_input() {
        std::lock_guard lock(state_mutex_);
        if (active_) active_->last_input = Clock::now();
    }

    [[nodiscard]] bool session_active() {
        std::lock_guard lock(state_mutex_);
        return active_.has_value();
    }

    // The tray's Disconnect: the session ends at the next should_end poll
    // as host_disconnect, so the Viewer reads session_end and does not
    // reconnect, and the device cools down 10 s (SessionPolicy). A helper
    // that stops sends nothing, so its Viewer reconnects.
    void disconnect_active() {
        std::lock_guard lock(state_mutex_);
        if (active_) active_->disconnect = true;
    }

    [[nodiscard]] bool disconnect_requested() {
        std::lock_guard lock(state_mutex_);
        return active_ && active_->disconnect;
    }

    // ---- pairing and status (45444) ----

    // The 45444 accept loop never reads: each admitted connection's request
    // head (and a status request's body) is read on its own thread, so a
    // silent peer holds only its slot, never the loop or another request.
    // The gate drops, at once and unlogged, connections over 8 in flight,
    // over 4 in flight from one source, or over 10 per 10 s from one source.
    void accept_pairing_port() noexcept {
        while (!stopping()) {
            std::optional<PairingPeer> peer;
            try {
                peer = pairing_listener_->accept(std::chrono::milliseconds{250});
            } catch (const std::exception& error) {
                std::cerr << "LanPilot host: pairing listener: " << error.what() << '\n';
                std::this_thread::sleep_for(std::chrono::seconds{1});
                continue;
            }
            reap_pairing_requests();
            if (!peer) continue;
            auto ticket = pairing_gate_.admit(peer->source, Clock::now());
            if (!ticket) {
                peer->channel->reset();
                continue;
            }
            try {
                auto done = std::make_shared<std::atomic_bool>();
                pairing_requests_.push_back({std::jthread([this, done, peer = std::move(*peer),
                                                           ticket = std::move(*ticket)]() mutable {
                    serve_pairing_request(std::move(peer), std::move(ticket));
                    done->store(true);
                }), done});
            } catch (const std::exception&) {
                // No thread: that connection is closed with its channel.
            }
        }
        for (auto& request : pairing_requests_)
            if (request.thread.joinable()) request.thread.join();
        pairing_requests_.clear();
        std::lock_guard lock(pairing_worker_mutex_);
        if (pairing_worker_.joinable()) pairing_worker_.join();
    }

    // Joins finished request threads (the accept thread's own list).
    void reap_pairing_requests() {
        for (auto entry = pairing_requests_.begin(); entry != pairing_requests_.end();) {
            if (entry->done->load()) {
                entry->thread.join();
                entry = pairing_requests_.erase(entry);
            } else {
                ++entry;
            }
        }
    }

    // How long a 45444 connection may take to say what it wants. A Viewer
    // makes its key between connecting and its first bytes, which a busy
    // computer or a slow disk can hold up for seconds. Waiting costs little:
    // when the gate is full, a newcomer takes the oldest one's place.
    static constexpr std::chrono::seconds pairing_head_timeout{15};

    // One 45444 connection: its 4-byte head, then a pairing or a status
    // request. The gate slot is held only until the head is read
    // (and a status request answered); a pairing then runs on its own. A
    // connection the gate evicted (a newcomer needed its slot) is reset.
    void serve_pairing_request(PairingPeer peer, core::AcceptGate::Ticket ticket) noexcept {
        const auto abandon = [&] { return stopping() || ticket.evicted(); };
        try {
            std::vector<std::byte> head(4);
            const auto deadline = Clock::now() + pairing_head_timeout;
            if (!read_exactly(*peer.channel, head, deadline, abandon)) {
                if (ticket.evicted())
                    peer.channel->reset();
                else if (Clock::now() >= deadline)
                    std::cerr << "LanPilot host: " << ipv4_text(peer.source)
                              << " connected to pair or to ask for its status, but said nothing for "
                              << pairing_head_timeout.count() << " s\n";
                return;
            }
            if (std::memcmp(head.data(), "LPP1", 4) == 0) {
                ticket.release();
                start_pairing(std::move(peer), std::move(head));
            } else {
                serve_status(*peer.channel, std::move(head), abandon);
            }
        } catch (const std::exception& error) {
            // That connection only; it is closed with its channel.
            std::cerr << "LanPilot host: pairing port request refused: " << error.what() << '\n';
        }
    }

    // Answers a status request only for the pairing it matches. Any other
    // request is closed without a byte, the same for every mismatch.
    void serve_status(core::enrollment::EnrollmentChannel& channel, std::vector<std::byte> request,
                      const std::function<bool()>& abandon) {
        if (std::memcmp(request.data(), "LPQ1", 4) != 0) return;
        request.resize(status_request_bytes);
        if (!read_exactly(channel, std::span(request).subspan(4), Clock::now() + std::chrono::seconds{3}, abandon))
            return;
        core::enrollment::Bytes wire;
        core::enrollment::Time expires{};
        {
            std::lock_guard lock(state_mutex_);
            const auto found = std::ranges::find(served_, request, &ServedPairing::status_request);
            if (found == served_.end()) return;
            wire = found->installed.wire;
            expires = found->installed.expires;
        }
        const std::atomic_bool cancelled{};
        ReplayChannel replay(channel, request);
        core::enrollment::serve_status(replay, request, [&] {
            if (std::chrono::system_clock::now() >= expires) throw std::runtime_error("host status expired");
            return wire;
        }, cancelled);
    }

    // A pairing that is over may still be putting its files and keys away
    // when its controller already connects, or pairs again.
    void wait_for_closing_pairing() const {
        for (const auto until = Clock::now() + closing_pairing_wait;
             pairing_running_ && Clock::now() < until && !stopping();)
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }

    // Refused without a word to the controller, so the log says why.
    void start_pairing(PairingPeer peer, std::vector<std::byte> head) {
        const auto refused = [source = peer.source](const char* why) {
            std::cerr << "LanPilot host: pairing from " << ipv4_text(source) << " refused: " << why << '\n';
        };
        wait_for_closing_pairing();
        std::lock_guard lock(pairing_worker_mutex_);
        // A remote controller could click this prompt through its own
        // session's input: no pairing while a session runs (no cooldown).
        // Held until pairing_running_ is set, so no session starts between.
        std::lock_guard exclusive(exclusive_mutex_);
        if (session_active()) return refused("a session is running");
        if (pairing_running_) return refused("another pairing is running");
        if (pairing_worker_.joinable()) pairing_worker_.join();
        auto slot = PairingSlot::begin(*policy_, peer.source);
        // One at a time, or this source is cooling down.
        if (!slot) return refused("its last one was declined or not answered a moment ago");
        // No tray, or the screen is locked: refused, no cooldown.
        if (!tray_available())
            return refused("nobody can be asked: LanPilot is not open for the signed-in user, or the screen is locked");
        pairing_running_ = true;
        try {
            pairing_worker_ = std::jthread([this, peer = std::move(peer), head = std::move(head),
                                            slot = std::move(*slot)]() mutable {
                {
                    // The gate slot ends here, before the next pairing may begin.
                    auto owned = std::move(slot);
                    pair(peer, std::move(head), owned);
                }
                pairing_running_ = false;
            });
        } catch (const std::exception&) {
            pairing_running_ = false;
            throw;
        }
    }

    // One pairing with the controller at `peer`, shown only through the tray.
    // The host side completes only when the user accepts the comparison.
    void pair(PairingPeer& peer, std::vector<std::byte> head, PairingSlot& slot) noexcept {
        namespace e = core::enrollment;
        namespace win = platform::windows;
        std::atomic_bool cancelled{};
        core::CancellationCallback link(stop_.token(), [&]() noexcept { cancelled = true; });
        core::CancellationSource prompt_stop;
        const auto source = ipv4_text(peer.source);
        std::mutex decision_mutex;
        std::shared_ptr<core::PairingConsent> shown;
        std::optional<ConsentAnswer> decided;
        std::shared_ptr<core::PairingConsent> seen;  // the comparison shown, to tell its expiry
        // Set once the exchange with the controller is complete: what fails
        // after it (the completion check, the move into place, the trust
        // entry) fails on this host, after the user accepted.
        bool enrolled{};
        // Declared last: joined before anything it refers to goes away.
        std::jthread prompt;
        try {
            const auto staging = pairings_root() / L"pending";
            auto keys = win::enrollment_key_store(scope());
            auto identities = win::enrollment_identity_store(scope());
            auto verifier = win::enrollment_pairing_verifier();
            {
                auto file = open_journal(staging);
                // A pairing that completed but was not moved into place.
                if (completed_pairing(*file, *verifier)) {
                    file.reset();
                    promote(staging, {});
                }
            }
            auto file = open_journal(staging);
            // An unfinished earlier attempt signs its abort and frees its keys.
            e::prepare_enrollment_retry(*file, *keys, *identities, *verifier, e::PairRole::host);
            // The tray answers on its own thread, but the answer is applied on
            // the enrollment thread, at its next read: the consent model
            // fails closed when the times it is given go backwards, and the
            // enrollment thread holds its own timestamps across signature
            // checks.
            const auto apply_decision = [&] {
                std::shared_ptr<core::PairingConsent> model;
                ConsentAnswer answer{};
                {
                    std::lock_guard lock(decision_mutex);
                    if (!shown || !decided) return;
                    model = std::exchange(shown, nullptr);
                    answer = *decided;
                }
                const auto now = core::PairingConsent::Clock::now();
                if (answer == ConsentAnswer::accept || answer == ConsentAnswer::accept_always)
                    static_cast<void>(model->local_decision(model->binding(), true, now));
                else if (answer == ConsentAnswer::reject || answer == ConsentAnswer::timeout)
                    static_cast<void>(model->local_decision(model->binding(), false, now));
                else
                    model->cancel(now);
            };
            ReplayChannel channel(*peer.channel, std::move(head), apply_decision);
            e::EnrollmentSetupCallbacks callbacks;
            callbacks.random = platform::enrollment::secure_random;
            callbacks.show_comparison = [&](std::shared_ptr<core::PairingConsent> model) {
                // Must return at once.
                if (prompt.joinable()) {
                    model->cancel(core::PairingConsent::Clock::now());
                    return;
                }
                const auto binding = model->binding();
                {
                    std::lock_guard lock(decision_mutex);
                    seen = model;
                    shown = std::move(model);
                }
                prompt = std::jthread([&, binding, stop = prompt_stop.token()] {
                    auto answer = ConsentAnswer::dropped;
                    try {
                        answer = broker_->ask({.id = 0, .device_name = source, .wants_input = false, .pairing = true,
                                               .comparison = host::format_pairing_comparison(binding)},
                                              stop);
                    } catch (const std::exception&) {
                        answer = ConsentAnswer::dropped;  // not the user's reject
                    }
                    std::lock_guard lock(decision_mutex);
                    decided = answer;
                });
            };
            static_cast<void>(e::enroll_host(channel, *file, *keys, *identities, *verifier,
                                             {peer.local, desktop_port_}, callbacks, cancelled));
            enrolled = true;
            prompt_stop.request_stop();
            if (prompt.joinable()) prompt.join();
            if (!completed_pairing(*file, *verifier)) throw std::runtime_error("pairing did not complete");
            file.reset();
            const auto tag = promote(staging, peer.source);
            std::cerr << "LanPilot host: paired " << source << " as " << transport::pairing_id(tag) << '\n';
        } catch (const std::exception& error) {
            prompt_stop.request_stop();
            if (prompt.joinable()) prompt.join();
            // Once the comparison was put to the user, an attempt that ends
            // without a pairing counts like a reject and the source cools
            // down: the user's Decline, the timeout, and also a controller
            // that left or failed while the prompt was up. It does not when
            // no person saw a prompt: no comparison yet, the tray was busy,
            // there was no tray (or it went away), or this helper is stopping;
            // nor when the controller was done and this host then failed
            // (the user accepted, so nothing was rejected).
            bool rejected = seen != nullptr && !stopping();
            {
                std::lock_guard lock(decision_mutex);
                if (enrolled && decided &&
                    (*decided == ConsentAnswer::accept || *decided == ConsentAnswer::accept_always))
                    rejected = false;
                if (decided && (*decided == ConsentAnswer::busy || *decided == ConsentAnswer::no_tray ||
                                *decided == ConsentAnswer::dropped))
                    rejected = false;
            }
            if (rejected) slot.reject();
            std::cerr << "LanPilot host: pairing from " << source << " did not complete: " << error.what() << '\n';
        }
    }

    [[nodiscard]] static bool completed_pairing(core::enrollment::FileEnrollmentJournal& file,
                                                const core::enrollment::PairProofVerifier& verifier) {
        const auto record = core::enrollment::DurablePairing::inspect(file, verifier);
        return record && record->staged.role == core::enrollment::PairRole::host && !record->receipts[4].empty() &&
               record->receipts[5].empty();
    }

    // Moves a completed pairing from `staging` to its pairing directory and
    // trusts it. `source` names it; without one it gets the fallback name.
    transport::PairingTag promote(const std::filesystem::path& staging,
                                  const std::optional<std::array<std::byte, 4>>& source) {
        transport::PairingTag tag{};
        {
            auto file = open_journal(staging);
            const auto verifier = platform::windows::enrollment_pairing_verifier();
            const auto record = core::enrollment::DurablePairing::inspect(*file, *verifier);
            if (!record) throw std::runtime_error("pairing record unavailable");
            tag = transport::pairing_tag(record->staged.bundle.root);
        }
        // Error codes, not filesystem_error: its text would name the path.
        std::error_code moved;
        std::filesystem::rename(staging, pairing_path(tag), moved);
        if (moved) throw std::runtime_error("pairing could not be moved into place");
        host::TrustedDevice device{
            .tag = tag,
            .name = source ? paired_device_name(*source, tag) : "Device " + transport::pairing_id(tag).substr(0, 4),
            .always_accept = false,
            .allow_input = true,
            // Sound and copied text come with control unless turned off for it.
            .allow_audio = true,
            .paired_at = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now()),
        };
        policy_->upsert_device(std::move(device));
        request_reload();
        return tag;
    }

    // ---- shutdown ----

    void shutdown() noexcept {
        stop_.request_stop();
        for (auto* thread : {&desktop_thread_, &pairing_thread_, &consent_thread_})
            if (thread->joinable()) thread->join();
        std::list<Connection> connections;
        {
            std::lock_guard lock(connections_mutex_);
            closing_ = true;
            connections = std::move(connections_);
        }
        for (auto& connection : connections)
            if (connection.thread.joinable()) connection.thread.join();
        std::lock_guard lock(pairing_worker_mutex_);
        if (pairing_worker_.joinable()) pairing_worker_.join();
    }

    HostSessionSettings settings_;
    std::unique_ptr<HostPolicyChannel> policy_;
    core::CancellationSource stop_;
    std::unique_ptr<platform::windows::SchannelDesktopListener> listener_;
    std::unique_ptr<PairingPortListener> pairing_listener_;
    std::unique_ptr<ConsentBroker> broker_;
    std::uint16_t desktop_port_{};
    ChannelRouter router_;

    std::mutex reload_mutex_;
    std::string registry_failure_;
    std::map<transport::PairingTag, std::string> renewal_failures_;  // under reload_mutex_
    std::map<transport::PairingTag, std::string> unusable_;          // under reload_mutex_
    host::RenewalBackoff renewal_backoff_;  // the run loop's only
    std::mutex reload_signal_mutex_;
    std::condition_variable reload_signal_;
    bool reload_requested_{};

    std::mutex state_mutex_;
    std::vector<ServedPairing> served_;
    std::optional<ActiveSession> active_;
    std::uint64_t sessions_started_{};
    // When each device's last session was used, for a window that comes back
    // by itself.
    std::map<transport::PairingTag, Clock::time_point> last_inputs_;
    std::condition_variable session_over_;  // active_ was cleared

    // A session starts, or a pairing begins, never both (ruling 3).
    std::mutex exclusive_mutex_;

    EncoderThreads encoder_threads_;  // for every connection, one after another
    std::mutex connections_mutex_;
    std::list<Connection> connections_;
    bool closing_{};

    std::mutex pairing_worker_mutex_;
    // The 45444 pre-read stage (accept_pairing_port): its gate, and the
    // request threads only the accept thread touches.
    core::AcceptGate pairing_gate_;
    std::list<Connection> pairing_requests_;
    std::atomic_bool pairing_running_{};
    std::jthread pairing_worker_;
    std::jthread desktop_thread_;
    std::jthread pairing_thread_;
    std::jthread consent_thread_;
};

}  // namespace detail

// Serves until `stop` with the given settings and policy.
inline int serve_host_session(HostSessionSettings settings, std::unique_ptr<HostPolicyChannel> policy,
                              const core::CancellationToken stop) {
    detail::HostSession session(std::move(settings), std::move(policy));
    return session.run(stop);
}

// Serves until `stop` with the given settings and the in-process policy.
inline int serve_host_session(HostSessionSettings settings, const core::CancellationToken stop) {
    auto policy = make_in_process_policy(settings.data_root / L"trusted-devices.json");
    return serve_host_session(std::move(settings), std::move(policy), stop);
}

// `--host-session`. The release helper keeps no policy of its own: it holds
// the LanPilotHost service's \\.\pipe\LanPilot.Helper (rwn-desktop-agent.exe
// in the protected program folder, as LocalSystem) or does not start, and
// stops when that link breaks (exit 2), so the service restarts it. It
// refuses to run (exit 4, an event) from a folder that is not protected.
// Fixture builds with LANPILOT_HOST_DATA_ROOT use the in-process policy.
inline int run_host_session(const core::CancellationToken stop) {
    bool fixture_requested = false;
#if defined(LANPILOT_TEST_FIXTURES)
    const auto* fixture_root = _wgetenv(L"LANPILOT_HOST_DATA_ROOT");
    fixture_requested = fixture_root && *fixture_root;
#endif
    if (!fixture_requested) {
        try {
            platform::windows::detail::start_host_log(
                platform::windows::detail::service_data_root(platform::windows::detail::production_service_names()));
        } catch (const std::exception&) {
            // Refused below, or served without a log.
        }
        platform::windows::debug_log("host helper started");
    }
    // I2: as the service, the helper (SYSTEM) never runs from a folder
    // someone else could change.
    if (const auto refused = fixture_requested ? std::string{} : platform::windows::detail::own_image_failure();
        !refused.empty()) {
        platform::windows::report_host_event(
            platform::windows::HostEvent::refused, L"",
            L"the helper's program folder is not protected (" +
                std::wstring(refused.begin(), refused.end()) + L")");
        std::cerr << "LanPilot host: the program folder is not protected: " << refused << '\n';
        return 4;
    }
    auto settings = host_session_settings();
    if (settings.fixture) return serve_host_session(std::move(settings), stop);
    core::CancellationSource local;
    core::CancellationCallback link(stop, [&]() noexcept { local.request_stop(); });
    std::atomic_bool broken{};
    auto policy = std::make_unique<detail::PipeHostPolicy>(
        std::wstring(platform::windows::host_helper_pipe_name), platform::windows::consent_server_expectation(),
        [&]() noexcept {
            broken = true;
            local.request_stop();
        });
    const auto result = serve_host_session(std::move(settings), std::move(policy), local.token());
    if (broken) {
        std::cerr << "LanPilot host: the host service connection was lost\n";
        return 2;
    }
    return result;
}

}  // namespace rwn::preview
