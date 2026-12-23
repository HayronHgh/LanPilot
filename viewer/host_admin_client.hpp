#pragma once
// The "這台電腦" tab's only way to the host's trust: Plan 1's management pipe
// \\.\pipe\LanPilot.Host (served by the LanPilotHost service, SYSTEM, from
// %ProgramFiles%\LanPilot\host; verified by send_host_admin_command with
// connect_secure_pipe and pipe_server_matches). The UI never reads or writes
// trusted-devices.json or %ProgramData% itself (G4).
//
// Every reply is untrusted input: at most 64 KiB, then parsed as strictly as
// the trusted-devices file (rwn::host::parse_trusted_device_list). Nothing
// here logs; no key, fingerprint or path is ever part of a command or reply
// the client keeps, and the device id leaves the service only as its first
// 8 hex digits (`code`). The host log (`log`) is text to save for the user,
// never parsed or shown.
#include "installed_runtime.hpp"
#include "rwn/host/trust_registry.hpp"

#include <windows.h>

#include <atomic>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace rwn::app {

struct HostState {
    // The LanPilotHost service exists (SCM). False: nothing else is known.
    bool service_installed{};
    // The management pipe answered (the service runs and is the protected
    // copy). False with service_installed: stopped, starting or not ours.
    bool service_running{};
    // The service answered that only the user signed in at this computer's
    // console may manage it (this caller is not). Nothing else is known.
    bool refused{};
    bool hosting{};
    // 分享系統聲音: trusted-devices.json "audio" (a device's allow_audio
    // applies only while it is on).
    bool audio{};
    // Final fix wave M6: false when an older service does not know the
    // `audio` or `code` command ("error: unknown command"): the tab hides
    // that control and asks to update the service instead.
    bool audio_supported{true};
    bool code_supported{true};
    // "XXXX-XXXX" (the first 8 hex digits of the host device id, upper
    // case), or empty when the service did not give it.
    std::string device_code;
    std::vector<rwn::host::TrustedDevice> devices;

    friend bool operator==(const HostState&, const HostState&) = default;
};

enum class ServiceStatus { missing, stopped, running };

// How the client reaches the host. The app uses system_host_admin_transport();
// tests pass fakes (an in-process HostServiceCore with a temporary registry).
struct HostAdminTransport {
    // The LanPilotHost service as the SCM reports it.
    std::function<ServiceStatus()> status;
    // One management command and its reply. Throws std::length_error for a
    // reply over the pipe's cap and any other exception when the service
    // cannot be reached or is not the protected LanPilotHost copy.
    std::function<std::string(std::string_view command)> send;
};
// OpenServiceW(LanPilotHost, SERVICE_QUERY_STATUS) and
// rwn::platform::windows::send_host_admin_command (production names).
HostAdminTransport system_host_admin_transport();

inline constexpr std::size_t maximum_host_admin_reply_bytes = 64U * 1024U;

// The parsers list() uses; nullopt for anything but an exact reply.
// `list`: the JSON device array, at most 64 KiB.
[[nodiscard]] std::optional<std::vector<rwn::host::TrustedDevice>> parse_host_device_list(std::string_view reply);
// `hosting` / `audio`: "1" or "0".
[[nodiscard]] std::optional<bool> parse_host_flag(std::string_view reply);
// `code`: 8 lowercase hex digits -> "XXXX-XXXX".
[[nodiscard]] std::optional<std::string> parse_device_code(std::string_view reply);

// The LanPilotHost install the 允許遠端控制 switch starts when the service
// is missing, stopped or disabled (app_host_tab.cpp: launch_service_install;
// fakes in probes). InstallResult is in installed_runtime.hpp.
using ServiceInstaller = std::function<InstallResult(HWND owner, const std::atomic_bool& cancelled)>;

class HostAdminClient {
public:
    explicit HostAdminClient(HostAdminTransport transport = system_host_admin_transport());

    // Missing service: {installed=false}. Installed but no answer: {installed,
    // running=false}. Otherwise hosting, audio, the devices and the code.
    // nullopt: the service answered something that is not a valid reply (an
    // error, malformed or over 64 KiB); nothing of it is used.
    [[nodiscard]] std::optional<HostState> list();
    // Each sends one command and is true only for the reply "ok". A bad id
    // (not 24 lowercase hex), field or name is refused before sending.
    bool set(const std::string& id, std::string_view field, bool on);
    bool remove(const std::string& id);
    bool rename(const std::string& id, std::string_view name);
    bool hosting(bool on);
    bool audio(bool on);
    // The host's log, oldest line first, at most about 2.4 MB; nullopt: no
    // running service, or one too old to give it.
    [[nodiscard]] std::optional<std::string> log();

private:
    [[nodiscard]] std::optional<std::string> send(const std::string& command);
    bool change(const std::string& command);

    HostAdminTransport transport_;
};

// Saves the host's log as `folder`\host.log (whole or not at all); false when
// there is none to save.
bool save_host_log(HostAdminClient& client, const std::filesystem::path& folder);

}  // namespace rwn::app
