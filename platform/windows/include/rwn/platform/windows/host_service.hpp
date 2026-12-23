#pragma once

#include "rwn/host/host_service_core.hpp"
#include "rwn/platform/windows/enrollment_journal.hpp"
#include "rwn/platform/windows/secure_pipe.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <windns.h>

namespace rwn::platform::windows {

// The LanPilotHost service: LocalSystem, automatic (delayed) start, restarted
// 5 s, 30 s and 60 s after a failure. It
//  - keeps `rwn-desktop-agent --host-session` running as SYSTEM in the active
//    console session (winsta0\default) while hosting is on, restarting it on
//    a session change and, with a 1 s backoff doubling to 30 s, on exit;
//  - owns the SessionPolicy, the PairingGate and every trusted-devices.json
//    write (host::HostServiceCore) and serves them to that helper alone on
//    \\.\pipe\LanPilot.Helper;
//  - serves management commands on \\.\pipe\LanPilot.Host to the
//    interactive user of the active console session;
//  - sends Ctrl+Alt+Del (SendSAS) for an input session's secure_attention;
//  - writes the Application log (source LanPilot) and advertises
//    _lanpilot._tcp.local on Private interfaces while hosting is on.
// It never creates a window or any other UI.
using HostEvent = host::HostEvent;

inline constexpr std::wstring_view host_service_name = L"LanPilotHost";
inline constexpr std::wstring_view host_management_pipe_name = L"\\\\.\\pipe\\LanPilot.Host";
inline constexpr std::wstring_view host_helper_pipe_name = L"\\\\.\\pipe\\LanPilot.Helper";
inline constexpr std::wstring_view host_event_source = L"LanPilot";
inline constexpr std::wstring_view host_dns_sd_service = L"_lanpilot._tcp.local";
inline constexpr std::uint16_t host_desktop_port = 45443;
// Management replies may hold the whole device list.
inline constexpr std::size_t host_management_message_bytes = 64U * 1024U;

// Runs under the service control manager (`rwn-desktop-agent --service`).
// Returns the process exit code; fails when not started by the SCM.
int run_host_service();

// Needs an administrator. Copies `agent_exe` (rwn-desktop-agent.exe) and
// the DLLs it loads from beside itself into the protected
// %ProgramFiles%\LanPilot\host (host_install.hpp; the running service is
// stopped first), creates or updates LanPilotHost to run that copy
// (`"<copy>" --service`), adds the firewall rules, sets
// SoftwareSASGeneration=1 (services), registers the event source and creates
// the host device id. Idempotent; a failure undoes what this call created.
void install_host_service(const std::filesystem::path& agent_exe);
// Needs an administrator. Stops and deletes the service, removes the
// firewall rules, the event source and the program folder (a file in use is
// deleted at the next restart) and restores SoftwareSASGeneration. The data
// directory is kept. Idempotent.
void uninstall_host_service();

// One Application log entry: the event id, the device name and a detail.
// Never throws; a failed write is dropped.
void report_host_event(HostEvent event, std::wstring_view device, std::wstring_view detail) noexcept;

namespace detail {
// The DNS-SD calls DnsSdAdvertiser makes: system_dns_sd_api() in the
// service, fakes in the probe. Each callback follows the Windows call it
// names; interface_ipv4 gives an interface's first IPv4 address.
struct DnsSdApi {
    std::function<PDNS_SERVICE_INSTANCE(PCWSTR service, PCWSTR host, IP4_ADDRESS address, WORD port, DWORD count,
                                        PCWSTR* keys, PCWSTR* values)>
        construct;
    std::function<DWORD(PDNS_SERVICE_REGISTER_REQUEST, PDNS_SERVICE_CANCEL)> register_service;
    std::function<DWORD(PDNS_SERVICE_REGISTER_REQUEST)> deregister;
    std::function<DWORD(PDNS_SERVICE_CANCEL)> cancel;
    std::function<void(PDNS_SERVICE_INSTANCE)> free_instance;
    std::function<std::optional<IP4_ADDRESS>(std::uint32_t)> interface_ipv4;
    // How long a registration or deregistration may take.
    DWORD wait_milliseconds{5000};
};
[[nodiscard]] DnsSdApi system_dns_sd_api();
}  // namespace detail

// Registers `<computer name>._lanpilot._tcp.local` (or the given instance)
// on every Private interface for as long as it exists. The TXT holds only
// what the caller passes (the service: v, id and os; see host_dns_sd_txt).
class DnsSdAdvertiser {
public:
    DnsSdAdvertiser(std::wstring instance, std::uint16_t port, std::vector<std::pair<std::wstring, std::wstring>> txt);
    // The same on the given interface indices (tests and manual probes).
    DnsSdAdvertiser(std::wstring instance, std::uint16_t port, std::vector<std::pair<std::wstring, std::wstring>> txt,
                    std::vector<std::uint32_t> interfaces);
    // The same through `api` (the probe's fakes).
    DnsSdAdvertiser(std::wstring instance, std::uint16_t port, std::vector<std::pair<std::wstring, std::wstring>> txt,
                    std::vector<std::uint32_t> interfaces, detail::DnsSdApi api);
    ~DnsSdAdvertiser();
    DnsSdAdvertiser(const DnsSdAdvertiser&) = delete;
    DnsSdAdvertiser& operator=(const DnsSdAdvertiser&) = delete;

    // The interfaces advertised on.
    [[nodiscard]] const std::vector<std::uint32_t>& interfaces() const noexcept { return interfaces_; }

private:
    struct Registration;
    std::shared_ptr<const detail::DnsSdApi> api_;
    std::vector<std::uint32_t> interfaces_;
    std::vector<std::unique_ptr<Registration>> registrations_;
};

// The interface indices of connected networks Windows classes as Private.
[[nodiscard]] std::vector<std::uint32_t> private_interface_indices();

// `rwn-desktop-agent --host-admin ...`: sends one management command to the
// running service and returns its reply. The service must be
// rwn-desktop-agent.exe in its protected program folder, running as
// LocalSystem, wherever this executable is.
[[nodiscard]] std::string send_host_admin_command(std::string_view command);
// The same for one installation (the elevated probe's test instance).
[[nodiscard]] std::string send_host_admin_command(std::string_view command, bool test_instance);

namespace detail {

// What one installation is called. The production names are the ones
// above; the elevated probe installs a separate test instance.
struct HostServiceNames {
    std::wstring service;
    std::wstring display;
    std::wstring firewall_rule;            // every profile and interface
    // The Tailscale-interface rule of older versions: removed at install,
    // service start and uninstall (firewall_rule covers it now).
    std::wstring firewall_legacy_tailscale_rule;
    std::wstring event_source;
    std::wstring service_argument;         // after --service; empty for production
    std::wstring management_pipe;
    std::wstring helper_pipe;
    std::wstring data_directory;           // under %ProgramData%\LanPilot
    // Under %ProgramFiles%\LanPilot: the protected copy of the runtime the
    // service is registered from (host_program_directory).
    std::wstring program_directory;
    // Production only: the helper, discovery and the legacy rule cleanup.
    // The test instance runs the pipes and the core, nothing on the network.
    bool run_helper{};
};
[[nodiscard]] HostServiceNames production_service_names();
// LanPilotHostTest: rules "LanPilot Host Test 45443/45444", source LanPilotTest.
[[nodiscard]] HostServiceNames test_service_names();
[[nodiscard]] std::optional<HostServiceNames> service_names_for_argument(std::wstring_view argument);
// `after_step` (the elevated probe) runs after "stopped", "program_files",
// "event_source", "service", "sas" and "firewall"; a throw from it fails the
// install there, which then rolls back. A service that ran before the install
// is started again after a failed one (Plan 2 Task 6), or the error says it
// could not be. The service refuses to run (event 130, exit 4) when its image
// folder is not protected.
// `agent_image` is detail::open_pinned_image(agent_exe), opened when the
// process started (fix M5); without it this opens one first.
void install_host_service(const std::filesystem::path& agent_exe, const HostServiceNames& names,
                          const std::function<void(std::string_view step)>& after_step = {},
                          HANDLE agent_image = nullptr);
void uninstall_host_service(const HostServiceNames& names);
int run_host_service(const HostServiceNames& names);

// R9.1: the helper's whole command line. Nothing in it comes from a peer.
[[nodiscard]] std::wstring helper_command_line(const std::filesystem::path& agent_exe);
// The service's command line in the SCM.
[[nodiscard]] std::wstring service_command_line(const std::filesystem::path& agent_exe, const HostServiceNames& names);
// R9.6: the advertised TXT, exactly v=2, id=<device id>, os=windows.
[[nodiscard]] std::vector<std::pair<std::wstring, std::wstring>> host_dns_sd_txt(std::string_view device_id);
// "<instance>._lanpilot._tcp.local"; the instance is 1..63 characters
// without '.', or std::invalid_argument.
[[nodiscard]] std::wstring dns_sd_instance_name(std::wstring_view instance);
// The text of one event (no secrets: the name and detail only, '%' made
// inert so Event Viewer never expands it).
[[nodiscard]] std::wstring format_host_event(HostEvent event, std::wstring_view device, std::wstring_view detail);
// The source report_host_event writes as (the running service's).
void set_host_event_source(std::wstring_view source);
// Creates or updates the event source key `path` under `root` (the service:
// HKLM\...\EventLog\Application\<source>). When it creates the key, it
// calls `created` (which registers the undo) before writing any value; if
// that throws, it deletes the key and rethrows.
void register_event_source_key(HKEY root, const std::wstring& path, const std::function<void()>& created);
inline constexpr std::wstring_view firewall_local_ports = L"45443,45444";
// Test hook for the install rollback's firewall snapshot: reads up to `limit`
// existing firewall rules, rebuilds each as a new rule object (never added,
// so the firewall is not changed) and reads that back. Returns how many were
// checked and, for the first that differs, "<rule name>: <property>" (empty
// when every one matched).
[[nodiscard]] std::pair<std::size_t, std::string> firewall_rule_round_trip(std::size_t limit);
// The install rollback's restore of the rules of one name: `build` makes
// every rule object first (one Add each); only then are the rules of that
// name removed and the objects added. A build that throws changes nothing. An
// Add that throws, with a `standard` fallback (the main rule), removes the
// name again and adds the standard rule; the Add failure is rethrown.
void restore_firewall_rule(const std::function<std::vector<std::function<void()>>()>& build,
                           const std::function<void()>& remove, const std::function<void()>& standard);

// SYSTEM, Administrators and INTERACTIVE: who may open the management pipe.
// The service then checks the caller itself (management_caller_allowed).
[[nodiscard]] std::vector<OwnedSid> management_pipe_sids();
// M6: runs `serve` (create a pipe server and serve until the service stops;
// it throws when the server cannot be created, for example because another
// process holds the name, or breaks) until it returns. After each throw it
// waits through `stopped_within` (true: the service is stopping, so give up)
// 1 s, doubling to 30 s, and tries again; one that served 60 s resets that.
// `report` runs on the first failure of each run of failures only.
void serve_pipe_with_retry(const std::function<void()>& serve,
                           const std::function<bool(std::chrono::milliseconds)>& stopped_within,
                           const std::function<void()>& report);
// One management command from `pipe` (a server end), answered on it. The
// caller must pass host::management_caller_allowed for `console_session`,
// its token user being `console_user` (the user signed in at the console:
// console_user_sid; nullopt when nobody is, which refuses everyone).
void serve_management_client(SecurePipe& pipe, host::HostServiceCore& core, DWORD console_session,
                             const std::optional<OwnedSid>& console_user);
// The token user of the user signed in to `session` (WTSQueryUserToken,
// SYSTEM only), or nullopt when there is none or it cannot be read.
[[nodiscard]] std::optional<OwnedSid> console_user_sid(DWORD session) noexcept;
// Serves helper requests on `pipe` until it fails, a frame is malformed
// (both: false) or `stop` is set (true).
[[nodiscard]] bool serve_helper_client(SecurePipe& pipe, host::HostServiceCore& core, const std::atomic_bool& stop);
// One management command sent to `pipe_name`, served by a process that
// matches `expected`.
[[nodiscard]] std::string send_management_command(std::string_view command, const std::wstring& pipe_name,
                                                  const PipeServerExpectation& expected);
// M9: forgets one removed host pairing: CredentialInstaller::forget with
// `scope`'s key and identity stores (the service: machine), then deletes its
// journal `directory`. True when nothing is left.
[[nodiscard]] bool forget_host_pairing(std::unique_ptr<core::enrollment::FileEnrollmentJournal> journal,
                                       const std::filesystem::path& directory, EnrollmentScope scope);
// %ProgramData%\LanPilot\<names.data_directory>, created protected.
[[nodiscard]] std::filesystem::path service_data_root(const HostServiceNames& names);
// <data root>\logs\host.log: the service and its helper write it (the same
// protection as the data root), the management pipe's `log` reads it.
[[nodiscard]] std::filesystem::path host_log_file(const std::filesystem::path& data_root);
// Starts this process's log there. A folder that cannot be made or is not
// protected: no log, and the host goes on without one.
void start_host_log(const std::filesystem::path& data_root) noexcept;
// The device id kept in that root (production: host_device_id()).
[[nodiscard]] std::string host_device_id_in_root(const HostServiceNames& names, const std::filesystem::path& root);

}  // namespace detail
}  // namespace rwn::platform::windows
