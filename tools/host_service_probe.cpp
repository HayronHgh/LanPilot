// Task 9 probe: the LanPilotHost service's pipes, helper policy, desktop
// following and installation.
//
//   rwn-host-service-probe                      unelevated checks (ctest)
//   rwn-host-service-probe --elevated <agent>   install, run, list, uninstall
//                                               LanPilotHostTest; exit 77 (skip)
//                                               when not elevated or when the
//                                               production service is installed
//
// The unelevated part never touches the service control manager, the
// firewall, HKLM or the event log (it creates and removes one scratch key
// under HKCU\Software).
#include "../desktop-agent/windows_host_session.hpp"

#include "rwn/platform/windows/desktop_runtime.hpp"
#include "rwn/platform/windows/host_install.hpp"
#include "rwn/platform/windows/host_service.hpp"

#include <netfw.h>
#include <oleauto.h>
#include <wrl/client.h>

#include <algorithm>
#include <atomic>
#include <memory>
#include <optional>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <source_location>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace win = rwn::platform::windows;
using Clock = std::chrono::steady_clock;

struct ProbeFailure : std::runtime_error {
    using std::runtime_error::runtime_error;
};

void check(const bool condition, const std::source_location where = std::source_location::current()) {
    if (!condition) throw ProbeFailure("failed at line " + std::to_string(where.line()));
}

template <class Action>
std::string error_of(Action&& action) {
    try {
        action();
    } catch (const std::exception& error) {
        return error.what();
    }
    return {};
}

struct Directory {
    std::filesystem::path path;
    Directory() {
        path = std::filesystem::temp_directory_path() /
               ("lanpilot-host-service-" + std::to_string(GetCurrentProcessId()) + "-" +
                std::to_string(Clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(path);
    }
    ~Directory() {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }
};

rwn::transport::PairingTag tag_of(const unsigned seed) {
    rwn::transport::PairingTag tag{};
    for (std::size_t index = 0; index < tag.size(); ++index) tag[index] = static_cast<std::byte>(seed + index);
    return tag;
}

rwn::host::TrustedDevice device_of(const unsigned seed, std::string name, const bool input) {
    return {.tag = tag_of(seed), .name = std::move(name), .always_accept = false, .allow_input = input,
            .allow_audio = false, .paired_at = std::chrono::sys_seconds{std::chrono::seconds{1700000000}}};
}

std::filesystem::path own_executable() {
    std::wstring path(32768, L'\0');
    const auto length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    check(length > 0 && length < path.size());
    path.resize(length);
    return path;
}

// What send_management_command and PipeHostPolicy require of a server: here
// this probe itself, running as this user.
win::PipeServerExpectation this_process() {
    const auto self = own_executable();
    return {self.filename().wstring(), self.parent_path(), win::OwnedSid::current_user()};
}

bool token_has(const HANDLE token, const WELL_KNOWN_SID_TYPE type) {
    const auto sid = win::OwnedSid::well_known(type);
    // CheckTokenMembership needs an impersonation token.
    HANDLE impersonation{};
    check(DuplicateToken(token, SecurityIdentification, &impersonation) != FALSE);
    BOOL member{};
    const bool checked = CheckTokenMembership(impersonation, sid.get(), &member) != FALSE;
    CloseHandle(impersonation);
    check(checked);
    return member != FALSE;
}

std::wstring unique_pipe(const std::wstring_view kind) {
    static std::atomic<unsigned> sequence{};
    return L"\\\\.\\pipe\\LanPilot.Probe." + std::wstring(kind) + L"." + std::to_wstring(GetCurrentProcessId()) +
           L"." + std::to_wstring(++sequence);
}

// ---- pure pieces --------------------------------------------------------------

void fixed_strings() {
    const std::filesystem::path agent = L"C:\\Program Files\\LanPilot\\rwn-desktop-agent.exe";
    // R9.1: the helper's whole command line.
    check(win::detail::helper_command_line(agent) ==
          L"\"C:\\Program Files\\LanPilot\\rwn-desktop-agent.exe\" --host-session");
    check(!error_of([] { static_cast<void>(win::detail::helper_command_line(L"relative.exe")); }).empty());
    check(!error_of([] { static_cast<void>(win::detail::helper_command_line(L"C:\\a\"b.exe")); }).empty());
    const auto production = win::detail::production_service_names();
    const auto test = win::detail::test_service_names();
    check(win::detail::service_command_line(agent, production) ==
          L"\"C:\\Program Files\\LanPilot\\rwn-desktop-agent.exe\" --service");
    check(win::detail::service_command_line(agent, test) ==
          L"\"C:\\Program Files\\LanPilot\\rwn-desktop-agent.exe\" --service test");
    check(production.service == L"LanPilotHost" && production.event_source == L"LanPilot");
    check(production.firewall_rule == L"LanPilot Host 45443/45444");
    check(production.management_pipe == L"\\\\.\\pipe\\LanPilot.Host");
    check(production.helper_pipe == L"\\\\.\\pipe\\LanPilot.Helper");
    check(production.run_helper && !test.run_helper && test.service == L"LanPilotHostTest");
    check(win::detail::firewall_local_ports == L"45443,45444");
    check(win::detail::service_names_for_argument(L"")->service == L"LanPilotHost");
    check(win::detail::service_names_for_argument(L"test")->service == L"LanPilotHostTest");
    check(!win::detail::service_names_for_argument(L"other"));

    // R9.6: TXT holds v, id and os only.
    const auto txt = win::detail::host_dns_sd_txt("0123456789abcdef0123456789abcdef");
    check(txt.size() == 3);
    check(txt[0] == std::pair<std::wstring, std::wstring>{L"v", L"2"});
    check(txt[1] == std::pair<std::wstring, std::wstring>{L"id", L"0123456789abcdef0123456789abcdef"});
    check(txt[2] == std::pair<std::wstring, std::wstring>{L"os", L"windows"});
    check(!error_of([] { static_cast<void>(win::detail::host_dns_sd_txt("not-an-id")); }).empty());
    check(win::detail::dns_sd_instance_name(L"OFFICE-PC") == L"OFFICE-PC._lanpilot._tcp.local");
    check(!error_of([] { static_cast<void>(win::detail::dns_sd_instance_name(L"a.b")); }).empty());
    check(!error_of([] { static_cast<void>(win::detail::dns_sd_instance_name(L"")); }).empty());
    check(!error_of([] { static_cast<void>(win::detail::dns_sd_instance_name(std::wstring(64, L'x'))); }).empty());

    // R9.8: the name and the detail only, never expandable.
    const auto text = win::detail::format_host_event(rwn::host::HostEvent::accepted, L"Pat's 100% PC", L"always accept");
    check(text == L"Connection accepted: \"Pat's 100\xFF05 PC\", always accept");
    check(text.find(L'%') == std::wstring::npos);
    check(win::detail::format_host_event(rwn::host::HostEvent::trust_changed, L"", L"hosting turned off") ==
          L"Trusted devices changed: hosting turned off");
}

// ---- R9.2: the management pipe --------------------------------------------------

struct ManagementServer {
    // `console_user`: the user signed in at the console (default: this one).
    ManagementServer(rwn::host::HostServiceCore& core, std::vector<PSID> allowed, const DWORD console,
                     std::optional<win::OwnedSid> console_user = win::OwnedSid::current_user())
        : name(unique_pipe(L"Host")),
          server(name, std::move(allowed), win::host_management_message_bytes),
          worker([this, &core, console, console_user](const std::stop_token stop) {
              while (!stop.stop_requested()) {
                  const auto pipe = server.accept(std::chrono::milliseconds{100});
                  if (!pipe) continue;
                  try {
                      win::detail::serve_management_client(*pipe, core, console, console_user);
                  } catch (const std::exception& error) {
                      std::cerr << "management client: " << error.what() << '\n';
                  }
              }
          }) {}
    std::wstring name;
    win::SecurePipeServer server;
    std::jthread worker;
};

// One command sent from a thread impersonating `token` (or as this process).
std::string send_as(const HANDLE token, const std::string_view command, const std::wstring& pipe) {
    std::string reply;
    std::string failure;
    std::thread client([&] {
        if (token && !ImpersonateLoggedOnUser(token)) {
            failure = "impersonation failed";
            return;
        }
        try {
            reply = win::detail::send_management_command(command, pipe, this_process());
        } catch (const std::exception& error) {
            failure = error.what();
        }
        if (token && !RevertToSelf()) std::terminate();
    });
    client.join();
    if (!failure.empty()) throw std::runtime_error(failure);
    return reply;
}

void management_pipe() {
    Directory data;
    const auto registry_path = data.path / "trusted-devices.json";
    std::vector<std::string> events;
    rwn::host::HostServiceCore core(registry_path, {.events = [&](auto, const std::string_view device,
                                                                   const std::string_view detail) {
                                                        events.push_back(std::string(device) + "|" + std::string(detail));
                                                    },
                                                    .send_secure_attention = {}});
    DWORD session{};
    check(ProcessIdToSessionId(GetCurrentProcessId(), &session) != FALSE);
    HANDLE raw{};
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY, &raw) != FALSE);
    const std::unique_ptr<void, decltype(&CloseHandle)> process_token(raw, &CloseHandle);
    const bool interactive = token_has(process_token.get(), WinInteractiveSid);
    check(interactive);  // ctest runs from a signed-in desktop session

    // The service's own pipe ACL (SYSTEM, Administrators, INTERACTIVE) is
    // accepted by SecurePipeServer, which refuses broad groups.
    {
        const auto sids = win::detail::management_pipe_sids();
        check(sids.size() == 3);
        std::vector<PSID> allowed;
        for (const auto& sid : sids) allowed.push_back(sid.get());
        // The service runs as SYSTEM, which may add instances; this probe
        // must list itself for that.
        const auto self = win::OwnedSid::current_user();
        allowed.push_back(self.get());
        ManagementServer service_acl(core, allowed, session);
        check(send_as(nullptr, "list", service_acl.name) == "[]");
    }

    const auto user = win::OwnedSid::current_user();
    {
        // The console user: every command.
        ManagementServer console(core, {user.get()}, session);
        check(send_as(nullptr, "list", console.name) == "[]");
        check(send_as(nullptr, "hosting", console.name) == "1");
        check(send_as(nullptr, "hosting 0", console.name) == "ok");
        check(send_as(nullptr, "hosting", console.name) == "0");
        check(send_as(nullptr, "hosting 1", console.name) == "ok");
        core.upsert_device(device_of(1, "Office PC", true));
        const auto id = rwn::transport::pairing_id(tag_of(1));
        check(send_as(nullptr, "set " + id + " always_accept 1", console.name) == "ok");
        check(send_as(nullptr, "rename " + id + " Pat\xE2\x80\x99s laptop", console.name) == "ok");
        const auto list = send_as(nullptr, "list", console.name);
        check(list.find("\"name\":\"Pat\xE2\x80\x99s laptop\",\"always_accept\":true") != std::string::npos);
        check(send_as(nullptr, "rename " + id + " ", console.name).starts_with("error: "));
        check(send_as(nullptr, "bogus", console.name).starts_with("error: "));
        check(send_as(nullptr, "remove " + id, console.name) == "ok");
        check(send_as(nullptr, "list", console.name) == "[]");

        // Not interactive: INTERACTIVE deny-only, everything else the same.
        const auto interactive_sid = win::OwnedSid::well_known(WinInteractiveSid);
        SID_AND_ATTRIBUTES deny{interactive_sid.get(), 0};
        HANDLE restricted{};
        check(CreateRestrictedToken(process_token.get(), 0, 1, &deny, 0, nullptr, 0, nullptr, &restricted) != FALSE);
        const std::unique_ptr<void, decltype(&CloseHandle)> restricted_token(restricted, &CloseHandle);
        check(!token_has(restricted, WinInteractiveSid));
        const auto refused = send_as(restricted, "hosting 0", console.name);
        check(refused.starts_with("error: only the user signed in"));
        check(send_as(nullptr, "hosting", console.name) == "1");  // nothing changed
    }
    {
        // M8: right session, interactive, but another user is signed in at
        // the console (or nobody is).
        ManagementServer other_user(core, {user.get()}, session, win::OwnedSid::well_known(WinLocalServiceSid));
        check(send_as(nullptr, "hosting 0", other_user.name).starts_with("error: only the user signed in"));
        ManagementServer nobody(core, {user.get()}, session, std::nullopt);
        check(send_as(nullptr, "hosting 0", nobody.name).starts_with("error: only the user signed in"));
        check(core.hosting());
    }
    {
        // Another session: the console is elsewhere.
        ManagementServer elsewhere(core, {user.get()}, session + 1);
        check(send_as(nullptr, "hosting 0", elsewhere.name).starts_with("error: only the user signed in"));
        check(send_as(nullptr, "list", elsewhere.name).starts_with("error: only the user signed in"));
        // No console session at all.
        ManagementServer none(core, {user.get()}, 0xFFFFFFFFU);
        check(send_as(nullptr, "list", none.name).starts_with("error: only the user signed in"));
    }
    check(core.hosting());
    // A server that is not the expected process is refused by the client.
    {
        ManagementServer console(core, {user.get()}, session);
        auto expected = this_process();
        expected.image_name = L"rwn-desktop-agent.exe";
        check(error_of([&] { static_cast<void>(win::detail::send_management_command("list", console.name, expected)); })
                  .find("not served by the LanPilot host service") != std::string::npos);
    }
}

// ---- Ruling 1: the helper's policy over the helper pipe -------------------------

struct HelperServer {
    explicit HelperServer(rwn::host::HostServiceCore& core)
        : name(unique_pipe(L"Helper")),
          server(name, {win::OwnedSid::current_user().get()}, rwn::host::maximum_helper_frame_bytes),
          worker([this, &core](const std::stop_token stop) {
              while (!stop.stop_requested() && !stopping) {
                  const auto pipe = server.accept(std::chrono::milliseconds{100});
                  if (!pipe) continue;
                  const bool clean = win::detail::serve_helper_client(*pipe, core, stopping);
                  if (!clean) ++dropped;
              }
          }) {}
    ~HelperServer() { stopping = true; }
    std::wstring name;
    std::atomic_bool stopping{};
    std::atomic<int> dropped{};
    win::SecurePipeServer server;
    std::jthread worker;
};

void helper_pipe_policy() {
    Directory data;
    const auto registry_path = data.path / "trusted-devices.json";
    int sas_sent = 0;
    rwn::host::HostServiceCore core(registry_path, {.events = {}, .send_secure_attention = [&] { ++sas_sent; }});
    core.upsert_device(device_of(1, "Office PC", true));
    core.upsert_device(device_of(2, "Viewer", false));
    auto office = device_of(1, "Office PC", true);
    auto viewer = device_of(2, "Viewer", false);

    std::atomic<int> broken{};
    {
        HelperServer service(core);
        {
            rwn::preview::detail::PipeHostPolicy policy(service.name, this_process(), [&] { ++broken; });
            using rwn::host::Admission;
            check(policy.decide(office, true) == Admission::ask);
            check(policy.decide(office, false) == Admission::reject_no_tray);
            policy.on_consent(office.tag, rwn::host::ConsentOutcome::accepted);
            policy.on_session_start(office.tag);
            // Another device while one is active: busy, as a logic_error.
            check(policy.decide(viewer, true) == Admission::reject_busy);
            check(!error_of([&] { policy.on_session_start(viewer.tag); }).empty());
            check(!policy.expired());
            policy.on_activity();
            check(policy.secure_attention());          // input session
            check(!policy.secure_attention());         // at most one per second
            check(sas_sent == 1);
            check(policy.remember_always_accept(office.tag));
            check(rwn::host::TrustRegistry::load(registry_path).find_by_tag(office.tag)->always_accept);
            policy.on_session_lost();
            // Grace kept by the service: the same device is admitted at once.
            check(policy.decide(office, false) == Admission::admit);
            policy.on_session_start(office.tag);
            policy.on_session_end(rwn::host::EndReason::viewer_closed);
            // A view-only session never sends Ctrl+Alt+Del.
            check(policy.decide(viewer, true) == Admission::ask);
            policy.on_consent(viewer.tag, rwn::host::ConsentOutcome::accepted);
            policy.on_session_start(viewer.tag);
            check(!policy.secure_attention());
            policy.on_session_end(rwn::host::EndReason::viewer_closed);
            check(sas_sent == 1);
            // The pairing gate lives in the service.
            const rwn::host::PairingGate::Source source{std::byte{192}, std::byte{168}, std::byte{1}, std::byte{9}};
            check(policy.pairing_begin(source));
            check(!policy.pairing_begin(source));      // one at a time
            policy.pairing_end(source, false);         // rejected: cooldown
            check(!policy.pairing_begin(source));
            {
                auto slot = rwn::preview::detail::PairingSlot::begin(policy, {std::byte{10}, std::byte{0}, std::byte{0},
                                                                              std::byte{2}});
                check(slot.has_value());
            }
            check(policy.pairing_begin({std::byte{10}, std::byte{0}, std::byte{0}, std::byte{2}}));  // no cooldown
            policy.pairing_end({std::byte{10}, std::byte{0}, std::byte{0}, std::byte{2}}, true);
            policy.upsert_device(device_of(3, "New", true));
            check(rwn::host::TrustRegistry::load(registry_path).devices().size() == 3);
            // Removed meanwhile: remember_always_accept writes nothing.
            {
                auto registry = rwn::host::TrustRegistry::load(registry_path);
                registry.remove(tag_of(3));
                registry.save(registry_path);
            }
            check(!policy.remember_always_accept(tag_of(3)));
            check(!rwn::host::TrustRegistry::load(registry_path).find_by_tag(tag_of(3)));
            // An unknown device is refused for that call only.
            check(!error_of([&] { static_cast<void>(policy.decide(device_of(9, "Gone", true), true)); }).empty());
            check(broken == 0);
            check(policy.decide(office, false) == Admission::admit);  // still working
        }
        // The service serves one helper at a time; that one left. A
        // malformed frame: the service drops the client without a reply.
        {
            const auto raw = win::connect_secure_pipe(service.name, std::chrono::seconds{2},
                                                      rwn::host::maximum_helper_frame_bytes);
            check(raw != nullptr);
            const std::array<std::byte, 7> junk{std::byte{'L'}, std::byte{'H'}, std::byte{'P'}, std::byte{'1'},
                                                std::byte{99}, std::byte{0}, std::byte{0}};
            raw->write(junk, std::chrono::seconds{2});
            check(!error_of([&] { static_cast<void>(raw->read(std::chrono::seconds{3})); }).empty());
        }
        service.stopping = true;
    }
    // The service went away: the policy breaks once and stays broken.
    // (The server object is gone; its client end fails on the next call.)
    // Recreate a policy against a stopped name: construction fails closed.
    check(!error_of([&] {
              rwn::preview::detail::PipeHostPolicy gone(unique_pipe(L"Helper"), this_process(), [] {});
          }).empty());
    {
        HelperServer service(core);
        rwn::preview::detail::PipeHostPolicy policy(service.name, this_process(), [&] { ++broken; });
        policy.on_activity();  // working
        service.stopping = true;
        service.worker.join();  // the server thread returned and dropped its end
        const auto deadline = Clock::now() + std::chrono::seconds{5};
        bool failed = false;
        while (!failed && Clock::now() < deadline) {
            failed = !error_of([&] { static_cast<void>(policy.expired()); }).empty();
            if (!failed) std::this_thread::sleep_for(std::chrono::milliseconds{50});
        }
        check(failed);
        check(broken == 1);
        check(!error_of([&] { static_cast<void>(policy.expired()); }).empty());
        check(broken == 1);
    }
    // A server that is not the expected process is refused.
    {
        HelperServer service(core);
        auto expected = this_process();
        expected.user = win::OwnedSid::well_known(WinLocalSystemSid);
        check(error_of([&] { rwn::preview::detail::PipeHostPolicy wrong(service.name, expected, [] {}); })
                  .find("not served by the LanPilot host service") != std::string::npos);
    }
}

// ---- R9.7 (unelevated part): following the input desktop ------------------------

void desktop_following() {
    const auto input = [] {
        const HDESK desktop = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
        check(desktop != nullptr);
        DWORD needed{};
        wchar_t name[256]{};
        check(GetUserObjectInformationW(desktop, UOI_NAME, name, sizeof(name), &needed) != FALSE);
        CloseDesktop(desktop);
        return std::wstring(name);
    }();
    const std::wstring hidden_name = L"LanPilotFollowProbe" + std::to_wstring(GetCurrentProcessId());
    const HDESK hidden = CreateDesktopW(hidden_name.c_str(), nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    check(hidden != nullptr);
    std::string failure;
    std::thread worker([&] {
        try {
            check(SetThreadDesktop(hidden) != FALSE);
            check(win::thread_desktop_name() == hidden_name);
            check(win::follow_input_desktop());          // moved back to the input desktop
            check(win::thread_desktop_name() == input);
            check(!win::follow_input_desktop());         // already there
            // Input follows before an event, at most every 100 ms (M4). An
            // empty text commit follows and sends nothing.
            win::WindowsInputBackend backend(false, true);
            check(SetThreadDesktop(hidden) != FALSE);
            backend.text_commit("");
            check(win::thread_desktop_name() == input);
            const auto checked = Clock::now();
            check(SetThreadDesktop(hidden) != FALSE);
            backend.text_commit("");
            if (Clock::now() - checked < std::chrono::milliseconds{90})
                check(win::thread_desktop_name() == hidden_name);  // no new check yet
            std::this_thread::sleep_for(std::chrono::milliseconds{150});
            backend.text_commit("");
            check(win::thread_desktop_name() == input);
            // Arguments are still checked first: a zero-delta wheel is refused.
            check(!error_of([&] { backend.pointer_wheel(0, false); }).empty());
        } catch (const std::exception& error) {
            failure = error.what();
        }
    });
    worker.join();
    CloseDesktop(hidden);
    if (!failure.empty()) throw ProbeFailure("desktop following: " + failure);
}

// ---- Elevated: LanPilotHostTest -------------------------------------------------

bool elevated() {
    HANDLE raw{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) return false;
    TOKEN_ELEVATION elevation{};
    DWORD size{};
    const bool ok = GetTokenInformation(raw, TokenElevation, &elevation, sizeof(elevation), &size) != FALSE;
    CloseHandle(raw);
    return ok && elevation.TokenIsElevated != 0;
}

struct Run {
    DWORD exit_code{};
    std::string output;
};

Run run(const std::filesystem::path& exe, const std::wstring& arguments) {
    SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
    HANDLE read_end{};
    HANDLE write_end{};
    check(CreatePipe(&read_end, &write_end, &inherit, 0) != FALSE);
    SetHandleInformation(read_end, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = write_end;
    startup.hStdError = write_end;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    std::wstring command = L"\"" + exe.wstring() + L"\" " + arguments;
    PROCESS_INFORMATION process{};
    const bool started = CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                                        nullptr, nullptr, &startup, &process) != FALSE;
    CloseHandle(write_end);
    if (!started) {
        CloseHandle(read_end);
        throw ProbeFailure("could not start the agent");
    }
    Run result;
    char buffer[4096];
    DWORD count{};
    while (ReadFile(read_end, buffer, sizeof(buffer), &count, nullptr) && count > 0) result.output.append(buffer, count);
    CloseHandle(read_end);
    WaitForSingleObject(process.hProcess, 120000);
    GetExitCodeProcess(process.hProcess, &result.exit_code);
    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);
    while (!result.output.empty() && (result.output.back() == '\n' || result.output.back() == '\r'))
        result.output.pop_back();
    return result;
}

struct Scm {
    SC_HANDLE value{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    ~Scm() {
        if (value) CloseServiceHandle(value);
    }
};

std::optional<DWORD> service_state(const std::wstring& name) {
    const Scm scm;
    check(scm.value != nullptr);
    const SC_HANDLE service = OpenServiceW(scm.value, name.c_str(), SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (!service) {
        check(GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST);
        return std::nullopt;
    }
    SERVICE_STATUS status{};
    const bool ok = QueryServiceStatus(service, &status) != FALSE;
    CloseServiceHandle(service);
    check(ok);
    return status.dwCurrentState;
}

// The service's registered command line (sc qc BINARY_PATH_NAME).
std::wstring service_binary_path(const std::wstring& name) {
    const Scm scm;
    check(scm.value != nullptr);
    const SC_HANDLE service = OpenServiceW(scm.value, name.c_str(), SERVICE_QUERY_CONFIG);
    check(service != nullptr);
    DWORD needed{};
    QueryServiceConfigW(service, nullptr, 0, &needed);
    std::vector<std::byte> buffer(needed);
    const bool ok = needed > 0 && QueryServiceConfigW(service, reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data()),
                                                      needed, &needed) != FALSE;
    CloseServiceHandle(service);
    check(ok);
    return reinterpret_cast<const QUERY_SERVICE_CONFIGW*>(buffer.data())->lpBinaryPathName;
}

bool wait_gone(const std::wstring& name, const std::chrono::seconds limit) {
    const auto deadline = Clock::now() + limit;
    while (Clock::now() < deadline) {
        if (!service_state(name)) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    return false;
}

bool wait_running(const std::wstring& name, const std::chrono::seconds limit) {
    const auto deadline = Clock::now() + limit;
    while (Clock::now() < deadline) {
        if (service_state(name) == SERVICE_RUNNING) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    return false;
}

std::optional<DWORD> sas_policy() {
    DWORD value{};
    DWORD size = sizeof(value);
    const auto status = RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                                     L"SoftwareSASGeneration", RRF_RT_REG_DWORD, nullptr, &value, &size);
    if (status == ERROR_FILE_NOT_FOUND) return std::nullopt;
    check(status == ERROR_SUCCESS);
    return value;
}

bool event_source_registered(const std::wstring& source) {
    HKEY key{};
    const auto status = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE, (L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\" + source).c_str(), 0,
        KEY_READ, &key);
    if (status == ERROR_SUCCESS) RegCloseKey(key);
    return status == ERROR_SUCCESS;
}

// R9.4: the rule as installed, read back. Nothing is changed here.
struct RuleView {
    bool present{};
    long protocol{};
    std::wstring ports;
    long profiles{};
    long direction{};
    long action{};
    bool enabled{};
    std::wstring remote_ports;
    std::wstring description;
    std::wstring interface_types;

    friend bool operator==(const RuleView&, const RuleView&) = default;
};

RuleView read_rule(const std::wstring& name) {
    using Microsoft::WRL::ComPtr;
    constexpr CLSID policy_clsid{0xe2b3c97f, 0x6ae1, 0x41ac, {0x81, 0x7a, 0xf6, 0xf9, 0x21, 0x66, 0xd7, 0xdd}};
    const auto initialized = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    RuleView view;
    {
        ComPtr<INetFwPolicy2> policy;
        check(SUCCEEDED(CoCreateInstance(policy_clsid, nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2),
                                         reinterpret_cast<void**>(policy.GetAddressOf()))));
        ComPtr<INetFwRules> rules;
        check(SUCCEEDED(policy->get_Rules(&rules)));
        BSTR bname = SysAllocString(name.c_str());
        ComPtr<INetFwRule> rule;
        const auto found = rules->Item(bname, &rule);
        SysFreeString(bname);
        if (SUCCEEDED(found) && rule) {
            view.present = true;
            NET_FW_RULE_DIRECTION direction{};
            NET_FW_ACTION action{};
            VARIANT_BOOL enabled{};
            BSTR ports{};
            BSTR remote{};
            check(SUCCEEDED(rule->get_Protocol(&view.protocol)));
            check(SUCCEEDED(rule->get_LocalPorts(&ports)));
            check(SUCCEEDED(rule->get_RemotePorts(&remote)));
            check(SUCCEEDED(rule->get_Profiles(&view.profiles)));
            check(SUCCEEDED(rule->get_Direction(&direction)));
            check(SUCCEEDED(rule->get_Action(&action)));
            check(SUCCEEDED(rule->get_Enabled(&enabled)));
            view.ports = ports ? ports : L"";
            view.remote_ports = remote ? remote : L"";
            BSTR description{};
            BSTR types{};
            check(SUCCEEDED(rule->get_Description(&description)));
            check(SUCCEEDED(rule->get_InterfaceTypes(&types)));
            view.description = description ? description : L"";
            view.interface_types = types ? types : L"";
            SysFreeString(description);
            SysFreeString(types);
            SysFreeString(ports);
            SysFreeString(remote);
            view.direction = direction;
            view.action = action;
            view.enabled = enabled == VARIANT_TRUE;
        }
    }
    if (SUCCEEDED(initialized)) CoUninitialize();
    return view;
}

// ---- DNS-SD registration lifetime (Task 9 fix M3) --------------------------------

// Stands in for the Windows DNS-SD calls. Completions run on the calling
// thread and, as Windows does, hand the registered instance back.
struct FakeDns {
    enum class OnRegister { complete, stay_pending };
    enum class OnCancel { cancelled, raced_success };
    OnRegister on_register{OnRegister::complete};
    OnCancel on_cancel{OnCancel::cancelled};
    int fail_construct_at{-1};
    int constructed{};
    int registered{};
    int cancelled{};
    int deregistered{};
    PDNS_SERVICE_REGISTER_REQUEST pending{};
    std::vector<std::unique_ptr<DNS_SERVICE_INSTANCE>> owned;
    std::vector<PDNS_SERVICE_INSTANCE> freed;

    static void complete(const PDNS_SERVICE_REGISTER_REQUEST request, const DWORD status) {
        request->pRegisterCompletionCallback(status, request->pQueryContext, request->pServiceInstance);
    }
    win::detail::DnsSdApi api() {
        win::detail::DnsSdApi api;
        api.construct = [this](PCWSTR, PCWSTR, IP4_ADDRESS, WORD, DWORD, PCWSTR*, PCWSTR*) -> PDNS_SERVICE_INSTANCE {
            if (constructed++ == fail_construct_at) return nullptr;
            owned.push_back(std::make_unique<DNS_SERVICE_INSTANCE>());
            return owned.back().get();
        };
        api.register_service = [this](const PDNS_SERVICE_REGISTER_REQUEST request, PDNS_SERVICE_CANCEL) -> DWORD {
            ++registered;
            if (on_register == OnRegister::complete) complete(request, ERROR_SUCCESS);
            else pending = request;
            return DNS_REQUEST_PENDING;
        };
        api.cancel = [this](PDNS_SERVICE_CANCEL) -> DWORD {
            ++cancelled;
            if (pending)
                complete(std::exchange(pending, nullptr),
                         on_cancel == OnCancel::raced_success ? ERROR_SUCCESS : ERROR_CANCELLED);
            return ERROR_SUCCESS;
        };
        api.deregister = [this](const PDNS_SERVICE_REGISTER_REQUEST request) -> DWORD {
            ++deregistered;
            complete(request, ERROR_SUCCESS);
            return DNS_REQUEST_PENDING;
        };
        api.free_instance = [this](const PDNS_SERVICE_INSTANCE instance) { freed.push_back(instance); };
        api.interface_ipv4 = [](std::uint32_t) -> std::optional<IP4_ADDRESS> { return IP4_ADDRESS{0x0100007fU}; };
        api.wait_milliseconds = 50;
        return api;
    }
    // Every built instance freed, and none twice.
    [[nodiscard]] bool freed_once_each() const {
        auto sorted = freed;
        std::sort(sorted.begin(), sorted.end());
        return std::adjacent_find(sorted.begin(), sorted.end()) == sorted.end() && sorted.size() == owned.size();
    }
};

void dns_sd_registration_lifetime() {
    const std::vector<std::pair<std::wstring, std::wstring>> txt{{L"v", L"2"}};
    {
        // Registered and then deregistered: each instance freed once.
        FakeDns dns;
        {
            const win::DnsSdAdvertiser advertiser(L"Probe", 45443, txt, {1, 2}, dns.api());
            check(advertiser.interfaces() == std::vector<std::uint32_t>{1, 2});
        }
        check(dns.registered == 2 && dns.deregistered == 2 && dns.cancelled == 0);
        check(dns.freed_once_each());
    }
    {
        // Not done within the wait: cancelled. A completion that raced the
        // cancel is deregistered, never left advertising.
        FakeDns dns;
        dns.on_register = FakeDns::OnRegister::stay_pending;
        dns.on_cancel = FakeDns::OnCancel::raced_success;
        {
            const win::DnsSdAdvertiser advertiser(L"Probe", 45443, txt, {1}, dns.api());
            check(advertiser.interfaces().empty());
            check(dns.cancelled == 1 && dns.deregistered == 1);
        }
        check(dns.deregistered == 1 && dns.freed_once_each());
    }
    {
        // Cancelled in time: nothing to deregister.
        FakeDns dns;
        dns.on_register = FakeDns::OnRegister::stay_pending;
        {
            const win::DnsSdAdvertiser advertiser(L"Probe", 45443, txt, {1}, dns.api());
            check(advertiser.interfaces().empty() && dns.cancelled == 1);
        }
        check(dns.deregistered == 0 && dns.freed_once_each());
    }
    {
        // A throw part-way through the constructor deregisters what it had
        // already registered.
        FakeDns dns;
        dns.fail_construct_at = 1;
        check(!error_of([&] { win::DnsSdAdvertiser advertiser(L"Probe", 45443, txt, {1, 2}, dns.api()); }).empty());
        check(dns.registered == 1 && dns.deregistered == 1 && dns.freed_once_each());
    }
}

// ---- pipe name squatting (Task 9 fix M6) ----------------------------------------

// A pipe server that cannot be created (another process holds the name) is
// retried with a 1 s backoff doubling to 30 s, reported once per run of
// failures, and never stops the service; stopping ends the retries.
void pipe_retry_backs_off_and_reports_once() {
    int serves = 0;
    int reports = 0;
    std::vector<std::chrono::milliseconds> waits;
    // Fails five times (the name is held), then serves until stopped.
    win::detail::serve_pipe_with_retry(
        [&] {
            if (++serves <= 5) throw std::runtime_error("pipe name unavailable");
        },
        [&](const std::chrono::milliseconds delay) {
            waits.push_back(delay);
            return false;
        },
        [&] { ++reports; });
    check(serves == 6 && reports == 1);
    check(waits == std::vector<std::chrono::milliseconds>{std::chrono::seconds{1}, std::chrono::seconds{2},
                                                          std::chrono::seconds{4}, std::chrono::seconds{8},
                                                          std::chrono::seconds{16}});
    // Stopping during a wait ends it with no further attempt.
    serves = 0;
    reports = 0;
    win::detail::serve_pipe_with_retry([&] {
        ++serves;
        throw std::runtime_error("pipe name unavailable");
    }, [&](std::chrono::milliseconds) { return serves == 3; }, [&] { ++reports; });
    check(serves == 3 && reports == 1);
    // The real squat: a server holding the name makes a second one fail.
    const auto name = unique_pipe(L"Squat");
    const auto me = win::OwnedSid::current_user();
    const win::SecurePipeServer squatter(name, {me.get()});
    check(!error_of([&] { const win::SecurePipeServer second(name, {me.get()}); }).empty());
}

// ---- event source registration (Task 9 fix M2) -----------------------------------

// The undo of a newly created event source key is registered before any of
// its values is written, so a failure after the create cannot leave it
// behind; an existing key registers none. Run under HKCU (a scratch key),
// never HKLM.
void event_source_undo_registered_at_create() {
    const auto scratch = L"Software\\LanPilot.Probe." + std::to_wstring(GetCurrentProcessId());
    const auto path = scratch + L"\\Source";
    const auto values = [&] {
        HKEY key{};
        if (RegOpenKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return -1;
        DWORD count{};
        const auto status =
            RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &count, nullptr, nullptr,
                             nullptr, nullptr);
        RegCloseKey(key);
        return status == ERROR_SUCCESS ? static_cast<int>(count) : -1;
    };
    struct Cleanup {
        std::wstring key;
        ~Cleanup() {
            RegDeleteTreeW(HKEY_CURRENT_USER, key.c_str());
            RegDeleteKeyW(HKEY_CURRENT_USER, key.c_str());
        }
    } cleanup{scratch};
    int undo = 0;
    int values_at_undo = -2;
    win::detail::register_event_source_key(HKEY_CURRENT_USER, path, [&] {
        ++undo;
        values_at_undo = values();
    });
    check(undo == 1 && values_at_undo == 0);
    check(values() >= 1);
    // Already there: nothing to undo.
    win::detail::register_event_source_key(HKEY_CURRENT_USER, path, [&] { ++undo; });
    check(undo == 1);
    // A failure in the undo registration itself still fails the call.
    check(RegDeleteKeyW(HKEY_CURRENT_USER, path.c_str()) == ERROR_SUCCESS);
    check(!error_of([&] {
              win::detail::register_event_source_key(HKEY_CURRENT_USER, path,
                                                     [] { throw std::runtime_error("injected failure"); });
          }).empty());
    // ... and removes the key it created, since nothing else will.
    check(values() == -1);
}

// ---- the protected program folder (Task 9 fix I2) --------------------------------

void program_folder() {
    const auto production = win::detail::production_service_names();
    const auto test = win::detail::test_service_names();
    check(production.program_directory == L"host" && test.program_directory == L"host-test");
    const auto folder = win::host_program_directory();
    check(folder.filename() == L"host" && folder.parent_path().filename() == L"LanPilot");
    check(win::host_program_directory(L"host-test").parent_path() == folder.parent_path());
    // The tray and the helper trust only the copy there, never one beside
    // themselves.
    const auto expected = win::consent_server_expectation();
    check(expected.image_name == L"rwn-desktop-agent.exe" && expected.directory == folder);
    check(expected.user == win::OwnedSid::well_known(WinLocalSystemSid));
    check(expected.directory != own_executable().parent_path());
    // This build folder is the user's: a service or helper started from it
    // would refuse to run.
    check(!win::detail::own_image_failure().empty());
    // The owners the service accepts: SYSTEM, Administrators, TrustedInstaller.
    check(win::detail::program_directory_owners().size() == 3U);
    // The service and helper would refuse a runtime outside a protected folder.
    check(!win::detail::program_directory_failure(own_executable().parent_path(),
                                                  win::detail::program_directory_owners())
               .empty());
}

// Elevated only: adds (replacing any of that name) an inbound TCP 45443,45444
// rule as an older version left it.
void plant_rule(const std::wstring& name, const long profiles, const wchar_t* const description,
                const wchar_t* const interface_types) {
    using Microsoft::WRL::ComPtr;
    constexpr CLSID policy_clsid{0xe2b3c97f, 0x6ae1, 0x41ac, {0x81, 0x7a, 0xf6, 0xf9, 0x21, 0x66, 0xd7, 0xdd}};
    constexpr CLSID rule_clsid{0x2c5bc43e, 0x3369, 0x4c33, {0xab, 0x0c, 0xbe, 0x94, 0x69, 0x67, 0x7a, 0xf4}};
    const auto initialized = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    {
        ComPtr<INetFwPolicy2> policy;
        check(SUCCEEDED(CoCreateInstance(policy_clsid, nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2),
                                         reinterpret_cast<void**>(policy.GetAddressOf()))));
        ComPtr<INetFwRules> rules;
        check(SUCCEEDED(policy->get_Rules(&rules)));
        BSTR bname = SysAllocString(name.c_str());
        for (int count = 0; count < 16; ++count) {
            ComPtr<INetFwRule> existing;
            if (FAILED(rules->Item(bname, &existing)) || !existing) break;
            check(SUCCEEDED(rules->Remove(bname)));
        }
        ComPtr<INetFwRule> rule;
        check(SUCCEEDED(CoCreateInstance(rule_clsid, nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwRule),
                                         reinterpret_cast<void**>(rule.GetAddressOf()))));
        BSTR text = SysAllocString(description);
        BSTR ports = SysAllocString(L"45443,45444");
        BSTR types = SysAllocString(interface_types);
        check(SUCCEEDED(rule->put_Name(bname)) && SUCCEEDED(rule->put_Description(text)) &&
              SUCCEEDED(rule->put_Protocol(NET_FW_IP_PROTOCOL_TCP)) && SUCCEEDED(rule->put_LocalPorts(ports)) &&
              SUCCEEDED(rule->put_InterfaceTypes(types)) && SUCCEEDED(rule->put_Profiles(profiles)) &&
              SUCCEEDED(rule->put_Action(NET_FW_ACTION_ALLOW)) && SUCCEEDED(rule->put_Enabled(VARIANT_TRUE)) &&
              SUCCEEDED(rules->Add(rule.Get())));
        SysFreeString(types);
        SysFreeString(ports);
        SysFreeString(text);
        SysFreeString(bname);
    }
    if (SUCCEEDED(initialized)) CoUninitialize();
}

int elevated_checks(const std::filesystem::path& agent) {
    if (!elevated()) {
        std::cout << "[SKIP] host service install: requires an elevated (administrator) process\n";
        return 77;
    }
    if (service_state(L"LanPilotHost")) {
        std::cout << "[SKIP] host service install: the production LanPilotHost service is installed\n";
        return 77;
    }
    check(agent.is_absolute() && std::filesystem::is_regular_file(agent));
    const auto names = win::detail::test_service_names();
    const auto program = win::host_program_directory(names.program_directory);
    const auto owners = win::detail::program_directory_owners();
    // Leftovers of an interrupted run. Read the SAS policy only afterwards:
    // a leftover test service still holds it raised until it is removed.
    static_cast<void>(run(agent, L"--uninstall-service --test-instance"));
    check(!std::filesystem::exists(program));
    const auto sas_before = sas_policy();

    // R9.5: a failed install rolls back everything it created, the copied
    // program folder included.
    for (const auto* failing : {"program_files", "event_source", "service", "sas", "firewall"}) {
        check(!error_of([&] {
                  win::detail::install_host_service(agent, names, [&](const std::string_view step) {
                      if (step == failing) throw std::runtime_error("injected failure");
                  });
              }).empty());
        check(wait_gone(names.service, std::chrono::seconds{10}));
        check(!event_source_registered(names.event_source));
        check(!read_rule(names.firewall_rule).present);
        check(!read_rule(names.firewall_legacy_tailscale_rule).present);
        check(!std::filesystem::exists(program));
        check(sas_policy() == sas_before);
    }

    // Install twice (idempotent), then the service runs within 10 s.
    auto installed = run(agent, L"--install-service --test-instance");
    check(installed.exit_code == 0);
    installed = run(agent, L"--install-service --test-instance");
    check(installed.exit_code == 0);
    check(wait_running(names.service, std::chrono::seconds{10}));

    // Plan 2 Task 6: a failed upgrade over the running service rolls back
    // and starts the previous one again; it is never left stopped.
    for (const auto* failing : {"stopped", "program_files", "firewall"}) {
        check(!error_of([&] {
                  win::detail::install_host_service(agent, names, [&](const std::string_view step) {
                      if (step == failing) throw std::runtime_error("injected failure");
                  });
              }).empty());
        check(wait_running(names.service, std::chrono::seconds{30}));
    }
    // I2: registered from the protected copy, not from the build folder.
    check(service_binary_path(names.service) ==
          L"\"" + (program / L"rwn-desktop-agent.exe").wstring() + L"\" --service test");
    check(win::detail::program_directory_failure(program, owners).empty());
    check(win::detail::program_file_failure(program / L"rwn-desktop-agent.exe", owners).empty());
    check(event_source_registered(names.event_source));
    check(sas_policy().has_value() && (*sas_policy() & 1U) == 1U);
    const auto rule = read_rule(names.firewall_rule);
    check(rule.present && rule.protocol == NET_FW_IP_PROTOCOL_TCP && rule.ports == L"45443,45444" &&
          rule.profiles == NET_FW_PROFILE2_ALL && rule.direction == NET_FW_RULE_DIR_IN &&
          rule.action == NET_FW_ACTION_ALLOW && rule.enabled && rule.remote_ports == L"*");
    // Every profile and interface now: the Tailscale-only rule of older
    // versions is never created (and is removed when found).
    check(!read_rule(names.firewall_legacy_tailscale_rule).present);

    // Review: a failed upgrade puts the previous rules back exactly, not the
    // new every-profile rule: here an older version's Private-only rule and
    // its interface-limited rule. A good install then replaces both again.
    plant_rule(names.firewall_rule, NET_FW_PROFILE2_PRIVATE, L"LanPilot older rule", L"LAN");
    plant_rule(names.firewall_legacy_tailscale_rule, NET_FW_PROFILE2_PRIVATE | NET_FW_PROFILE2_PUBLIC,
               L"LanPilot older Tailscale rule", L"RemoteAccess");
    const auto planted_rule = read_rule(names.firewall_rule);
    const auto planted_legacy = read_rule(names.firewall_legacy_tailscale_rule);
    check(!error_of([&] {
              win::detail::install_host_service(agent, names, [&](const std::string_view step) {
                  if (step == "firewall") throw std::runtime_error("injected failure");
              });
          }).empty());
    check(wait_running(names.service, std::chrono::seconds{30}));
    check(read_rule(names.firewall_rule) == planted_rule && planted_rule.profiles == NET_FW_PROFILE2_PRIVATE &&
          planted_rule.description == L"LanPilot older rule" &&
          // Windows stores the type it was given as "LAN" in its own case.
          _wcsicmp(planted_rule.interface_types.c_str(), L"LAN") == 0);
    check(read_rule(names.firewall_legacy_tailscale_rule) == planted_legacy && planted_legacy.present &&
          planted_legacy.interface_types == L"RemoteAccess");
    check(run(agent, L"--install-service --test-instance").exit_code == 0);
    check(read_rule(names.firewall_rule).profiles == NET_FW_PROFILE2_ALL);
    check(!read_rule(names.firewall_legacy_tailscale_rule).present);

    // The interactive administrator at the console may manage it.
    const auto listed = run(agent, L"--host-admin --test-instance list");
    std::cout << "host-admin list: " << listed.output << '\n';
    check(listed.exit_code == 0 && listed.output == "[]");
    check(run(agent, L"--host-admin --test-instance hosting").output == "1");

    // Stop and uninstall, twice (idempotent); everything but the data is gone.
    check(run(agent, L"--uninstall-service --test-instance").exit_code == 0);
    check(run(agent, L"--uninstall-service --test-instance").exit_code == 0);
    check(!std::filesystem::exists(program));
    check(wait_gone(names.service, std::chrono::seconds{10}));
    check(!event_source_registered(names.event_source));
    check(!read_rule(names.firewall_rule).present);
    check(!read_rule(names.firewall_legacy_tailscale_rule).present);
    check(sas_policy() == sas_before);
    std::cout << "host_service_elevated=PASS rollback=5 install_idempotent=1 running_within_10s=1 "
                 "protected_program_folder=1 admin_list_empty=1 uninstall_idempotent=1 failed_upgrade_restarts=1 "
                 "failed_upgrade_restores_rules=1\n";
    return 0;
}

}  // namespace

// Review: a rollback never leaves the old rule removed with nothing in its
// place. Every rule object is built before anything is removed; a failed
// build changes nothing, and a failed Add falls back to the standard rule.
// A fake rule store records the order.
void firewall_restore_order() {
    std::vector<std::string> log;
    bool fail_build = false, fail_add = false, fail_fallback = false;
    const auto restore = [&](const std::size_t rules, const bool fallback) {
        log.clear();
        return error_of([&] {
            win::detail::restore_firewall_rule(
                [&] {
                    std::vector<std::function<void()>> adds;
                    for (std::size_t at = 0; at < rules; ++at) {
                        if (fail_build && at == rules - 1) throw std::runtime_error("build failed");
                        log.push_back("build " + std::to_string(at));
                        adds.push_back([&log, &fail_add, at] {
                            if (fail_add && at == 1) throw std::runtime_error("add failed");
                            log.push_back("add " + std::to_string(at));
                        });
                    }
                    return adds;
                },
                [&] { log.push_back("remove"); },
                fallback ? std::function<void()>([&] {
                    if (fail_fallback) throw std::runtime_error("fallback failed");
                    log.push_back("standard");
                })
                         : std::function<void()>{});
        });
    };
    check(restore(2, true).empty());
    check((log == std::vector<std::string>{"build 0", "build 1", "remove", "add 0", "add 1"}));
    // No rule before: only removed.
    check(restore(0, true).empty() && (log == std::vector<std::string>{"remove"}));
    // A build that fails removes nothing.
    fail_build = true;
    check(!restore(2, true).empty() && (log == std::vector<std::string>{"build 0"}));
    fail_build = false;
    // An Add that fails: removed again, then the standard rule, and the
    // failure is still reported.
    fail_add = true;
    check(!restore(2, true).empty());
    check((log == std::vector<std::string>{"build 0", "build 1", "remove", "add 0", "remove", "standard"}));
    // Without a fallback (the legacy rule) what was added stays.
    check(!restore(2, false).empty());
    check((log == std::vector<std::string>{"build 0", "build 1", "remove", "add 0"}));
    // A failing fallback still reports the Add failure.
    fail_fallback = true;
    check(restore(2, true) == "add failed");
}

// Review: a failed install puts the firewall rules back exactly as they
// were. Without changing the firewall, every existing rule is read, rebuilt
// as a new (never added) rule object from what was read, and read again:
// each property must come back the same.
void firewall_rules_round_trip() {
    const auto [checked, failure] = win::detail::firewall_rule_round_trip(4096);
    if (!failure.empty()) throw ProbeFailure("firewall rule did not round-trip: " + failure);
    check(checked > 0);
    std::cout << "firewall rules round-tripped: " << checked << '\n';
}

int main(const int argc, char** argv) {
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--elevated") return elevated_checks(argv[2]);
        if (argc != 1) {
            std::cerr << "usage: rwn-host-service-probe [--elevated <rwn-desktop-agent.exe>]\n";
            return 64;
        }
        const auto stage = [](const char* name, void (*action)()) {
            try {
                action();
            } catch (const std::exception& error) {
                throw ProbeFailure(std::string(name) + ": " + error.what());
            }
        };
        stage("fixed strings", fixed_strings);
        stage("management pipe", management_pipe);
        stage("helper pipe policy", helper_pipe_policy);
        stage("desktop following", desktop_following);
        stage("program folder", program_folder);
        stage("event source undo", event_source_undo_registered_at_create);
        stage("DNS-SD registration lifetime", dns_sd_registration_lifetime);
        stage("pipe retry", pipe_retry_backs_off_and_reports_once);
        stage("firewall rule round trip", firewall_rules_round_trip);
        stage("firewall restore order", firewall_restore_order);
        std::cout << "host_service_probe=PASS fixed_strings=1 management_console_only=1 "
                     "helper_policy_over_pipe=1 desktop_following=1 program_folder=1 "
                     "event_source_undo_at_create=1 dns_sd_lifetime=1 pipe_retry=1 firewall_round_trip=1 firewall_restore_order=1\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "host service probe: " << error.what() << '\n';
        return 1;
    }
}
