// Probe for the consent pipe (secure_pipe) and the tray prompt (host_tray).
//
//   (no arguments)  ACL, round trip, session id, first-instance, frame cap,
//                   timeouts and the server-process check. Prints
//                   secure_pipe=PASS.
//   --tray-prompt [--visible]
//                   Drives a fixture tray child through a real consent pipe:
//                   prompt styles, no activation or focus, stray clicks in
//                   the first 750 ms ignored, no keyboard accept, click
//                   accept / always accept / decline, 30 s style countdown
//                   (shortened), no stacking, controlled bar and Disconnect,
//                   single instance, and (Task 5) labels named from
//                   strings.hpp, the keyboard only after a click on the
//                   window (focus on 拒絕/取消, Enter never answers, no key
//                   approves a pairing), the bar's drag and a 中斷 that
//                   ends the session within 1 s, and a server that fails the process
//                   check being ignored. The tray runs on a private desktop,
//                   so nothing appears on the user's screen; --visible runs
//                   it on the interactive desktop instead. Prints
//                   consent_tray=PASS.
//   --fake-consent --visible [--pairing | --bar] [--capture <file.bmp>]
//                   Manual check, visible by design (hence the required
//                   --visible): serves \\.\pipe\LanPilot.Consent.<own
//                   session> for this user and sends one request (--bar: a
//                   session-started notice instead) to whichever tray
//                   connects within 60 s, then prints the reply. With
//                   --capture it reports the window's styles, saves an image
//                   of it and hangs up at once.
//   --fixture-tray <pipe> <mutex> <countdown-seconds> match|system
//                   Internal: the tray UI compiled with LANPILOT_TEST_FIXTURES,
//                   accepting a server that is this probe running as this
//                   user (match) or only one running as SYSTEM (system).
#include "rwn/host/consent_wire.hpp"
#include "rwn/platform/windows/host_install.hpp"
#include "rwn/platform/windows/secure_pipe.hpp"
#include "../viewer/host_tray.hpp"
#include "../viewer/ui/strings.hpp"

#include <aclapi.h>
#include <sddl.h>
#include <imm.h>
#include <ole2.h>  // before oleacc.h: WIN32_LEAN_AND_MEAN leaves out the OLE types it needs
#include <oleacc.h>
#include <shellapi.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cwchar>
#include <cwctype>
#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <variant>
#include <vector>

namespace {

namespace host = rwn::host;
namespace win = rwn::platform::windows;
using namespace std::chrono_literals;

void check(const bool condition, const char* what) {
    if (!condition) throw std::runtime_error(std::string("check failed: ") + what);
}

template <typename Exception, typename Function>
void check_throws(Function&& function, const char* what) {
    try {
        function();
    } catch (const Exception&) {
        return;
    }
    throw std::runtime_error(std::string("expected exception: ") + what);
}

std::wstring unique_pipe_name(const std::wstring_view tag) {
    static std::atomic_uint counter{};
    return L"\\\\.\\pipe\\LanPilot.Probe." + std::wstring(tag) + L"." +
           std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(++counter);
}

std::filesystem::path own_image() {
    std::wstring buffer(32768, L'\0');
    const auto size = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (size == 0 || size >= buffer.size()) throw std::runtime_error("own image path unavailable");
    buffer.resize(size);
    return buffer;
}

DWORD own_session() {
    DWORD session{};
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session))
        throw std::runtime_error("own session unavailable");
    return session;
}

struct Handle {
    HANDLE value{INVALID_HANDLE_VALUE};
    explicit Handle(const HANDLE h = INVALID_HANDLE_VALUE) : value(h) {}
    ~Handle() {
        if (value != INVALID_HANDLE_VALUE && value != nullptr) CloseHandle(value);
    }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};

// Client-side view of a pipe's DACL, read through a raw client handle that
// asks only for READ_CONTROL. Opening it connects to the pending instance;
// the caller's accept() then returns a pipe whose client has gone.
struct AceView {
    win::OwnedSid sid;
    ACCESS_MASK mask{};
};
struct DaclView {
    bool is_protected{};
    std::vector<AceView> aces;
};
DaclView pipe_dacl(const std::wstring& name) {
    Handle client(CreateFileW(name.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, 0, nullptr,
                              OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
    check(client.value != INVALID_HANDLE_VALUE, "raw client opens the pipe for READ_CONTROL");
    PACL dacl{};
    PSECURITY_DESCRIPTOR descriptor{};
    check(GetSecurityInfo(client.value, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl,
                          nullptr, &descriptor) == ERROR_SUCCESS,
          "pipe DACL readable");
    const std::unique_ptr<void, decltype(&LocalFree)> held(descriptor, LocalFree);
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision{};
    check(GetSecurityDescriptorControl(descriptor, &control, &revision) != 0, "descriptor control");
    DaclView view{.is_protected = (control & SE_DACL_PROTECTED) != 0, .aces = {}};
    check(dacl != nullptr, "pipe has a DACL");
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        void* entry{};
        check(GetAce(dacl, i, &entry) != 0, "ACE readable");
        const auto* header = static_cast<const ACE_HEADER*>(entry);
        check(header->AceType == ACCESS_ALLOWED_ACE_TYPE, "only allow ACEs");
        auto* allowed = static_cast<ACCESS_ALLOWED_ACE*>(entry);
        view.aces.push_back({win::OwnedSid(&allowed->SidStart), allowed->Mask});
    }
    DWORD flags{}, out_size{}, in_size{}, instances{};
    check(GetNamedPipeInfo(client.value, &flags, &out_size, &in_size, &instances) != 0, "pipe info");
    check((flags & PIPE_TYPE_MESSAGE) != 0 && (flags & PIPE_SERVER_END) == 0, "client end of a message pipe");
    check(out_size == win::secure_pipe_default_message_bytes && in_size == win::secure_pipe_default_message_bytes,
          "pipe buffers are the frame cap");
    return view;
}

std::pair<std::unique_ptr<win::SecurePipe>, std::unique_ptr<win::SecurePipe>> connected_pair(
    win::SecurePipeServer& server, const std::wstring& name) {
    std::unique_ptr<win::SecurePipe> client;
    std::thread connector([&] { client = win::connect_secure_pipe(name, 5s); });
    auto accepted = server.accept(5s);
    connector.join();
    check(accepted != nullptr && client != nullptr, "server accepts its own connection");
    return {std::move(accepted), std::move(client)};
}

std::vector<std::byte> bytes_of(const std::size_t size, const std::byte value) {
    return std::vector<std::byte>(size, value);
}

int secure_pipe_probe() {
    try {
        static_cast<void>(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
        const auto me = win::OwnedSid::current_user();
        const auto system = win::OwnedSid::well_known(WinLocalSystemSid);
        const auto everyone = win::OwnedSid::well_known(WinWorldSid);
        const auto authenticated = win::OwnedSid::well_known(WinAuthenticatedUserSid);
        const auto self_session = own_session();

        check(win::consent_pipe_name(3) == L"\\\\.\\pipe\\LanPilot.Consent.3", "consent pipe name");
        check(host::consent_prompt_timeout == 30s, "consent prompt times out after 30 s");

        // R7.1 DACL: exactly the allowed SIDs, protected, no broad groups.
        // Only the creating identity may add pipe instances.
        {
            const auto name = unique_pipe_name(L"Dacl");
            win::SecurePipeServer server(name, {system.get(), me.get()});
            const auto view = pipe_dacl(name);
            check(view.is_protected, "DACL is protected");
            check(view.aces.size() == 2U, "one ACE per allowed SID");
            bool saw_me{}, saw_system{};
            for (const auto& ace : view.aces) {
                check(!(ace.sid == everyone) && !(ace.sid == authenticated), "no Everyone or Authenticated Users");
                check((ace.mask & (GENERIC_ALL | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER)) == 0,
                      "no generic, DAC or owner rights");
                if (ace.sid == me) {
                    saw_me = true;
                    check((ace.mask & FILE_CREATE_PIPE_INSTANCE) != 0, "creator may add instances");
                } else if (ace.sid == system) {
                    saw_system = true;
                    check((ace.mask & FILE_CREATE_PIPE_INSTANCE) == 0, "other allowed SIDs may not add instances");
                } else {
                    check(false, "only allowed SIDs appear");
                }
                check((ace.mask & (FILE_READ_DATA | FILE_WRITE_DATA)) == (FILE_READ_DATA | FILE_WRITE_DATA),
                      "allowed SIDs can read and write");
            }
            check(saw_me && saw_system, "both allowed SIDs present");
            // The raw client above connected and already left: it is not
            // handed out, and the instance listens again.
            check(server.accept(500ms) == nullptr, "departed client is not accepted");
            auto [accepted, client] = connected_pair(server, name);
            check(accepted && client, "server listens again after a departed client");
        }

        // Broad or malformed allow lists are refused before any pipe exists.
        check_throws<std::invalid_argument>(
            [&] { win::SecurePipeServer bad(unique_pipe_name(L"Broad"), {everyone.get()}); }, "Everyone refused");
        check_throws<std::invalid_argument>(
            [&] { win::SecurePipeServer bad(unique_pipe_name(L"Broad"), {me.get(), authenticated.get()}); },
            "Authenticated Users refused");
        check_throws<std::invalid_argument>(
            [&] { win::SecurePipeServer bad(unique_pipe_name(L"Empty"), {}); }, "empty allow list refused");
        check_throws<std::invalid_argument>(
            [&] { win::SecurePipeServer bad(unique_pipe_name(L"Twice"), {me.get(), me.get()}); },
            "duplicate SIDs refused");
        for (const std::wstring& bad_name : {std::wstring(L"LanPilot.Consent.1"), std::wstring(L"\\\\host\\pipe\\x"),
                                            std::wstring(L"\\\\.\\pipe\\"), std::wstring(L"\\\\.\\pipe\\a\\b"),
                                            L"\\\\.\\pipe\\" + std::wstring(201, L'a')})
            check_throws<std::invalid_argument>([&] { win::SecurePipeServer bad(bad_name, {me.get()}); },
                                                "malformed pipe name refused");

        // Round trip, session id and server process id on a pipe that allows
        // only the current user.
        const auto name = unique_pipe_name(L"RoundTrip");
        win::SecurePipeServer server(name, {me.get()});
        // R7.1 first instance: a second server for the same name fails.
        check_throws<std::system_error>([&] { win::SecurePipeServer second(name, {me.get()}); },
                                        "second server instance with the same name");
        {
            auto [accepted, client] = connected_pair(server, name);
            check(accepted->client_session_id() == self_session, "client_session_id is this session");
            check(client->server_process_id() == GetCurrentProcessId(), "server_process_id is this process");
            check(accepted->client_process_id() == GetCurrentProcessId(), "client_process_id is this process");
            // The server listens on a new instance while this one is in use,
            // so the name never lapses for a squatter to take.
            {
                auto [second_accepted, second_client] = connected_pair(server, name);
                check(second_accepted && second_client, "second client while the first is connected");
            }

            const host::ConsentRequest request{.id = 42, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}};
            accepted->write(host::encode_consent_message(request));
            const auto received = client->read(2s);
            check(received.has_value(), "client receives the request");
            check(host::decode_consent_request(*received) == request, "request round-trips");
            const host::ConsentReply reply{.id = 42, .accept = true, .always_accept = true};
            client->write(host::encode_consent_message(reply));
            const auto answered = accepted->read(2s);
            check(answered.has_value() && host::decode_consent_reply(*answered) == reply, "reply round-trips");

            // A read timeout loses nothing: the next message still arrives.
            const auto before = std::chrono::steady_clock::now();
            check(!accepted->read(150ms).has_value(), "read times out with no data");
            const auto waited = std::chrono::steady_clock::now() - before;
            check(waited >= 140ms && waited < 2s, "read timeout is honoured");
            client->write(host::encode_consent_message(reply));
            check(accepted->read(2s).has_value(), "message after a timeout is delivered");

            // Frames at the cap pass; over the cap the writer refuses locally.
            client->write(bytes_of(win::secure_pipe_default_message_bytes, std::byte{1}));
            const auto full = accepted->read(2s);
            check(full && full->size() == win::secure_pipe_default_message_bytes, "512-byte message passes");
            check_throws<std::invalid_argument>(
                [&] { client->write(bytes_of(win::secure_pipe_default_message_bytes + 1U, std::byte{1})); },
                "writer refuses a message over the cap");
            check_throws<std::invalid_argument>([&] { client->write({}); }, "writer refuses an empty message");

            // The client leaves: the server's next read reports it.
            client.reset();
            check_throws<std::runtime_error>([&] { static_cast<void>(accepted->read(2s)); },
                                             "read after the client closed fails");
        }

        // An oversize frame from a raw (non-cooperating) client is refused by
        // the bounded read, and the pipe is unusable afterwards.
        {
            std::atomic_bool wrote{};
            std::thread attacker([&] {
                Handle raw(CreateFileW(name.c_str(), FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE, 0, nullptr,
                                       OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
                if (raw.value == INVALID_HANDLE_VALUE) return;
                const auto big = bytes_of(win::secure_pipe_default_message_bytes + 88U, std::byte{7});
                DWORD written{};
                wrote = WriteFile(raw.value, big.data(), static_cast<DWORD>(big.size()), &written, nullptr) != 0;
            });
            auto accepted = server.accept(5s);
            check(accepted != nullptr, "raw oversize client accepted");
            check_throws<std::length_error>([&] { static_cast<void>(accepted->read(2s)); },
                                            "oversize frame refused by the bounded read");
            check_throws<std::runtime_error>([&] { static_cast<void>(accepted->read(100ms)); },
                                             "pipe stays failed after an oversize frame");
            accepted.reset();
            attacker.join();
        }

        // A pipe that does not allow this user denies its connection.
        {
            const auto denied_name = unique_pipe_name(L"Denied");
            win::SecurePipeServer denied(denied_name, {system.get()});
            try {
                static_cast<void>(win::connect_secure_pipe(denied_name, 1s));
                check(false, "connection to a SYSTEM-only pipe must fail");
            } catch (const std::system_error& error) {
                check(error.code().value() == ERROR_ACCESS_DENIED, "SYSTEM-only pipe denies this user");
            }
        }

        // connect_secure_pipe honours its timeout when nobody serves the name.
        {
            const auto before = std::chrono::steady_clock::now();
            check(win::connect_secure_pipe(unique_pipe_name(L"Absent"), 300ms) == nullptr, "absent pipe times out");
            const auto waited = std::chrono::steady_clock::now() - before;
            check(waited >= 250ms && waited < 3s, "connect timeout is honoured");
        }
        // accept honours its timeout when nobody connects.
        {
            const auto before = std::chrono::steady_clock::now();
            check(server.accept(200ms) == nullptr, "accept times out");
            check(std::chrono::steady_clock::now() - before < 3s, "accept timeout is honoured");
        }

        // R7.3 seam: the server-process check compares image name, directory
        // and token user. Here the server is this probe, running as this user.
        {
            const auto image = own_image();
            auto [accepted, client] = connected_pair(server, name);
            const auto expect = [&](std::wstring image_name, std::filesystem::path directory, win::OwnedSid user) {
                return win::pipe_server_matches(
                    *client, win::PipeServerExpectation{std::move(image_name), std::move(directory), std::move(user)});
            };
            check(expect(image.filename().wstring(), image.parent_path(), me), "matching server is accepted");
            auto upper = image.filename().wstring();
            std::ranges::transform(upper, upper.begin(), [](const wchar_t c) { return static_cast<wchar_t>(towupper(c)); });
            check(expect(upper, image.parent_path() / L".", me),
                  "name compared without case, directory by identity, not spelling");
            check(!expect(image.filename().wstring(), image.parent_path(), system),
                  "server not running as SYSTEM is ignored");
            check(!expect(L"rwn-desktop-agent.exe", image.parent_path(), me), "wrong image name is ignored");
            const auto other_directory = std::filesystem::temp_directory_path();
            check(!expect(image.filename().wstring(), other_directory, me), "wrong directory is ignored");
            check(!expect(L"rwn-desktop-agent.exe", image.parent_path(), system),
                  "the production expectation ignores this probe");
            check(!win::pipe_server_matches(*client, win::consent_server_expectation()),
                  "consent_server_expectation ignores this probe");
            // The expectation the tray uses: rwn-desktop-agent.exe in the
            // service's protected program folder (Task 9 fix I2), not beside
            // the tray, running as SYSTEM.
            const auto production = win::consent_server_expectation();
            check(production.image_name == L"rwn-desktop-agent.exe", "production image name");
            check(production.directory == win::host_program_directory(),
                  "production directory is the protected program folder");
            check(production.directory != image.parent_path(), "production directory is not the tray's own");
            check(production.user == system, "production server user is SYSTEM");
        }

        // R7.2 helper: building the consent pipe's allow list needs
        // WTSQueryUserToken, which only SYSTEM may call. Anyone else fails.
        if (!(me == system)) {
            check_throws<std::system_error>([&] { static_cast<void>(win::consent_pipe_allowed_sids(self_session)); },
                                            "allowed SIDs need SYSTEM");
        }

        // allow_process_verification grants exactly the query rights the
        // tray needs on this process and its token.
        {
            const auto guests = win::OwnedSid::well_known(WinBuiltinGuestsSid);
            win::allow_process_verification(guests);
            const auto granted = [&](const HANDLE object, const ACCESS_MASK wanted) {
                PACL dacl{};
                PSECURITY_DESCRIPTOR descriptor{};
                if (GetSecurityInfo(object, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl,
                                    nullptr, &descriptor) != ERROR_SUCCESS)
                    return false;
                const std::unique_ptr<void, decltype(&LocalFree)> held(descriptor, LocalFree);
                for (DWORD i = 0; dacl && i < dacl->AceCount; ++i) {
                    void* entry{};
                    if (!GetAce(dacl, i, &entry) || static_cast<ACE_HEADER*>(entry)->AceType != ACCESS_ALLOWED_ACE_TYPE)
                        continue;
                    auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(entry);
                    if (EqualSid(&ace->SidStart, guests.get()))
                        return (ace->Mask & wanted) == wanted && (ace->Mask & ~(wanted | SYNCHRONIZE)) == 0;
                }
                return false;
            };
            check(granted(GetCurrentProcess(), PROCESS_QUERY_LIMITED_INFORMATION), "process grants query only");
            HANDLE token{};
            check(OpenProcessToken(GetCurrentProcess(), READ_CONTROL, &token) != 0, "own token");
            const Handle held(token);
            check(granted(token, TOKEN_QUERY), "token grants query only");
        }

        std::cout << "secure_pipe=PASS dacl=allowed_only protected=1 first_instance=1 remote_clients=rejected "
                     "client_session=self server_process=self frame_cap=512 oversize_rejected=1 "
                     "server_check=image+directory+token_user\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "secure_pipe=FAIL " << error.what() << '\n';
        return 1;
    }
}

// ---- --tray-prompt ---------------------------------------------------------

// A desktop of its own for the fixture tray, so the test never puts a window
// on the user's screen: created and made this thread's desktop on
// construction; the thread returns to its own desktop and the desktop is
// closed on destruction (after the children on it are gone).
class PrivateDesktop {
public:
    PrivateDesktop() {
        name_ = L"LanPilotProbe." + std::to_wstring(GetCurrentProcessId());
        original_ = GetThreadDesktop(GetCurrentThreadId());
        desktop_ = CreateDesktopW(name_.c_str(), nullptr, nullptr, 0,
                                  DESKTOP_CREATEWINDOW | DESKTOP_CREATEMENU | DESKTOP_READOBJECTS |
                                      DESKTOP_WRITEOBJECTS | DESKTOP_ENUMERATE | DESKTOP_HOOKCONTROL | READ_CONTROL,
                                  nullptr);
        if (!desktop_) throw std::runtime_error("private desktop unavailable");
        if (!SetThreadDesktop(desktop_)) {
            CloseDesktop(desktop_);
            throw std::runtime_error("private desktop cannot be entered");
        }
        std::wstring station(256, L'\0');
        DWORD needed{};
        if (!GetUserObjectInformationW(GetProcessWindowStation(), UOI_NAME, station.data(),
                                       static_cast<DWORD>(station.size() * sizeof(wchar_t)), &needed))
            throw std::runtime_error("window station name unavailable");
        station.resize(std::wcslen(station.c_str()));
        qualified_ = station + L"\\" + name_;
    }
    ~PrivateDesktop() {
        SetThreadDesktop(original_);
        CloseDesktop(desktop_);
    }
    PrivateDesktop(const PrivateDesktop&) = delete;
    PrivateDesktop& operator=(const PrivateDesktop&) = delete;
    // "<window station>\<desktop>" for STARTUPINFOW::lpDesktop.
    [[nodiscard]] const std::wstring& qualified_name() const noexcept { return qualified_; }
    [[nodiscard]] HDESK handle() const noexcept { return desktop_; }

private:
    std::wstring name_, qualified_;
    HDESK original_{}, desktop_{};
};

class Child {
public:
    // `desktop`: start the child on that desktop; empty means this one.
    Child(const std::wstring& arguments, std::wstring desktop) : desktop_(std::move(desktop)) {
        auto command = L"\"" + own_image().wstring() + L"\" " + arguments;
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        if (!desktop_.empty()) startup.lpDesktop = desktop_.data();
        if (!CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup,
                            &process_))
            throw std::runtime_error("fixture tray did not start");
    }
    ~Child() {
        if (process_.hProcess) {
            TerminateProcess(process_.hProcess, 0);
            WaitForSingleObject(process_.hProcess, 5000);
            CloseHandle(process_.hProcess);
            CloseHandle(process_.hThread);
        }
    }
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;
    [[nodiscard]] DWORD pid() const noexcept { return process_.dwProcessId; }
    [[nodiscard]] std::optional<DWORD> exit_within(const DWORD milliseconds) const {
        if (WaitForSingleObject(process_.hProcess, milliseconds) != WAIT_OBJECT_0) return std::nullopt;
        DWORD code{};
        GetExitCodeProcess(process_.hProcess, &code);
        return code;
    }

private:
    std::wstring desktop_;
    PROCESS_INFORMATION process_{};
};

// Visible windows of `class_name` owned by `pid` on this thread's desktop.
std::vector<HWND> visible_windows(const wchar_t* class_name, const DWORD pid) {
    std::vector<HWND> found;
    for (HWND window = FindWindowExW(nullptr, nullptr, class_name, nullptr); window;
         window = FindWindowExW(nullptr, window, class_name, nullptr)) {
        DWORD owner{};
        GetWindowThreadProcessId(window, &owner);
        if (owner == pid && IsWindowVisible(window)) found.push_back(window);
    }
    return found;
}

// Windows of the tray classes owned by `pid` on the interactive desktop
// ("Default"), whatever this thread's desktop is.
std::size_t tray_windows_on_default_desktop(const DWORD pid) {
    const auto desktop = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_READOBJECTS | DESKTOP_ENUMERATE);
    if (!desktop) throw std::runtime_error("interactive desktop cannot be enumerated");
    struct Search {
        DWORD pid;
        std::size_t found;
        std::size_t total;
    } search{pid, 0, 0};
    const auto visit = [](const HWND window, const LPARAM context) -> BOOL {
        auto& state = *reinterpret_cast<Search*>(context);
        ++state.total;
        wchar_t name[64]{};
        DWORD owner{};
        GetWindowThreadProcessId(window, &owner);
        if (owner == state.pid && GetClassNameW(window, name, 64) > 0 &&
            (std::wstring_view(name) == host_tray_prompt_class || std::wstring_view(name) == host_tray_bar_class))
            ++state.found;
        return TRUE;
    };
    const auto enumerated = EnumDesktopWindows(desktop, visit, reinterpret_cast<LPARAM>(&search));
    CloseDesktop(desktop);
    // The user's desktop always has windows (shell, taskbar): none seen
    // would mean this looked at the wrong desktop.
    if (!enumerated || search.total == 0) throw std::runtime_error("interactive desktop enumeration failed");
    return search.found;
}

// The fixture's prompts reject by themselves after this long, a pairing's
// after a little longer (30 s and 120 s in the product). An answer sooner
// than that after asking is this check's own.
constexpr std::chrono::seconds fixture_countdown{5};
constexpr std::chrono::seconds fixture_pairing_countdown = fixture_countdown + 3s;

struct Shown {
    HWND window{};
    std::chrono::steady_clock::time_point asked{};  // the prompt is no older than this
};

Shown wait_window(const wchar_t* class_name, const DWORD pid, const std::chrono::milliseconds limit) {
    const auto until = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < until) {
        const auto windows = visible_windows(class_name, pid);
        if (!windows.empty()) return {.window = windows.front()};
        std::this_thread::sleep_for(10ms);
    }
    return {};
}

bool wait_gone(const wchar_t* class_name, const DWORD pid, const std::chrono::milliseconds limit) {
    const auto until = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < until) {
        if (visible_windows(class_name, pid).empty()) return true;
        std::this_thread::sleep_for(25ms);
    }
    return false;
}

void press(const HWND window, const HostTrayTarget target) {
    const auto point = host_tray_fixture_point(window, target);
    PostMessageW(window, WM_MOUSEMOVE, 0, MAKELPARAM(point.x, point.y));
    PostMessageW(window, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(point.x, point.y));
}

void release(const HWND window, const HostTrayTarget target) {
    const auto point = host_tray_fixture_point(window, target);
    PostMessageW(window, WM_LBUTTONUP, 0, MAKELPARAM(point.x, point.y));
}

// A click right now, which may fall inside the stray-click guard.
void click(const HWND window, const HostTrayTarget target) {
    press(window, target);
    release(window, target);
}

std::optional<host::ConsentReply> next_reply(win::SecurePipe& pipe, const std::chrono::milliseconds limit) {
    const auto frame = pipe.read(limit);
    if (!frame) return std::nullopt;
    return host::decode_consent_reply(*frame);
}

// No activation and no focus: the tray's GUI thread neither activated nor
// focused the window. On the interactive desktop (--visible) the foreground
// window must also be unchanged.
void check_unobtrusive(const HWND window, const bool visible, const HWND foreground_before, const char* what) {
    const auto style = static_cast<DWORD>(GetWindowLongPtrW(window, GWL_EXSTYLE));
    const DWORD required = WS_EX_NOACTIVATE | WS_EX_TOPMOST | WS_EX_TOOLWINDOW;
    check((style & required) == required, what);
    GUITHREADINFO thread{};
    thread.cbSize = sizeof(thread);
    check(GetGUIThreadInfo(GetWindowThreadProcessId(window, nullptr), &thread) != 0, "tray GUI thread info");
    check(thread.hwndActive != window && thread.hwndFocus != window, "window is neither active nor focused");
    if (visible) {
        check(GetForegroundWindow() != window, "window did not take the foreground");
        check(GetForegroundWindow() == foreground_before, "foreground window unchanged");
    }
    // Task 5: the children only name what the window draws (assistive
    // technology reads them). Each is a STATIC that cannot hold keyboard
    // focus or be a default button, and clicks fall through it to the
    // window's own hit test (HTTRANSPARENT: no SS_NOTIFY).
    std::size_t children{};
    for (HWND child = FindWindowExW(window, nullptr, nullptr, nullptr); child;
         child = FindWindowExW(window, child, nullptr, nullptr)) {
        ++children;
        wchar_t name[32]{};
        check(GetClassNameW(child, name, 32) > 0 && _wcsicmp(name, L"Static") == 0, "children are STATIC labels");
        const auto child_style = static_cast<DWORD>(GetWindowLongPtrW(child, GWL_STYLE));
        check((child_style & WS_TABSTOP) == 0 && (child_style & SS_NOTIFY) == 0, "labels take no focus and no clicks");
        RECT bounds{};
        GetWindowRect(child, &bounds);
        check(SendMessageW(child, WM_NCHITTEST, 0, MAKELPARAM(bounds.left + 1, bounds.top + 1)) == HTTRANSPARENT,
              "clicks fall through the labels");
        check(thread.hwndFocus != child, "no label holds the focus");
    }
    check(children > 0, "the window names what it shows through STATIC labels");
}

std::wstring text_of(const HWND window) {
    wchar_t buffer[512]{};
    const auto length = SendMessageW(window, WM_GETTEXT, std::size(buffer), reinterpret_cast<LPARAM>(buffer));
    return std::wstring(buffer, static_cast<std::size_t>(std::max<LRESULT>(0, length)));
}

// The window text of every child label, in creation (reading) order.
std::vector<std::wstring> label_texts(const HWND window) {
    std::vector<std::wstring> texts;
    for (HWND child = FindWindowExW(window, nullptr, nullptr, nullptr); child;
         child = FindWindowExW(window, child, nullptr, nullptr))
        texts.push_back(text_of(child));
    return texts;
}

bool has_label(const std::vector<std::wstring>& texts, const std::wstring_view text) {
    return std::ranges::find(texts, text) != texts.end();
}

// The tray's message-only window (owned by `pid`), on this thread's desktop.
HWND tray_message_window(const DWORD pid) {
    for (HWND window = FindWindowExW(HWND_MESSAGE, nullptr, host_tray_message_class, nullptr); window;
         window = FindWindowExW(HWND_MESSAGE, window, host_tray_message_class, nullptr)) {
        DWORD owner{};
        GetWindowThreadProcessId(window, &owner);
        if (owner == pid) return window;
    }
    return nullptr;
}

// What the fixture's tray answers to one of the messages of host_tray.hpp.
DWORD_PTR ask_tray(const DWORD pid, const wchar_t* name, const WPARAM value = 0) {
    DWORD_PTR result{};
    check(SendMessageTimeoutW(tray_message_window(pid), RegisterWindowMessageW(name), value, 0, SMTO_ABORTIFHUNG, 5000,
                              &result) != 0,
          "the tray answers its fixture message");
    return result;
}

// Waits until a press on the prompt counts, or the prompt is gone.
void wait_armed(const Shown& shown) {
    DWORD pid{};
    const auto until = std::chrono::steady_clock::now() + 10s;
    while (GetWindowThreadProcessId(shown.window, &pid) != 0 &&
           ask_tray(pid, host_tray_fixture_armed_message) != 1U) {
        check(std::chrono::steady_clock::now() < until, "the stray-click guard ends");
        std::this_thread::sleep_for(10ms);
    }
}

void armed_click(const Shown& shown, const HostTrayTarget target) {
    wait_armed(shown);
    click(shown.window, target);
}

// The child labels, in creation (reading) order.
std::vector<HWND> label_windows(const HWND window) {
    std::vector<HWND> found;
    for (HWND child = FindWindowExW(window, nullptr, nullptr, nullptr); child;
         child = FindWindowExW(window, child, nullptr, nullptr))
        found.push_back(child);
    return found;
}

// What MSAA reports for a label (fix round 1, I1): role and state.
struct AccessibleInfo {
    LONG role{-1};
    LONG state{};
};

// The tray's desktop (the private one, or null for the probe's own). COM
// gives a thread windows, and a thread with windows cannot change desktop,
// so each query runs on a short thread of its own on that desktop.
HDESK msaa_desktop{};

AccessibleInfo accessible_info(const HWND control) {
    AccessibleInfo info;
    std::thread([&info, control] {
        if (msaa_desktop && !SetThreadDesktop(msaa_desktop)) return;
        if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) return;
        IAccessible* object{};
        if (SUCCEEDED(AccessibleObjectFromWindow(control, static_cast<DWORD>(OBJID_CLIENT), IID_IAccessible,
                                                 reinterpret_cast<void**>(&object))) &&
            object) {
            VARIANT self{};
            self.vt = VT_I4;
            self.lVal = CHILDID_SELF;
            VARIANT value{};
            if (SUCCEEDED(object->get_accRole(self, &value)) && value.vt == VT_I4) info.role = value.lVal;
            VariantClear(&value);
            if (SUCCEEDED(object->get_accState(self, &value)) && value.vt == VT_I4) info.state = value.lVal;
            VariantClear(&value);
            object->Release();
        }
        CoUninitialize();
    }).join();
    return info;
}

// Waits up to `limit` for `control`'s MSAA state to satisfy `wanted`.
template <typename Wanted>
bool wait_state(const HWND control, Wanted&& wanted, const std::chrono::milliseconds limit = 1500ms) {
    const auto until = std::chrono::steady_clock::now() + limit;
    do {
        if (wanted(accessible_info(control).state)) return true;
        std::this_thread::sleep_for(25ms);
    } while (std::chrono::steady_clock::now() < until);
    return false;
}

// A key press and release as the window's queue would see it.
void key(const HWND window, const UINT vk) {
    PostMessageW(window, WM_KEYDOWN, vk, 1);
    PostMessageW(window, WM_KEYUP, vk, static_cast<LPARAM>(0xC0000001U));
}

RECT work_area(const HWND window) {
    MONITORINFO info{};
    info.cbSize = sizeof(info);
    check(GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST), &info) != 0, "monitor info");
    return info.rcWork;
}

int tray_prompt_probe(const bool visible) {
    try {
        static_cast<void>(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
        // Declared first so that it outlives every child started on it.
        std::optional<PrivateDesktop> desktop;
        if (!visible) desktop.emplace();
        // Fix round 1 (I1): MSAA queries run on short threads on the tray's desktop.
        msaa_desktop = desktop ? desktop->handle() : nullptr;
        const std::wstring child_desktop = desktop ? desktop->qualified_name() : std::wstring{};
        const auto me = win::OwnedSid::current_user();
        const auto pipe_name = unique_pipe_name(L"Tray");
        const auto mutex_name = L"Local\\LanPilot.ProbeTray." + std::to_wstring(GetCurrentProcessId());
        const auto fixture_arguments = [](const std::wstring& pipe_and_mutex, const wchar_t* server) {
            return L"--fixture-tray " + pipe_and_mutex + L" " + std::to_wstring(fixture_countdown.count()) + L" " +
                   server;
        };
        const auto tray_arguments = fixture_arguments(pipe_name + L" " + mutex_name, L"match");
        win::SecurePipeServer server(pipe_name, {me.get()});
        Child tray(tray_arguments, child_desktop);
        auto pipe = server.accept(15s);
        check(pipe != nullptr, "fixture tray connects to the consent pipe");
        check(pipe->client_session_id() == own_session(), "tray runs in this session");
        std::size_t private_checks{};

        // R7.6 a second tray in the same session exits at once.
        {
            Child second(tray_arguments, child_desktop);
            const auto code = second.exit_within(5000);
            check(code.has_value() && *code == 0, "second tray instance exits immediately");
        }

        const auto unobtrusive = [&](const Shown& shown, const HWND foreground, const char* what) {
            check(shown.window != nullptr, what);
            check_unobtrusive(shown.window, visible, foreground, what);
            if (!visible) {
                check(tray_windows_on_default_desktop(tray.pid()) == 0U,
                      "no tray window on the interactive desktop");
                ++private_checks;
            }
        };
        const auto ask = [&](const host::ConsentRequest& request) {
            const auto foreground = GetForegroundWindow();
            const auto asked = std::chrono::steady_clock::now();
            pipe->write(host::encode_consent_message(request));
            const Shown shown{.window = wait_window(host_tray_prompt_class, tray.pid(), 5s).window, .asked = asked};
            unobtrusive(shown, foreground, "prompt appears as a no-activate, topmost tool window");
            return shown;
        };

        // Asks, and does `early` as soon as the prompt is drawn: certainly
        // inside the stray-click guard, which starts no sooner than that. A
        // busy computer can be too late for it; then this prompt is declined
        // and the question asked again. Drawing it takes `slow_ms` more.
        const auto ask_early = [&](const host::ConsentRequest& request, const auto& early, const WPARAM slow_ms = 0) {
            for (int attempt = 1;; ++attempt) {
                check(ask_tray(tray.pid(), host_tray_fixture_slow_prompt_message, slow_ms) == 1U,
                      "the fixture draws slowly when told to");
                const auto foreground = GetForegroundWindow();
                const auto asked = std::chrono::steady_clock::now();
                pipe->write(host::encode_consent_message(request));
                const Shown shown{.window = wait_window(host_tray_prompt_class, tray.pid(), 5s).window, .asked = asked};
                check(shown.window != nullptr, "the prompt appears");
                auto undrawn = asked;  // the last time it certainly was not drawn yet
                for (auto now = std::chrono::steady_clock::now();
                     GetPropW(shown.window, host_tray_paint_count_property) == nullptr;
                     now = std::chrono::steady_clock::now()) {
                    check(now - asked < fixture_countdown, "the prompt is drawn");
                    undrawn = now;
                    std::this_thread::sleep_for(5ms);
                }
                early(shown.window);
                if (std::chrono::steady_clock::now() - undrawn < std::chrono::milliseconds{host_tray_prompt_arm_ms}) {
                    check(!next_reply(*pipe, 300ms).has_value(),
                          "a click as soon as the prompt is drawn answers nothing");
                    unobtrusive(shown, foreground, "a click as soon as the prompt is drawn activates nothing");
                    return shown;
                }
                check(attempt < 10, "this computer is too busy to click inside the stray-click guard");
                wait_armed(shown);
                if (IsWindow(shown.window)) click(shown.window, HostTrayTarget::decline);
                check(next_reply(*pipe, 3s).has_value() && wait_gone(host_tray_prompt_class, tray.pid(), 3s),
                      "a question asked again was answered first");
            }
        };

        // A busy computer can take long to draw the prompt. The guard is
        // about how long the user has seen it, so it starts only then.
        {
            const auto shown = ask_early(
                {.id = 20, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}},
                [](const HWND window) { click(window, HostTrayTarget::accept); }, host_tray_prompt_arm_ms + 250U);
            armed_click(shown, HostTrayTarget::accept);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && *reply == host::ConsentReply{.id = 20, .accept = true, .always_accept = false},
                  "a click after its guard accepts");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
        }

        // Stray-click guard, then R7.4 keys never accept; Accept takes a click.
        {
            // A click as soon as the prompt appears is ignored, and so is a
            // press made then and released later.
            const auto shown = ask_early(
                {.id = 1, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}},
                [](const HWND window) {
                    click(window, HostTrayTarget::accept);
                    press(window, HostTrayTarget::accept);
                });
            const auto prompt = shown.window;
            wait_armed(shown);
            release(prompt, HostTrayTarget::accept);
            check(!next_reply(*pipe, 300ms).has_value(), "clicks before the arm time do nothing");
            check(IsWindow(prompt) && IsWindowVisible(prompt), "prompt still open after early clicks");
            RECT bounds{};
            GetWindowRect(prompt, &bounds);
            const auto work = work_area(prompt);
            check(bounds.right <= work.right && bounds.bottom <= work.bottom && work.right - bounds.right <= 64 &&
                      work.bottom - bounds.bottom <= 64,
                  "prompt sits at the bottom right of the work area");
            // Task 5 (G2, G5): the window and its labels are named from
            // strings.hpp in the user's language, the countdown included.
            namespace ui = rwn::ui;
            check(text_of(prompt) == ui::format(ui::Str::consent_title, L"Probe Laptop"),
                  "the prompt is named <name> wants to control this computer");
            const auto labels = label_texts(prompt);
            check(has_label(labels, ui::format(ui::Str::consent_title, L"Probe Laptop")) &&
                      has_label(labels, ui::text(ui::Str::consent_mode_input)) &&
                      has_label(labels, ui::text(ui::Str::consent_deny)) &&
                      has_label(labels, ui::text(ui::Str::consent_accept)) &&
                      std::ranges::any_of(labels,
                                          [](const std::wstring& label) {
                                              return label.starts_with(ui::text(ui::Str::consent_always));
                                          }) &&
                      std::ranges::any_of(labels,
                                          [](const std::wstring& label) {
                                              for (auto left = fixture_countdown.count(); left > 0; --left)
                                                  if (label == ui::format(ui::Str::consent_countdown,
                                                                          std::to_wstring(left)))
                                                      return true;
                                              return false;
                                          }),
                  "title, mode, 一律接受, countdown, 拒絕 and 接受 are named labels");
            check(labels.front() == ui::format(ui::Str::consent_title, L"Probe Laptop") &&
                      labels.back() == ui::text(ui::Str::consent_accept),
                  "labels read in visual order");
            // Fix round 1 (I1): screen readers get roles and states, not
            // only names: the texts, the checkbox (unchecked) and two
            // focusable push buttons, nothing focused before a click.
            {
                const auto controls = label_windows(prompt);
                check(controls.size() == 6U, "six labels on a desktop request");
                const std::array<LONG, 6> roles{ROLE_SYSTEM_STATICTEXT, ROLE_SYSTEM_STATICTEXT,
                                                ROLE_SYSTEM_CHECKBUTTON, ROLE_SYSTEM_STATICTEXT,
                                                ROLE_SYSTEM_PUSHBUTTON,  ROLE_SYSTEM_PUSHBUTTON};
                for (std::size_t i = 0; i < roles.size(); ++i)
                    check(accessible_info(controls[i]).role == roles[i], "each label has its MSAA role");
                const auto box = accessible_info(controls[2]).state;
                check((box & STATE_SYSTEM_FOCUSABLE) != 0 && (box & STATE_SYSTEM_CHECKED) == 0,
                      "the checkbox is focusable and unchecked");
                for (const auto index : {4U, 5U}) {
                    const auto state = accessible_info(controls[index]).state;
                    check((state & STATE_SYSTEM_FOCUSABLE) != 0 && (state & STATE_SYSTEM_FOCUSED) == 0,
                          "the buttons are focusable, not focused before a click");
                }
            }
            for (const auto key : {VK_RETURN, VK_SPACE}) {
                PostMessageW(prompt, WM_KEYDOWN, key, 0);
                PostMessageW(prompt, WM_CHAR, key == VK_RETURN ? L'\r' : L' ', 0);
                PostMessageW(prompt, WM_KEYUP, key, 0);
            }
            PostMessageW(prompt, WM_COMMAND, IDOK, 0);
            check(!next_reply(*pipe, 700ms).has_value(), "Enter, Space and IDOK do not answer");
            check(IsWindow(prompt) && IsWindowVisible(prompt), "prompt still open after keys");
            click(prompt, HostTrayTarget::accept);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && *reply == host::ConsentReply{.id = 1, .accept = true, .always_accept = false},
                  "click on Accept after the arm time accepts once");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes after accept");
        }
        // An early click on the checkbox is ignored as well.
        {
            const auto shown = ask_early(
                {.id = 10, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}},
                [](const HWND window) { click(window, HostTrayTarget::always_accept); });
            armed_click(shown, HostTrayTarget::accept);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && *reply == host::ConsentReply{.id = 10, .accept = true, .always_accept = false},
                  "an early click does not tick Always accept");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
        }
        // Always accept this device.
        {
            const auto shown =
                ask({.id = 2, .device_name = "Probe Laptop", .wants_input = false, .pairing = false, .comparison = {}});
            armed_click(shown, HostTrayTarget::always_accept);
            // I1: the checkbox's MSAA state follows it (CHECKED), and back.
            const auto box = label_windows(shown.window).at(2);
            check(wait_state(box, [](const LONG state) { return (state & STATE_SYSTEM_CHECKED) != 0; }),
                  "the checkbox reports CHECKED once ticked");
            click(shown.window, HostTrayTarget::always_accept);
            check(wait_state(box, [](const LONG state) { return (state & STATE_SYSTEM_CHECKED) == 0; }),
                  "and unchecked once cleared");
            click(shown.window, HostTrayTarget::always_accept);
            check(wait_state(box, [](const LONG state) { return (state & STATE_SYSTEM_CHECKED) != 0; }),
                  "and CHECKED again");
            click(shown.window, HostTrayTarget::accept);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && *reply == host::ConsentReply{.id = 2, .accept = true, .always_accept = true},
                  "checkbox then Accept sends always_accept");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
        }
        // Decline.
        {
            const auto shown =
                ask({.id = 3, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}});
            armed_click(shown, HostTrayTarget::always_accept);
            click(shown.window, HostTrayTarget::decline);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && *reply == host::ConsentReply{.id = 3, .accept = false, .always_accept = false},
                  "Decline rejects, even with the checkbox ticked");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
        }
        // Task 5 G5: the keyboard reaches the prompt only after a deliberate
        // click on it. Its focus starts on 拒絕, Enter never answers, Space
        // presses the focused control.
        {
            const auto shown = ask_early(
                {.id = 11, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}},
                [](const HWND window) { click(window, HostTrayTarget::body); });  // no keyboard for it
            wait_armed(shown);
            key(shown.window, VK_SPACE);
            check(!next_reply(*pipe, 500ms).has_value(), "keys after an early click do nothing");
            click(shown.window, HostTrayTarget::body);
            key(shown.window, VK_RETURN);
            PostMessageW(shown.window, WM_COMMAND, IDOK, 0);
            check(!next_reply(*pipe, 500ms).has_value(), "Enter and IDOK never answer a focused prompt");
            check(IsWindowVisible(shown.window), "prompt still open after Enter");
            key(shown.window, VK_SPACE);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && *reply == host::ConsentReply{.id = 11, .accept = false, .always_accept = false} &&
                      std::chrono::steady_clock::now() - shown.asked < fixture_countdown,
                  "the focus starts on 拒絕: Space declines");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
        }
        {
            const auto shown =
                ask({.id = 12, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}});
            wait_armed(shown);
            click(shown.window, HostTrayTarget::body);
            key(shown.window, VK_RIGHT);  // 拒絕 -> 接受
            key(shown.window, VK_RETURN);
            check(!next_reply(*pipe, 500ms).has_value(), "Enter on a focused 接受 does nothing");
            key(shown.window, VK_SPACE);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && *reply == host::ConsentReply{.id = 12, .accept = true, .always_accept = false},
                  "Space on the focused 接受 accepts once");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
        }
        {
            const auto shown =
                ask({.id = 13, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}});
            wait_armed(shown);
            click(shown.window, HostTrayTarget::body);
            key(shown.window, VK_LEFT);  // 拒絕 -> 以後這台一律接受 (visual order)
            key(shown.window, VK_SPACE);
            key(shown.window, VK_TAB);  // -> 拒絕
            key(shown.window, VK_TAB);  // -> 接受
            key(shown.window, VK_SPACE);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && *reply == host::ConsentReply{.id = 13, .accept = true, .always_accept = true},
                  "Space ticks 一律接受 and Tab follows the visual order");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
        }
        // Fix round 1 (M1): Escape on a prompt that holds the keyboard declines.
        {
            const auto shown =
                ask({.id = 15, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}});
            wait_armed(shown);
            click(shown.window, HostTrayTarget::body);
            key(shown.window, VK_ESCAPE);
            const auto reply = next_reply(*pipe, 3s);
            // The fixture's prompts reject by themselves: the reply must come
            // well before that to be Escape's.
            check(reply && *reply == host::ConsentReply{.id = 15, .accept = false, .always_accept = false} &&
                      std::chrono::steady_clock::now() - shown.asked < fixture_countdown,
                  "Escape declines (not the timeout)");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
        }
        // Fix round 1 (M3, I1): every time the keyboard comes to the prompt
        // the focus is on 拒絕, never left on 接受, and MSAA says so.
        {
            const auto shown =
                ask({.id = 16, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}});
            wait_armed(shown);
            const auto controls = label_windows(shown.window);
            check(controls.size() == 6U, "six labels");
            const auto focused = [](const LONG state) { return (state & STATE_SYSTEM_FOCUSED) != 0; };
            const auto unfocused = [](const LONG state) { return (state & STATE_SYSTEM_FOCUSED) == 0; };
            click(shown.window, HostTrayTarget::body);
            check(wait_state(controls[4], focused) && wait_state(controls[5], unfocused),
                  "MSAA: 拒絕 is focused after the click");
            key(shown.window, VK_RIGHT);  // -> 接受
            check(wait_state(controls[5], focused) && wait_state(controls[4], unfocused),
                  "MSAA: the focus moves to 接受");
            click(shown.window, HostTrayTarget::body);  // the keyboard comes back
            check(wait_state(controls[4], focused) && wait_state(controls[5], unfocused),
                  "a new click puts the focus back on 拒絕");
            key(shown.window, VK_SPACE);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && *reply == host::ConsentReply{.id = 16, .accept = false, .always_accept = false} &&
                      std::chrono::steady_clock::now() - shown.asked < fixture_countdown,
                  "Space after the focus came back declines (not the timeout)");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
        }
        // Fix round 1 (M5): an idle prompt repaints when its countdown's
        // second changes, not five times a second.
        {
            const auto shown =
                ask({.id = 17, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}});
            std::this_thread::sleep_for(200ms);
            const auto before = reinterpret_cast<std::uintptr_t>(GetPropW(shown.window, host_tray_paint_count_property));
            std::this_thread::sleep_for(1500ms);
            const auto after = reinterpret_cast<std::uintptr_t>(GetPropW(shown.window, host_tray_paint_count_property));
            check(before > 0U, "the fixture counts the prompt's paints");
            check(after > before && after - before <= 3U, "an idle prompt repaints once per second");
            click(shown.window, HostTrayTarget::decline);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && reply->id == 17 && !reply->accept, "prompt declines");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
        }
        // Task 7: the keyboard route. The prompt never takes the keyboard by
        // itself (R5.1), so a keyboard-only user cannot click it; the app's
        // tray menu item 回應連線要求 (only while a prompt is open) calls
        // EmbeddedHostTray::respond_to_prompt, which the fixture runs when the
        // probe sends it host_tray_fixture_respond_message. The keyboard
        // then arrives on 拒絕 / 取消, never on 接受 / 相符，配對, every time.
        {
            const auto messages = tray_message_window(tray.pid());
            check(messages != nullptr, "the tray's message window");
            const auto respond = [&] {
                DWORD_PTR result{};
                check(SendMessageTimeoutW(messages, RegisterWindowMessageW(host_tray_fixture_respond_message), 0, 0,
                                          SMTO_ABORTIFHUNG, 3000, &result) != 0,
                      "the tray answers the route");
                return result;
            };
            const auto focused = [](const LONG state) { return (state & STATE_SYSTEM_FOCUSED) != 0; };
            const auto unfocused = [](const LONG state) { return (state & STATE_SYSTEM_FOCUSED) == 0; };
            const auto holds_keyboard = [&](const HWND window) {
                GUITHREADINFO thread{};
                thread.cbSize = sizeof(thread);
                return GetGUIThreadInfo(GetWindowThreadProcessId(window, nullptr), &thread) != 0 &&
                       thread.hwndFocus == window;
            };
            check(respond() == 0U, "with no prompt open the route does nothing");
            const auto shown =
                ask({.id = 18, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}});
            const auto controls = label_windows(shown.window);
            check(controls.size() == 6U, "six labels");
            check(respond() == 1U, "the route reaches the open prompt");
            check(holds_keyboard(shown.window), "the prompt holds the keyboard after the route");
            check(wait_state(controls[4], focused) && wait_state(controls[5], unfocused),
                  "MSAA: the route puts the focus on 拒絕, not 接受");
            wait_armed(shown);
            key(shown.window, VK_RIGHT);  // -> 接受
            check(wait_state(controls[5], focused), "MSAA: the focus moves to 接受");
            check(respond() == 1U && wait_state(controls[4], focused) && wait_state(controls[5], unfocused),
                  "choosing the route again puts the focus back on 拒絕");
            key(shown.window, VK_SPACE);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && *reply == host::ConsentReply{.id = 18, .accept = false, .always_accept = false} &&
                      std::chrono::steady_clock::now() - shown.asked < fixture_countdown,
                  "Space after the route declines (not the timeout)");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
            check(respond() == 0U, "after the answer the route does nothing");
        }
        {
            const auto messages = tray_message_window(tray.pid());
            host::PairingBinding binding{};
            for (std::size_t i = 0; i < binding.size(); ++i) binding[i] = static_cast<std::uint8_t>(0x40U + i);
            const auto shown = ask({.id = 19, .device_name = "New Laptop", .wants_input = false, .pairing = true,
                                    .comparison = host::format_pairing_comparison(binding)});
            const auto controls = label_windows(shown.window);
            check(controls.size() >= 2U, "pairing prompt labels");
            DWORD_PTR result{};
            check(SendMessageTimeoutW(messages, RegisterWindowMessageW(host_tray_fixture_respond_message), 0, 0,
                                      SMTO_ABORTIFHUNG, 3000, &result) != 0 &&
                      result == 1U,
                  "the route reaches the pairing prompt");
            check(wait_state(controls[controls.size() - 2U], [](const LONG state) { return (state & STATE_SYSTEM_FOCUSED) != 0; }) &&
                      wait_state(controls.back(), [](const LONG state) { return (state & STATE_SYSTEM_FOCUSED) == 0; }),
                  "MSAA: the route puts a pairing's focus on 取消, not 相符，配對");
            wait_armed(shown);
            key(shown.window, VK_SPACE);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && *reply == host::ConsentReply{.id = 19, .accept = false, .always_accept = false},
                  "Space after the route cancels the pairing");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
        }
        // A pairing is approved only by a click: Space and Enter on the
        // focused 相符，配對 do nothing; the focus starts on 取消.
        {
            host::PairingBinding binding{};
            for (std::size_t i = 0; i < binding.size(); ++i) binding[i] = static_cast<std::uint8_t>(0xc0U + i);
            const auto shown = ask({.id = 14, .device_name = "New Laptop", .wants_input = false, .pairing = true,
                                    .comparison = host::format_pairing_comparison(binding)});
            wait_armed(shown);
            click(shown.window, HostTrayTarget::body);
            key(shown.window, VK_RIGHT);  // 取消 -> 相符，配對
            key(shown.window, VK_SPACE);
            key(shown.window, VK_RETURN);
            PostMessageW(shown.window, WM_COMMAND, IDOK, 0);
            check(!next_reply(*pipe, 700ms).has_value(), "no key approves a pairing");
            check(IsWindowVisible(shown.window), "pairing prompt still open after keys");
            key(shown.window, VK_LEFT);  // -> 取消
            key(shown.window, VK_SPACE);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && *reply == host::ConsentReply{.id = 14, .accept = false, .always_accept = false},
                  "Space on 取消 declines the pairing");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
        }
        // R7.5 countdown (fixture_countdown here, 30 s in the product):
        // reject and close.
        {
            const auto shown =
                ask({.id = 4, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}});
            const auto reply = next_reply(*pipe, 2 * fixture_countdown);
            const auto waited = std::chrono::steady_clock::now() - shown.asked;
            check(reply && *reply == host::ConsentReply{.id = 4, .accept = false, .always_accept = false},
                  "timeout sends a reject");
            check(waited >= fixture_countdown && waited < fixture_pairing_countdown, "timeout follows the countdown");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes on timeout");
        }
        // Pairing: comparison shown, no always-accept, still a click.
        {
            host::PairingBinding binding{};
            for (std::size_t i = 0; i < binding.size(); ++i) binding[i] = static_cast<std::uint8_t>(0xa0U + i);
            const auto comparison = host::format_pairing_comparison(binding);
            const auto shown = ask({.id = 5, .device_name = "New Laptop", .wants_input = false, .pairing = true,
                                    .comparison = comparison});
            // The comparison reaches assistive technology as two labels of
            // 8 groups, exactly the controller's text.
            namespace ui = rwn::ui;
            const std::wstring code(comparison.begin(), comparison.end());
            const auto half = host::pairing_comparison_text_bytes / 2U;
            const auto labels = label_texts(shown.window);
            check(text_of(shown.window) == ui::format(ui::Str::pairing_request_title, L"New Laptop") &&
                      has_label(labels, code.substr(0, half)) && has_label(labels, code.substr(half + 1U)) &&
                      has_label(labels, ui::text(ui::Str::pairing_compare)) &&
                      has_label(labels, ui::text(ui::Str::pairing_cancel)) &&
                      has_label(labels, ui::text(ui::Str::pairing_match)) &&
                      !has_label(labels, ui::text(ui::Str::consent_accept)),
                  "the pairing prompt names its 16 groups, 取消 and 相符，配對");
            armed_click(shown, HostTrayTarget::always_accept);
            click(shown.window, HostTrayTarget::accept);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && *reply == host::ConsentReply{.id = 5, .accept = true, .always_accept = false},
                  "pairing approval never sets always_accept");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
        }
        // A pairing comparison counts down the pairing timeout, longer than
        // the desktop prompt's.
        {
            host::PairingBinding binding{};
            for (std::size_t i = 0; i < binding.size(); ++i) binding[i] = static_cast<std::uint8_t>(0xb0U + i);
            const auto shown = ask({.id = 6, .device_name = "New Laptop", .wants_input = false, .pairing = true,
                                    .comparison = host::format_pairing_comparison(binding)});
            const auto reply = next_reply(*pipe, 2 * fixture_pairing_countdown);
            const auto waited = std::chrono::steady_clock::now() - shown.asked;
            check(reply && *reply == host::ConsentReply{.id = 6, .accept = false, .always_accept = false},
                  "pairing timeout sends a reject");
            check(waited >= fixture_pairing_countdown && waited < 2 * fixture_pairing_countdown,
                  "pairing timeout follows the pairing countdown");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes on timeout");
        }
        // One prompt at a time: a second request is refused, not stacked.
        {
            const auto shown =
                ask({.id = 6, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}});
            pipe->write(host::encode_consent_message(host::ConsentRequest{
                .id = 7, .device_name = "Other Laptop", .wants_input = true, .pairing = false, .comparison = {}}));
            const auto refused = next_reply(*pipe, 3s);
            check(refused && *refused == host::ConsentReply{.id = 7, .accept = false, .always_accept = false},
                  "second request while a prompt is open is refused");
            check(visible_windows(host_tray_prompt_class, tray.pid()).size() == 1U, "prompts do not stack");
            // Review focus 5: a second launch while the prompt is open adds
            // no tray, so no second prompt.
            {
                Child second(tray_arguments, child_desktop);
                const auto code = second.exit_within(5000);
                check(code.has_value() && *code == 0, "a second tray started while a prompt is open exits");
                check(visible_windows(host_tray_prompt_class, second.pid()).empty() &&
                          visible_windows(host_tray_prompt_class, tray.pid()).size() == 1U,
                      "still exactly one prompt");
            }
            armed_click(shown, HostTrayTarget::accept);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && reply->id == 6 && reply->accept, "first prompt still answers");
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes");
        }
        // Controlled bar: top centre, no activation, Disconnect sends id 0.
        {
            const auto foreground = GetForegroundWindow();
            pipe->write(
                host::encode_consent_message(host::SessionNotice{.device_name = "Probe Laptop", .started = true}));
            const auto shown = wait_window(host_tray_bar_class, tray.pid(), 5s);
            unobtrusive(shown, foreground, "controlled bar appears as a no-activate, topmost tool window");
            const auto bar = shown.window;
            RECT bounds{};
            GetWindowRect(bar, &bounds);
            const auto work = work_area(bar);
            const auto centre = (bounds.left + bounds.right) / 2;
            const auto work_centre = (work.left + work.right) / 2;
            check(std::abs(centre - work_centre) <= 2 && bounds.top >= work.top && bounds.top - work.top <= 32,
                  "bar sits at the top centre of the work area");
            namespace ui = rwn::ui;
            const auto labels = label_texts(bar);
            check(text_of(bar) == ui::format(ui::Str::controlled_bar, L"Probe Laptop") &&
                      has_label(labels, ui::format(ui::Str::controlled_bar, L"Probe Laptop")) &&
                      has_label(labels, ui::text(ui::Str::controlled_disconnect)) &&
                      std::ranges::any_of(labels,
                                          [](const std::wstring& label) {
                                              return label == ui::format(ui::Str::controlled_elapsed, L"00:00:00") ||
                                                     label == ui::format(ui::Str::controlled_elapsed, L"00:00:01");
                                          }),
                  "the bar names 正在被 <name> 控制, the elapsed time and 中斷");
            // R5.2 draggable: a press on the label that moves drags the bar,
            // sends nothing, and the bar stays inside the work area.
            {
                const auto from = host_tray_fixture_point(bar, HostTrayTarget::body);
                PostMessageW(bar, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(from.x, from.y));
                PostMessageW(bar, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(from.x + 40, from.y + 30));
                PostMessageW(bar, WM_LBUTTONUP, 0, MAKELPARAM(from.x + 40, from.y + 30));
                check(!next_reply(*pipe, 300ms).has_value(), "dragging the bar sends nothing");
                RECT moved{};
                GetWindowRect(bar, &moved);
                check(moved.left == bounds.left + 40 && moved.top == bounds.top + 30 && IsWindowVisible(bar),
                      "the bar follows a drag");
                const auto at = host_tray_fixture_point(bar, HostTrayTarget::body);
                PostMessageW(bar, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(at.x, at.y));
                PostMessageW(bar, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(at.x - 30000, at.y - 30000));
                PostMessageW(bar, WM_LBUTTONUP, 0, MAKELPARAM(at.x - 30000, at.y - 30000));
                check(!next_reply(*pipe, 300ms).has_value(), "dragging the bar sends nothing");
                // Whole inside the work area of the monitor it ends up on
                // (the nearest one, with several monitors).
                RECT clamped{};
                GetWindowRect(bar, &clamped);
                const auto landed = work_area(bar);
                check(clamped.left >= landed.left && clamped.top >= landed.top && clamped.right <= landed.right &&
                          clamped.bottom <= landed.bottom && clamped.right - clamped.left == bounds.right - bounds.left &&
                          IsWindowVisible(bar),
                      "a drag never takes the bar off the work area");
            }
            // 隱藏 takes the bar off the screen and sends nothing: the session
            // goes on. The tray menu's 顯示控制列 brings the same bar back.
            {
                const auto show_bar = [&] {
                    DWORD_PTR result{};
                    check(SendMessageTimeoutW(tray_message_window(tray.pid()),
                                              RegisterWindowMessageW(host_tray_fixture_show_bar_message), 0, 0,
                                              SMTO_ABORTIFHUNG, 3000, &result) != 0,
                          "the tray answers");
                    return result;
                };
                check(show_bar() == 0, "a bar on the screen has nothing to bring back");
                click(bar, HostTrayTarget::hide);
                check(wait_gone(host_tray_bar_class, tray.pid(), 3s), "隱藏 hides the bar");
                check(!next_reply(*pipe, 300ms).has_value() && IsWindow(bar), "hiding the bar ends nothing");
                check(show_bar() == 1 && wait_window(host_tray_bar_class, tray.pid(), 3s).window == bar,
                      "the hidden bar comes back");
                // The next connection shows its bar whatever the last one did.
                click(bar, HostTrayTarget::hide);
                check(wait_gone(host_tray_bar_class, tray.pid(), 3s), "隱藏 hides it again");
                pipe->write(
                    host::encode_consent_message(host::SessionNotice{.device_name = "Probe Laptop", .started = true}));
                check(wait_window(host_tray_bar_class, tray.pid(), 3s).window == bar, "a new connection shows the bar");
            }
            // R5.2: 中斷 ends the session within 1 s.
            const auto pressed = std::chrono::steady_clock::now();
            click(bar, HostTrayTarget::disconnect);
            const auto reply = next_reply(*pipe, 3s);
            check(reply && *reply == host::ConsentReply{.id = 0, .accept = false, .always_accept = false},
                  "Disconnect sends ConsentReply{id=0, accept=false}");
            check(wait_gone(host_tray_bar_class, tray.pid(), 3s), "bar hides after Disconnect");
            check(std::chrono::steady_clock::now() - pressed < 1s, "中斷 answers and hides the bar within 1 s");
            pipe->write(
                host::encode_consent_message(host::SessionNotice{.device_name = "Probe Laptop", .started = true}));
            check(wait_window(host_tray_bar_class, tray.pid(), 5s).window != nullptr, "bar shows again");
            // G5: a click on the label (no drag) gives the bar the keyboard;
            // Space presses 中斷.
            {
                const auto again = wait_window(host_tray_bar_class, tray.pid(), 1s).window;
                check(again != nullptr, "bar shown");
                key(again, VK_SPACE);
                check(!next_reply(*pipe, 300ms).has_value(), "keys before a click on the bar do nothing");
                // I1: 中斷 is a push button for MSAA, the texts static text.
                const auto controls = label_windows(again);
                check(controls.size() == 4U && accessible_info(controls[0]).role == ROLE_SYSTEM_STATICTEXT &&
                          accessible_info(controls[1]).role == ROLE_SYSTEM_STATICTEXT &&
                          accessible_info(controls[2]).role == ROLE_SYSTEM_PUSHBUTTON &&
                          accessible_info(controls[3]).role == ROLE_SYSTEM_PUSHBUTTON,
                      "the bar's labels have their MSAA roles");
                click(again, HostTrayTarget::body);
                check(wait_state(controls[3], [](const LONG state) { return (state & STATE_SYSTEM_FOCUSED) != 0; }),
                      "MSAA: 中斷 is focused after a click on the bar");
                // Fix round 1 (M4): only Space presses 中斷.
                key(again, VK_RETURN);
                check(!next_reply(*pipe, 500ms).has_value() && IsWindowVisible(again), "Enter does not press 中斷");
                key(again, VK_SPACE);
                const auto by_key = next_reply(*pipe, 3s);
                check(by_key && *by_key == host::ConsentReply{.id = 0, .accept = false, .always_accept = false},
                      "Space on the focused 中斷 disconnects");
                check(wait_gone(host_tray_bar_class, tray.pid(), 3s), "bar hides");
            }
            pipe->write(
                host::encode_consent_message(host::SessionNotice{.device_name = "Probe Laptop", .started = true}));
            check(wait_window(host_tray_bar_class, tray.pid(), 5s).window != nullptr, "bar shows again");
            pipe->write(
                host::encode_consent_message(host::SessionNotice{.device_name = "Probe Laptop", .started = false}));
            check(wait_gone(host_tray_bar_class, tray.pid(), 3s), "session end notice hides the bar");
            // Final fix wave I2: the app's quit during a session ends it
            // exactly as 中斷 does, then waits for the helper's end notice.
            {
                const auto messages = tray_message_window(tray.pid());
                check(messages != nullptr, "the tray's message window");
                const auto tray_ask = [&](const wchar_t* name) {
                    DWORD_PTR result{};
                    check(SendMessageTimeoutW(messages, RegisterWindowMessageW(name), 0, 0, SMTO_ABORTIFHUNG, 3000,
                                              &result) != 0,
                          "the tray answers");
                    return result;
                };
                check(tray_ask(host_tray_fixture_end_session_message) == 0 &&
                          tray_ask(host_tray_fixture_session_ending_message) == 0,
                      "no session: the quit ends nothing");
                pipe->write(
                    host::encode_consent_message(host::SessionNotice{.device_name = "Probe Laptop", .started = true}));
                check(wait_window(host_tray_bar_class, tray.pid(), 5s).window != nullptr, "bar shows for the quit");
                check(tray_ask(host_tray_fixture_end_session_message) == 1, "the quit sends the session's 中斷");
                const auto ended = next_reply(*pipe, 3s);
                check(ended && *ended == host::ConsentReply{.id = 0, .accept = false, .always_accept = false},
                      "the quit's 中斷 is Disconnect's ConsentReply{id=0, accept=false}");
                check(wait_gone(host_tray_bar_class, tray.pid(), 3s), "the bar goes with it");
                check(tray_ask(host_tray_fixture_session_ending_message) == 1, "the end notice is awaited");
                pipe->write(
                    host::encode_consent_message(host::SessionNotice{.device_name = "Probe Laptop", .started = false}));
                const auto deadline = std::chrono::steady_clock::now() + 3s;
                while (tray_ask(host_tray_fixture_session_ending_message) != 0 && std::chrono::steady_clock::now() < deadline)
                    Sleep(20);
                check(tray_ask(host_tray_fixture_session_ending_message) == 0, "the end notice ends the wait");
            }
        }
        // A malformed frame makes the tray drop the connection (fail closed);
        // it then reconnects and verifies the server again.
        {
            pipe->write(bytes_of(16, std::byte{0x41}));
            check_throws<std::runtime_error>([&] { static_cast<void>(pipe->read(3s)); },
                                             "tray drops a connection that sent a malformed frame");
            pipe = server.accept(15s);
            check(pipe != nullptr, "tray reconnects");
        }
        // Losing the helper closes an open prompt without an answer.
        {
            static_cast<void>(
                ask({.id = 8, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}}));
            pipe.reset();
            check(wait_gone(host_tray_prompt_class, tray.pid(), 3s), "prompt closes when the pipe drops");
        }

        // R7.3 a server that fails the process check is ignored: no prompt,
        // and the tray hangs up.
        {
            const auto strict_pipe = unique_pipe_name(L"TrayStrict");
            const auto strict_mutex = L"Local\\LanPilot.ProbeTrayStrict." + std::to_wstring(GetCurrentProcessId());
            win::SecurePipeServer strict_server(strict_pipe, {me.get()});
            Child strict(fixture_arguments(strict_pipe + L" " + strict_mutex, L"system"), child_desktop);
            auto strict_connection = strict_server.accept(15s);
            check(strict_connection != nullptr, "strict tray connects");
            strict_connection->write(host::encode_consent_message(host::ConsentRequest{
                .id = 9, .device_name = "Probe Laptop", .wants_input = true, .pairing = false, .comparison = {}}));
            check_throws<std::runtime_error>([&] { static_cast<void>(strict_connection->read(5s)); },
                                             "tray hangs up on a server that is not SYSTEM");
            check(wait_window(host_tray_prompt_class, strict.pid(), 1s).window == nullptr,
                  "no prompt for that server");
        }

        std::cout << "consent_tray=PASS desktop=" << (visible ? "interactive" : "private")
                  << " interactive_desktop_windows=" << (visible ? "unchecked" : "0") << " checked=" << private_checks
                  << " no_activate=1 topmost=1 not_active_or_focused=1 keys_accept=0 early_click_ignored=1 "
                     "click_accept=1 always_accept=1 decline=1 timeout_reject=1 pairing=1 no_stacking=1 "
                     "bar_disconnect=id0 single_instance=1 unverified_server_ignored=1 named_labels=1 "
                     "keyboard_after_click=1 default_focus=decline enter_accept=0 pairing_keys_approve=0 "
                     "bar_drag=1 bar_disconnect_under_1s=1 second_tray_during_prompt=0 msaa_roles=1 "
                     "msaa_checked=1 escape_declines=1 focus_reset_on_entry=1 idle_repaint_per_second=1 "
                     "slow_prompt_guarded=1 "
                     "bar_enter_ignored=1 menu_route_focus=decline quit_ends_session=1\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "consent_tray=FAIL " << error.what() << '\n';
        return 1;
    }
}

int fixture_tray(const std::wstring& pipe, const std::wstring& mutex, const std::wstring& countdown,
                 const std::wstring& mode) {
    if (mode != L"match" && mode != L"system") return 64;
    const auto seconds = std::stoi(countdown);
    if (seconds < 1 || seconds > 60) return 64;
    // No input method here: on a fresh desktop with no text-input host,
    // the IME makes each SetFocus wait about 2 s, which would let the
    // fixture's short countdown answer before a key does. (The product runs
    // on the user's desktop, where that host runs.)
    static_cast<void>(ImmDisableIME(static_cast<DWORD>(-1)));
    const auto image = own_image();
    HostTrayFixture fixture{
        .pipe_name = pipe,
        .mutex_name = mutex,
        .server = {image.filename().wstring(), image.parent_path(),
                   mode == L"match" ? win::OwnedSid::current_user() : win::OwnedSid::well_known(WinLocalSystemSid)},
        .countdown = std::chrono::seconds{seconds},
        // 30 s and 120 s in the product.
        .pairing_countdown = std::chrono::seconds{seconds} + (fixture_pairing_countdown - fixture_countdown),
    };
    return run_host_tray_fixture(fixture);
}

// Writes the window's current image as a 32-bit top-down BMP.
bool capture_window(const HWND window, const std::filesystem::path& file) {
    RECT bounds{};
    if (!GetWindowRect(window, &bounds)) return false;
    const auto width = bounds.right - bounds.left, height = bounds.bottom - bounds.top;
    const auto screen = GetDC(nullptr);
    const auto memory = CreateCompatibleDC(screen);
    const auto bitmap = CreateCompatibleBitmap(screen, width, height);
    const auto previous = SelectObject(memory, bitmap);
    bool printed = PrintWindow(window, memory, PW_RENDERFULLCONTENT) != 0;
    SelectObject(memory, previous);
    BITMAPINFO info{};
    info.bmiHeader = {sizeof(BITMAPINFOHEADER), width, -height, 1, 32, BI_RGB, 0, 0, 0, 0, 0};
    std::vector<std::byte> pixels(static_cast<std::size_t>(width) * static_cast<std::size_t>(height) * 4U);
    printed = printed && GetDIBits(memory, bitmap, 0, static_cast<UINT>(height), pixels.data(), &info, DIB_RGB_COLORS) ==
                             height;
    DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(nullptr, screen);
    if (!printed) return false;
    BITMAPFILEHEADER header{};
    header.bfType = 0x4d42;
    header.bfOffBits = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
    header.bfSize = static_cast<DWORD>(header.bfOffBits + pixels.size());
    Handle out(CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    DWORD written{};
    return out.value != INVALID_HANDLE_VALUE && WriteFile(out.value, &header, sizeof(header), &written, nullptr) &&
           WriteFile(out.value, &info.bmiHeader, sizeof(info.bmiHeader), &written, nullptr) &&
           WriteFile(out.value, pixels.data(), static_cast<DWORD>(pixels.size()), &written, nullptr);
}

// With `capture`: once the tray's prompt is visible, report its styles and
// whether the foreground changed, save it as a BMP, then hang up so the
// prompt closes at once (the helper would count that as a reject).
int fake_consent(const bool pairing, const bool bar, const std::optional<std::filesystem::path>& capture) {
    try {
        static_cast<void>(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
        const auto me = win::OwnedSid::current_user();
        const auto name = win::consent_pipe_name(own_session());
        win::SecurePipeServer server(name, {me.get()});
        std::cout << "fake_consent waiting for a tray on the consent pipe of session " << own_session() << '\n';
        auto pipe = server.accept(60s);
        if (!pipe) {
            std::cout << "fake_consent=NO_TRAY\n";
            return 2;
        }
        host::ConsentRequest request{.id = 1, .device_name = "Fake Laptop", .wants_input = true, .pairing = false, .comparison = {}};
        if (pairing) {
            host::PairingBinding binding{};
            for (std::size_t i = 0; i < binding.size(); ++i) binding[i] = static_cast<std::uint8_t>(i * 7U + 3U);
            request = {.id = 1, .device_name = "Fake Laptop", .wants_input = false, .pairing = true,
                       .comparison = host::format_pairing_comparison(binding)};
        }
        const auto tray_pid = pipe->client_process_id();
        const auto foreground = GetForegroundWindow();
        const auto* window_class = bar ? host_tray_bar_class : host_tray_prompt_class;
        pipe->write(bar ? host::encode_consent_message(host::SessionNotice{.device_name = "Fake Laptop", .started = true})
                        : host::encode_consent_message(request));
        if (capture) {
            const auto prompt = wait_window(window_class, tray_pid, 10s).window;
            if (!prompt) {
                std::cout << "fake_consent=NO_PROMPT tray_pid=" << tray_pid << '\n';
                return 5;
            }
            std::this_thread::sleep_for(500ms);  // let it paint
            const auto style = static_cast<DWORD>(GetWindowLongPtrW(prompt, GWL_EXSTYLE));
            RECT bounds{};
            GetWindowRect(prompt, &bounds);
            const auto work = work_area(prompt);
            std::cout << "fake_consent window visible=1 tray_pid=" << tray_pid
                      << " WS_EX_NOACTIVATE=" << ((style & WS_EX_NOACTIVATE) != 0)
                      << " WS_EX_TOPMOST=" << ((style & WS_EX_TOPMOST) != 0)
                      << " WS_EX_TOOLWINDOW=" << ((style & WS_EX_TOOLWINDOW) != 0)
                      << " child_controls=" << (FindWindowExW(prompt, nullptr, nullptr, nullptr) != nullptr)
                      << " foreground_unchanged=" << (GetForegroundWindow() == foreground)
                      << " foreground_is_prompt=" << (GetForegroundWindow() == prompt) << " rect=" << bounds.left
                      << ',' << bounds.top << ',' << bounds.right << ',' << bounds.bottom << " work=" << work.left
                      << ',' << work.top << ',' << work.right << ',' << work.bottom << '\n';
            std::cout << "fake_consent capture=" << (capture_window(prompt, *capture) ? "saved" : "FAILED") << '\n';
            pipe.reset();
            std::cout << "fake_consent window closed after hang-up="
                      << wait_gone(window_class, tray_pid, 3s) << '\n';
            return 0;
        }
        std::cout << "fake_consent sent; waiting up to 40 s for the reply\n";
        try {
            const auto frame = pipe->read(40s);
            if (!frame) {
                std::cout << "fake_consent=NO_REPLY\n";
                return 3;
            }
            const auto reply = host::decode_consent_reply(*frame);
            std::cout << "fake_consent=REPLY id=" << reply.id << " accept=" << reply.accept
                      << " always_accept=" << reply.always_accept << '\n';
        } catch (const std::runtime_error& error) {
            std::cout << "fake_consent=HUNG_UP (" << error.what() << ")\n";
            return 4;
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "fake_consent=FAIL " << error.what() << '\n';
        return 1;
    }
}

}  // namespace

int main() {
    int argc{};
    struct Free {
        void operator()(LPWSTR* p) const noexcept { LocalFree(p); }
    };
    const std::unique_ptr<LPWSTR, Free> held(CommandLineToArgvW(GetCommandLineW(), &argc));
    if (!held) return 70;
    std::vector<std::wstring> args(held.get(), held.get() + argc);
    if (args.size() == 1U) return secure_pipe_probe();
    if (args.size() == 2U && args[1] == L"--tray-prompt") return tray_prompt_probe(false);
    if (args.size() == 3U && args[1] == L"--tray-prompt" && args[2] == L"--visible") return tray_prompt_probe(true);
    if (args.size() >= 3U && args.size() <= 6U && args[1] == L"--fake-consent") {
        bool visible{}, pairing{}, bar{};
        std::optional<std::filesystem::path> capture;
        for (std::size_t i = 2; i < args.size(); ++i) {
            if (args[i] == L"--visible" && !visible)
                visible = true;
            else if (args[i] == L"--pairing" && !pairing)
                pairing = true;
            else if (args[i] == L"--bar" && !bar)
                bar = true;
            else if (args[i] == L"--capture" && !capture && i + 1U < args.size())
                capture = args[++i];
            else
                return 64;
        }
        if (!visible || (pairing && bar)) return 64;
        return fake_consent(pairing, bar, capture);
    }
    if (args.size() == 6U && args[1] == L"--fixture-tray") return fixture_tray(args[2], args[3], args[4], args[5]);
    std::cerr << "usage: rwn-secure-pipe-probe [--tray-prompt [--visible] | --fake-consent --visible [--pairing | --bar] "
                 "[--capture file.bmp]]\n";
    return 64;
}
