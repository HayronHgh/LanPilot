// `rwn-viewer.exe --check-installed-runtime` (Task 6): the verified elevation
// of the installed runtime's agent, the runtime lease, the quit request an
// update sends to the app, and the preview windows_host slot cleanup. Every
// fixture lives in a new temporary folder; the elevation is a fake that only
// records, so nothing is elevated, installed or registered.
#include "installed_runtime.hpp"
#include "host_tray.hpp"
#include "preview_host_cleanup.hpp"
#include "rwn/core/enrollment_journal.hpp"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

// Final fix wave M5: it starts cmd.exe and fixture programs, so it exists only
// in a RWN_VIEWER_PROCESS_PROBES test build.
#if defined(LANPILOT_PROCESS_PROBES)
namespace rwn::app {
namespace {

namespace fs = std::filesystem;

int failures = 0;
void expect(const bool ok, const char* what) {
    std::cout << (ok ? "[PASS] " : "[FAIL] ") << what << '\n';
    if (!ok) ++failures;
}

void write_file(const fs::path& path, const std::string& bytes) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << bytes;
}

std::string hash_of(const fs::path& path) {
    const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    const auto hash = sha256_of(file);
    CloseHandle(file);
    return hash.value_or(std::string{});
}

std::string json_path(const fs::path& path) {
    std::string out;
    for (const wchar_t c : path.wstring()) {
        if (c == L'\\') out += "\\\\";
        else out += static_cast<char>(c);  // fixture paths are ASCII
    }
    return out;
}

const std::vector<std::wstring> program_files{
    L"rwn-viewer.exe", L"rwn-desktop-agent.exe", L"rwn-maintenance-launcher.exe", L"Start-DesktopPreview.ps1",
    L"Start-LanPilot.ps1", L"Start-LanPilotTls.ps1", L"TlsConnectionSettings.psm1", L"TrustMaintenance.psm1",
    L"ProductInstall.psm1", L"Maintain-LanPilotTrust.ps1", L"Invoke-LanPilotTrustMaintenance.ps1",
    L"Register-LanPilotMaintenance.ps1", L"Update-LanPilotTrustBundle.ps1", L"Uninstall-DesktopPreview.ps1"};

std::string inventory(const fs::path& runtime, const bool with_agent) {
    std::string out = "{";
    bool first = true;
    for (const auto& name : program_files) {
        if (!with_agent && name == host_agent_file) continue;
        if (!first) out += ",\r\n        ";
        first = false;
        out += "\"" + fs::path(name).string() + "\":  \"" + hash_of(runtime / name) + "\"";
    }
    return out + "}";
}

std::string journal(const fs::path& install, const fs::path& data, const std::string& phase,
                    const std::string& before, const std::string& after) {
    return "{\r\n    \"schema\":  2,\r\n    \"phase\":  \"" + phase + "\",\r\n    \"installRoot\":  \"" +
           json_path(install) + "\",\r\n    \"stage\":  \"" + json_path(install / ".LanPilot-stage-0") +
           "\",\r\n    \"previous\":  \"" + json_path(data / "maintenance" / "program-previous-0") +
           "\",\r\n    \"beforeHashes\":  " + before + ",\r\n    \"afterHashes\":  " + after + "\r\n}";
}

bool make_junction(const fs::path& link, const fs::path& target) {
    std::wstring command = L"cmd.exe /d /c mklink /J \"" + link.wstring() + L"\" \"" + target.wstring() + L"\" >NUL";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup,
                        &process))
        return false;
    WaitForSingleObject(process.hProcess, 10000);
    DWORD code = 1;
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return code == 0;
}

// A directory only this user and SYSTEM may open, owned by this user: what
// the enrollment journal requires of a slot.
bool make_protected_directory(const fs::path& path) {
    HANDLE token{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD size{};
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<unsigned char> storage(size);
    const bool ok = GetTokenInformation(token, TokenUser, storage.data(), size, &size) != FALSE;
    CloseHandle(token);
    if (!ok) return false;
    LPWSTR sid{};
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(storage.data())->User.Sid, &sid)) return false;
    const std::wstring sddl = std::wstring(L"O:") + sid + L"D:P(A;OICI;FA;;;" + sid + L")(A;OICI;FA;;;SY)";
    LocalFree(sid);
    PSECURITY_DESCRIPTOR descriptor{};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
        return false;
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    const bool created = CreateDirectoryW(path.c_str(), &attributes) != FALSE;
    LocalFree(descriptor);
    return created;
}

struct Recorded {
    int calls{};
    fs::path program;
    std::wstring parameters;
    bool write_refused{}, rename_refused{}, delete_refused{};
};

ElevationLauncher recording(Recorded& record, const InstallResult answer) {
    return [&record, answer](const ElevationRequest& request) {
        ++record.calls;
        record.program = request.program;
        record.parameters = request.parameters;
        // While elevated: the agent cannot be opened for writing, deleted, or
        // its runtime folder renamed (G4 / ruling 1a).
        const HANDLE writer = CreateFileW(request.program.c_str(), GENERIC_WRITE,
                                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                          OPEN_EXISTING, 0, nullptr);
        record.write_refused = writer == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION;
        if (writer != INVALID_HANDLE_VALUE) CloseHandle(writer);
        record.delete_refused = !DeleteFileW(request.program.c_str());
        const auto runtime = request.program.parent_path();
        auto moved = runtime;
        moved += L".moved";
        record.rename_refused = !MoveFileW(runtime.c_str(), moved.c_str());
        if (!record.rename_refused) MoveFileW(moved.c_str(), runtime.c_str());
        return answer;
    };
}

void check_inventory(const fs::path& root) {
    const auto install = root / L"LanPilot";
    const auto data = root / L"data";
    const auto runtime = install / L"runtime";
    for (const auto& name : program_files) write_file(runtime / name, "fixture:" + fs::path(name).string());
    const auto after = inventory(runtime, true);
    const auto agent = hash_of(runtime / host_agent_file);
    expect(agent.size() == 64, "the fixture agent hashes");
    expect(runtime_inventory_hash(journal(install, data, "committed", "null", after), install, host_agent_file) ==
               agent,
           "a committed inventory gives the agent's recorded hash");
    expect(runtime_inventory_hash(journal(install, data, "rolled_back", after, after), install, host_agent_file) ==
               agent,
           "after a rollback the restored inventory is used");
    expect(!runtime_inventory_hash(journal(install, data, "rolled_back", "null", after), install, host_agent_file),
           "a rolled-back first install has no runtime");
    for (const auto* phase : {"prepared", "activated"})
        expect(!runtime_inventory_hash(journal(install, data, phase, "null", after), install, host_agent_file),
               "an unfinished transaction is not an inventory");
    expect(!runtime_inventory_hash(journal(root / L"Other" / L"LanPilot", data, "committed", "null", after), install,
                                   host_agent_file),
           "another installation's journal is refused");
    const auto legacy = inventory(runtime, false);
    expect(!runtime_inventory_hash(journal(install, data, "committed", "null", legacy), install, host_agent_file) &&
               runtime_inventory_hash(journal(install, data, "committed", "null", legacy), install, L"rwn-viewer.exe") ==
                   hash_of(runtime / L"rwn-viewer.exe"),
           "a runtime from before the agent has no agent hash (and keeps its others)");
    auto tampered = after;
    tampered.replace(tampered.find(agent), 1, "X");
    expect(!runtime_inventory_hash(journal(install, data, "committed", "null", tampered), install, host_agent_file),
           "a malformed hash is refused");
    expect(!runtime_inventory_hash(journal(install, data, "committed", "null", "{\"rwn-desktop-agent.exe\":\"" + agent +
                                                                                    "\"}"),
                                   install, host_agent_file),
           "an inventory of other files is refused");
    auto extra = journal(install, data, "committed", "null", after);
    extra.insert(extra.size() - 1, ",\"unexpected\":1");
    expect(!runtime_inventory_hash(extra, install, host_agent_file), "an unexpected journal field is refused");
    expect(!runtime_inventory_hash("{\"schema\":2", install, host_agent_file), "truncated JSON is refused");
    expect(!runtime_inventory_hash(std::string(9000, ' ') + journal(install, data, "committed", "null", after), install,
                                   host_agent_file),
           "a journal over 8 KiB is refused");
    // PowerShell 5.1 escapes ' as \u0027 in paths.
    const auto quoted = root / L"it's" / L"LanPilot";
    auto escaped = journal(quoted, data, "committed", "null", after);
    escaped.replace(escaped.find("it's"), 4, "it\\u0027s");
    expect(runtime_inventory_hash(escaped, quoted, host_agent_file) == agent, "\\u escapes are read");
}

void check_elevation(const fs::path& root) {
    const auto install = root / L"elevate" / L"LanPilot";
    const auto data = root / L"elevate" / L"data";
    const auto runtime = install / L"runtime";
    for (const auto& name : program_files) write_file(runtime / name, "fixture:" + fs::path(name).string());
    write_file(install / L"LanPilot.exe", "fixture launcher");
    write_file(data / L"maintenance" / L"program-transaction.json",
               journal(install, data, "committed", "null", inventory(runtime, true)));
    std::atomic_bool cancelled{false};

    expect(install_root_of(runtime / L"rwn-viewer.exe") == install, "the runtime beside LanPilot.exe is installed");
    expect(!install_root_of(root / L"build" / L"rwn-viewer.exe"), "a development build is not an installation");
    {
        Recorded record;
        const auto result = run_verified_agent(install, data, L"--install-service", nullptr, cancelled,
                                               recording(record, InstallResult::installed));
        expect(result == InstallResult::installed && record.calls == 1, "a verified agent is elevated exactly once");
        expect(record.program == runtime / host_agent_file && record.parameters == L"--install-service",
               "the elevated program is the installed runtime's agent with --install-service");
        expect(record.write_refused && record.delete_refused && record.rename_refused,
               "the agent and its folder stay pinned while the elevated process runs");
        const HANDLE after = CreateFileW((runtime / host_agent_file).c_str(), GENERIC_WRITE, 0, nullptr,
                                         OPEN_EXISTING, 0, nullptr);
        expect(after != INVALID_HANDLE_VALUE, "the pin ends with the elevated process");
        if (after != INVALID_HANDLE_VALUE) CloseHandle(after);
    }
    {
        Recorded record;
        expect(run_verified_agent(install, data, L"--install-service", nullptr, cancelled,
                                  recording(record, InstallResult::declined)) == InstallResult::declined &&
                   record.calls == 1,
               "a declined administrator prompt is reported as declined");
    }
    {
        write_file(runtime / host_agent_file, "changed after installation");
        Recorded record;
        expect(run_verified_agent(install, data, L"--install-service", nullptr, cancelled,
                                  recording(record, InstallResult::installed)) == InstallResult::unavailable &&
                   record.calls == 0,
               "a changed agent is never elevated");
        write_file(runtime / host_agent_file, "fixture:rwn-desktop-agent.exe");
    }
    {
        // Task 6 fix I2(c): anything in the runtime folder the inventory does not
        // list (a DLL the agent would load beside itself, a folder) elevates
        // nothing; the inventory's own files alone are fine.
        write_file(runtime / L"version.dll", "planted");
        Recorded record;
        expect(run_verified_agent(install, data, L"--install-service", nullptr, cancelled,
                                  recording(record, InstallResult::installed)) == InstallResult::unavailable &&
                   record.calls == 0,
               "an unlisted DLL in the runtime folder: nothing elevated");
        fs::remove(runtime / L"version.dll");
        fs::create_directories(runtime / L"nested");
        expect(run_verified_agent(install, data, L"--install-service", nullptr, cancelled,
                                  recording(record, InstallResult::installed)) == InstallResult::unavailable &&
                   record.calls == 0,
               "a folder in the runtime folder: nothing elevated");
        fs::remove(runtime / L"nested");
        expect(run_verified_agent(install, data, L"--install-service", nullptr, cancelled,
                                  recording(record, InstallResult::installed)) == InstallResult::installed &&
                   record.calls == 1,
               "only the inventory's files: elevated once");
    }
    {
        const auto journal_file = data / L"maintenance" / L"program-transaction.json";
        write_file(journal_file, journal(install, data, "prepared", "null", inventory(runtime, true)));
        Recorded record;
        expect(run_verified_agent(install, data, L"--install-service", nullptr, cancelled,
                                  recording(record, InstallResult::installed)) == InstallResult::unavailable &&
                   record.calls == 0,
               "an unfinished runtime transaction elevates nothing");
        fs::remove(journal_file);
        expect(run_verified_agent(install, data, L"--install-service", nullptr, cancelled,
                                  recording(record, InstallResult::installed)) == InstallResult::unavailable &&
                   record.calls == 0,
               "no inventory: nothing elevated");
        write_file(journal_file, journal(install, data, "committed", "null", inventory(runtime, true)));
    }
    {
        // A linked runtime (or install) folder is refused, whatever it holds.
        const auto real = root / L"elevate" / L"elsewhere";
        fs::create_directories(real);
        fs::copy(runtime, real / L"runtime");
        const auto linked = root / L"elevate" / L"linked";
        fs::create_directories(linked);
        const auto linked_install = linked / L"LanPilot";
        fs::create_directories(linked_install);
        write_file(linked_install / L"LanPilot.exe", "fixture launcher");
        const bool junction = make_junction(linked_install / L"runtime", real / L"runtime");
        Recorded record;
        expect(junction && !install_root_of(linked_install / L"runtime" / L"rwn-viewer.exe") &&
                   run_verified_agent(linked_install, data, L"--install-service", nullptr, cancelled,
                                      recording(record, InstallResult::installed)) == InstallResult::unavailable &&
                   record.calls == 0,
               "a linked runtime folder elevates nothing");
        if (junction) RemoveDirectoryW((linked_install / L"runtime").c_str());
    }
    {
        // The default 這台電腦 install of a development build: nothing elevated.
        Recorded record;
        expect(run_verified_agent(root / L"nowhere" / L"LanPilot", data, L"--install-service", nullptr, cancelled,
                                  recording(record, InstallResult::installed)) == InstallResult::unavailable &&
                   record.calls == 0,
               "no installed runtime: nothing elevated");
    }
}

void check_lease(const fs::path& root) {
    const auto data = root / L"lease";
    expect(open_runtime_lease(data) == nullptr, "no maintenance folder: no lease");
    fs::create_directories(data / L"maintenance");
    const HANDLE lease = open_runtime_lease(data);
    expect(lease != nullptr, "the app's runtime lease opens");
    const auto lock = data / L"maintenance" / L"runtime-in-use.lock";
    // ProductInstall's update and removal open it with FileShare.None.
    HANDLE updater = CreateFileW(lock.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS, 0, nullptr);
    expect(updater == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION,
           "an update cannot take the runtime while the app holds its lease");
    if (updater != INVALID_HANDLE_VALUE) CloseHandle(updater);
    // ProductInstall's launch lease (FileShare.ReadWrite) still opens.
    const HANDLE launch = CreateFileW(lock.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                      nullptr, OPEN_ALWAYS, 0, nullptr);
    expect(launch != INVALID_HANDLE_VALUE, "a launch lease is shared with the app's");
    if (launch != INVALID_HANDLE_VALUE) CloseHandle(launch);
    if (lease) CloseHandle(lease);
    updater = CreateFileW(lock.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS, 0, nullptr);
    expect(updater != INVALID_HANDLE_VALUE, "after the app quits an update takes the runtime");
    if (updater != INVALID_HANDLE_VALUE) CloseHandle(updater);
}

// A stand-in for the app's window on its own thread: quits on the request
// (as 結束 LanPilot does) unless told to ignore it.
struct FakeApp {
    std::wstring window_class;
    bool ignore{};
    HWND window{};
    std::thread thread;
    std::atomic_bool ready{false};

    static LRESULT CALLBACK procedure(const HWND window, const UINT message, const WPARAM wparam, const LPARAM lparam) {
        auto* self = reinterpret_cast<FakeApp*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (message == app_quit_message() && self && !self->ignore) {
            DestroyWindow(window);
            return 0;
        }
        if (message == WM_DESTROY) PostQuitMessage(0);
        return DefWindowProcW(window, message, wparam, lparam);
    }
    void start() {
        thread = std::thread([this] {
            WNDCLASSW type{};
            type.lpfnWndProc = &FakeApp::procedure;
            type.hInstance = GetModuleHandleW(nullptr);
            type.lpszClassName = window_class.c_str();
            RegisterClassW(&type);
            window = CreateWindowExW(0, window_class.c_str(), L"", WS_OVERLAPPED, 0, 0, 1, 1, nullptr, nullptr,
                                     type.hInstance, nullptr);
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));
            ready = true;
            MSG message{};
            while (GetMessageW(&message, nullptr, 0, 0) > 0) DispatchMessageW(&message);
        });
        while (!ready) Sleep(5);
    }
    void stop() {
        if (IsWindow(window)) PostMessageW(window, WM_CLOSE, 0, 0);
        if (thread.joinable()) thread.join();
    }
};

void check_quit() {
    std::wstring image(32768, L'\0');
    image.resize(GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size())));
    const auto window_class = L"LanPilot.App.Probe." + std::to_wstring(GetCurrentProcessId());
    expect(request_app_quit(window_class, image, std::chrono::milliseconds(200)) == AppQuit::none,
           "no running app: nothing to ask");
    FakeApp app;
    app.window_class = window_class;
    app.start();
    expect(request_app_quit(window_class, fs::path(image).parent_path() / L"another.exe",
                            std::chrono::milliseconds(200)) == AppQuit::none &&
               IsWindow(app.window),
           "a window of another program with the class name is never asked");
    expect(request_app_quit(window_class, image, std::chrono::seconds(5)) == AppQuit::quit && !IsWindow(app.window),
           "the running app is asked to quit and goes");
    app.stop();
    FakeApp stubborn;
    stubborn.window_class = window_class + L".2";
    stubborn.ignore = true;
    stubborn.start();
    expect(request_app_quit(stubborn.window_class, image, std::chrono::milliseconds(300)) == AppQuit::still_running,
           "an app that does not quit is reported still running");
    stubborn.stop();
}

void check_preview_cleanup(const fs::path& root) {
    const auto data = root / L"cleanup";
    const std::vector<fs::path> kept{data / L"connections" / L"default.json",
                                     data / L"maintenance" / L"trust-renewal.json",
                                     data / L"enrollment" / L"enrollment.pending",
                                     data / L"identity" / L"enrolled-v1" / L"mac.bin",
                                     data / L"windows-lan-client" / L"connection.json"};
    std::vector<std::string> before;
    for (const auto& file : kept) {
        write_file(file, "keep:" + file.filename().string());
        before.push_back(hash_of(file));
    }
    expect(retire_preview_host(data) == PreviewHostCleanup::absent, "no preview slot: nothing to remove");
    const auto slot = data / L"windows-lan-host";
    expect(make_protected_directory(slot), "the fixture slot is created protected");
    write_file(slot / L"host.json", "{\"preview\":true}");
    // Task 6 fix M2: the certificates and keys go first; the slot (its records)
    // goes only when they all did. Otherwise it stays, for a later retry.
    int asked = 0;
    expect(retire_preview_host(data, [&](core::enrollment::FileEnrollmentJournal&) {
               ++asked;
               return false;
           }) == PreviewHostCleanup::incomplete &&
               asked == 1 && fs::exists(slot / L"host.json"),
           "a certificate or key that stays keeps the slot's records (incomplete)");
    expect(retire_preview_host(data, [&](core::enrollment::FileEnrollmentJournal&) -> bool {
               ++asked;
               throw std::runtime_error("store unavailable");
           }) == PreviewHostCleanup::incomplete &&
               asked == 2 && fs::exists(slot / L"host.json"),
           "a store that fails keeps the slot's records (incomplete)");
    expect(retire_preview_host(data) == PreviewHostCleanup::removed && !fs::exists(slot),
           "the preview windows_host slot is removed");
    bool same = true;
    for (std::size_t i = 0; i < kept.size(); ++i) same = same && hash_of(kept[i]) == before[i];
    expect(same, "Mac pairings, the other slot, default.json and trust-renewal.json are untouched");
    // An unprotected (or linked) slot is refused: nothing is removed.
    fs::create_directories(slot);
    write_file(slot / L"host.json", "{}");
    bool refused = false;
    try {
        static_cast<void>(retire_preview_host(data));
    } catch (const std::exception&) {
        refused = true;
    }
    expect(refused && fs::exists(slot / L"host.json"), "a slot without the slot's protection is refused");
    fs::remove_all(slot);
}

// Task 6 fix M6: the Run value the app writes is the installer's: the
// launcher with --tray, plus --data-root for a data root other than the
// default.
void check_startup_command() {
    const std::wstring launcher = LR"(C:\Users\someone\AppData\Local\Programs\LanPilot\LanPilot.exe)";
    const auto standard = default_data_root();
    expect(!standard.empty() && host_tray_startup_command(launcher, standard) == L"\"" + launcher + L"\" --tray",
           "the default data root: \"<launcher>\" --tray");
    expect(host_tray_startup_command(launcher, {}) == L"\"" + launcher + L"\" --tray",
           "no data root given: \"<launcher>\" --tray");
    expect(host_tray_startup_command(launcher, LR"(D:\LanPilot state)") ==
               L"\"" + launcher + LR"(" --tray --data-root "D:\LanPilot state")",
           "another data root: --tray --data-root \"<root>\"");
    expect(host_tray_startup_command(launcher, standard.wstring() + L"\\") == L"\"" + launcher + L"\" --tray",
           "the default data root with a trailing separator is still the default");
    expect(host_tray_startup_command(launcher, LR"(D:\bad"root)").empty() &&
               host_tray_startup_command(LR"(C:\bad"launcher.exe)", standard).empty(),
           "a quote in either path writes no Run value");
}

}  // namespace

int check_installed_runtime() {
    wchar_t temp[MAX_PATH + 1]{};
    GetTempPathW(MAX_PATH + 1, temp);
    // The long form: a runner's TEMP may be an 8.3 path (C:\Users\RUNNER~1\...),
    // which the pinned agent's final path (always long) would never match.
    std::wstring base(temp);
    if (const DWORD needed = GetLongPathNameW(temp, nullptr, 0); needed > 0) {
        std::wstring expanded(needed, L'\0');
        const DWORD written = GetLongPathNameW(temp, expanded.data(), needed);
        if (written > 0 && written < needed) base.assign(expanded.data(), written);
    }
    GUID guid{};
    CoCreateGuid(&guid);
    wchar_t unique[40]{};
    StringFromGUID2(guid, unique, 40);
    const auto root = fs::path(base) / (std::wstring(L"lanpilot-installed-runtime-") + unique);
    fs::create_directories(root);
    try {
        check_inventory(root / L"inventory");
        check_elevation(root);
        check_lease(root);
        check_quit();
        check_preview_cleanup(root);
        check_startup_command();
    } catch (const std::exception& error) {
        std::cout << "[FAIL] unexpected exception: " << error.what() << '\n';
        ++failures;
    }
    std::error_code ignored;
    fs::remove_all(root, ignored);
    if (failures == 0) std::cout << "installed_runtime=PASS\n";
    return failures == 0 ? 0 : 1;
}

}  // namespace rwn::app
#endif
