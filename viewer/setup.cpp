// Offline per-user setup. Both payload and fixed driver are PE resources.
// No downloaded code, script-path option, identity or trust changes.
//
// Plan 2 Task 6: drawn with the shared UI kit (viewer/ui), every visible
// string from strings.hpp in zh-TW and en. One opt-in step elevates: when
// "允許這台電腦被遠端控制（需要系統管理員）" is ticked (default off), and only
// after the per-user install succeeded, the installed runtime's own
// rwn-desktop-agent.exe runs --install-service through one administrator
// prompt (installed_runtime.hpp: run_verified_agent pins it share-read only,
// checks its SHA-256 against the runtime inventory, then ShellExecuteExW
// "runas"). Declining the prompt keeps the install and says so. Before an
// update, a running LanPilot app is asked to quit (request_app_quit) so the
// runtime it holds can be replaced.
#include "installed_runtime.hpp"
#include "rwn/platform/windows/detached_thread.hpp"
#include "rwn/platform/windows/schannel_fallback.hpp"
#include "ui/render.hpp"
#include "ui/ui_kit.hpp"

#include <windows.h>
#include <oleacc.h>
#include <shellapi.h>
#include <shlobj.h>
#include <sddl.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {
namespace fs = std::filesystem;
namespace ui = rwn::ui;
using rwn::app::AppQuit;
using rwn::app::ElevationLauncher;
using rwn::app::ElevationRequest;
using rwn::app::InstallResult;
using ui::Str;

constexpr UINT tick = 1;
constexpr UINT msg_app_quit = WM_APP + 1;   // wParam: AppQuit
constexpr UINT msg_host_done = WM_APP + 2;  // wParam: HostOutcome
constexpr int id_action = 1001;             // never IDOK: Enter alone never accepts (G5)
constexpr int id_open = 1002;
constexpr int id_host = 1003;

// ---- the layout (DIP, 8 DIP grid; scaled by the window's DPI) -----------------

constexpr int client_width = 600;   // >= the kit's 560 DIP minimum
constexpr int client_height = 640;  // >= the kit's 640 DIP minimum
constexpr int ring = 4;             // room for the kit's focus ring around a control

enum class Type { heading, body, strong, caption };
struct TypeSpec {
    int size;
    int weight;
};
constexpr TypeSpec type_spec(const Type type) {
    switch (type) {
    case Type::heading: return {28, FW_SEMIBOLD};
    case Type::strong: return {16, FW_SEMIBOLD};
    case Type::caption: return {13, FW_NORMAL};
    case Type::body: break;
    }
    return {16, FW_NORMAL};
}

struct Layout {
    RECT mark{}, edition{}, version{}, heading{}, intro{}, location_label{}, location{}, card{}, host{}, host_box{},
        host_label{}, host_detail{}, license{}, status_title{}, status_detail{}, progress{}, footer{}, open{},
        action{};
};

[[nodiscard]] RECT dip_rect(const ui::Scale s, const int left, const int top, const int right, const int bottom) {
    return {s.px(left), s.px(top), s.px(right), s.px(bottom)};
}

[[nodiscard]] HFONT type_font(ui::Scale s, Type type);

// Final fix wave M1: the host option card is as tall as its two texts wrap to
// (measured, DT_CALCRECT|DT_WORDBREAK; at most 2 and 3 lines, G3); the
// license and status move up with its bottom (the status keeps its bottom).
constexpr int option_line_dip = 24, detail_line_dip = 20;
[[nodiscard]] Layout layout_for(const ui::Scale s) {
    Layout l;
    const int label_lines = std::clamp(
        ui::wrapped_lines(type_font(s, Type::body), ui::text(Str::setup_host_option), s.px(472)), 1, 2);
    const int detail_lines = std::clamp(
        ui::wrapped_lines(type_font(s, Type::caption), ui::text(Str::setup_host_detail), s.px(472)), 1, 3);
    const int label_bottom = 276 + option_line_dip * label_lines;
    const int detail_bottom = label_bottom + 8 + detail_line_dip * detail_lines;
    const int card_bottom = detail_bottom + 20;
    const int up = 412 - card_bottom;
    l.mark = dip_rect(s, 32, 32, 68, 68);
    l.edition = dip_rect(s, 84, 38, 400, 62);
    l.version = dip_rect(s, 408, 40, 568, 60);
    l.heading = dip_rect(s, 32, 92, 568, 132);
    l.intro = dip_rect(s, 32, 140, 568, 188);
    l.location_label = dip_rect(s, 32, 204, 568, 224);
    l.location = dip_rect(s, 32, 224, 568, 244);
    l.card = dip_rect(s, 32, 260, 568, card_bottom);
    // The checkbox row is one control (box and label), with room for its ring.
    l.host = dip_rect(s, 48 - ring, 276 - ring, 552 + ring, label_bottom + ring);
    l.host_box = dip_rect(s, 48, 278, 68, 298);
    l.host_label = dip_rect(s, 80, 276, 552, label_bottom);
    l.host_detail = dip_rect(s, 80, label_bottom + 8, 552, detail_bottom);
    l.license = dip_rect(s, 32, 424 - up, 568, 444 - up);
    l.status_title = dip_rect(s, 32, 456 - up, 568, 480 - up);
    l.status_detail = dip_rect(s, 32, 484 - up, 568, 544);
    l.progress = dip_rect(s, 32, 552, 568, 556);
    l.footer = dip_rect(s, 0, 568, client_width, client_height);
    l.open = dip_rect(s, 192, 584, 372, 624);
    l.action = dip_rect(s, 388, 584, 568, 624);
    return l;
}

// The DIP box each text must fit (G3), in lines of its type.
struct TextBox {
    int width_dip;
    Type type;
    int lines;
};
constexpr TextBox edition_box{316, Type::strong, 1}, version_box{160, Type::caption, 1},
    heading_box{536, Type::heading, 1}, intro_box{536, Type::body, 2}, location_box{536, Type::caption, 1},
    host_label_box{472, Type::body, 2}, host_detail_box{472, Type::caption, 3}, license_box{536, Type::caption, 1},
    status_title_box{536, Type::strong, 1}, status_detail_box{536, Type::caption, 3},
    button_box{180 - 32, Type::body, 1};

// ---- state ---------------------------------------------------------------------

enum class Phase { ready, closing_app, installing, host, done, failed };
enum class HostOutcome { off, installed, declined, failed, unverified };
// Why an install failed (fix M3): the driver's path-free reason code.
// integrity: the setup package failed its own check (nothing changed); damaged:
// installed or staged files failed one (Task 7); neither is retried.
enum class Failure { other, app_running, integrity, damaged };
// A failure that the same setup cannot fix by trying again: its button closes.
[[nodiscard]] constexpr bool no_retry(const Failure failure) {
    return failure == Failure::integrity || failure == Failure::damaged;
}

struct Setup {
    HWND window{}, action{}, open{}, host{};
    std::vector<HWND> texts;  // owner-drawn STATICs, so screen readers read them
    UINT dpi = 96;
    ui::Theme theme = ui::Theme::current();
    Phase phase = Phase::ready;
    bool installed_before{};
    bool host_option{};  // off (R6.1), unless LanPilotHost is installed (fix M7)
    HostOutcome host_outcome = HostOutcome::off;
    Failure failure = Failure::other;
    Str status_title = Str::setup_ready_install, status_detail = Str::setup_ready_detail;
    bool status_error{}, status_success{};
    IAccPropServices* accessibility{};
};
Setup state;

bool running{}, hidden{}, ui_probe{}, workspace_created{}, pair_probe{};
// Final fix wave M8: the update closed a running app (request_app_quit
// answered quit), so a finished install starts it again in the
// notification area, as sign-in would. The probe records the command.
bool app_was_running{};
std::wstring relaunched;
int probe_result = 1;
std::atomic_int elevations{0};  // counted for the probes; production elevates at most once
HANDLE child{}, log_handle{};
std::vector<HANDLE> held;
fs::path workspace, install_root, data_root;
std::atomic_bool cancelled{false};
ElevationLauncher launcher = rwn::app::shell_execute_elevated;

std::wstring quote(const std::wstring& value) {
    std::wstring out = L"\"";
    std::size_t slashes{};
    for (wchar_t ch : value) {
        if (ch == L'\\') {
            ++slashes;
            continue;
        }
        out.append(ch == L'\"' ? slashes * 2 + 1 : slashes, L'\\');
        slashes = 0;
        out += ch;
    }
    out.append(slashes * 2, L'\\');
    return out + L'\"';
}

fs::path local_data() {
    PWSTR value{};
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DEFAULT, nullptr, &value)))
        throw std::runtime_error("Local application data is unavailable.");
    fs::path result(value);
    CoTaskMemFree(value);
    return result;
}

// G4: the install folder without the user's own profile path.
std::wstring display_location() {
    const auto local = local_data().wstring();
    auto text = install_root.wstring();
    if (text.size() >= local.size() &&
        CompareStringOrdinal(text.c_str(), static_cast<int>(local.size()), local.c_str(),
                             static_cast<int>(local.size()), TRUE) == CSTR_EQUAL)
        text = L"%LOCALAPPDATA%" + text.substr(local.size());
    return text;
}

void print(const std::string& line) {
    const HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!out || out == INVALID_HANDLE_VALUE) return;
    const auto text = line + "\n";
    DWORD written{};
    WriteFile(out, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
}

bool create_workspace(const fs::path& path) {
    HANDLE token{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD bytes{};
    GetTokenInformation(token, TokenUser, nullptr, 0, &bytes);
    std::vector<unsigned char> storage(bytes);
    const auto ok = GetTokenInformation(token, TokenUser, storage.data(), bytes, &bytes);
    CloseHandle(token);
    if (!ok) return false;
    LPWSTR sid{};
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(storage.data())->User.Sid, &sid)) return false;
    const auto dacl = std::wstring(L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;") + sid + L")";
    LocalFree(sid);
    PSECURITY_DESCRIPTOR descriptor{};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(dacl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
        return false;
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    const auto created = CreateDirectoryW(path.c_str(), &attributes);
    LocalFree(descriptor);
    return created != FALSE;
}

bool unlinked(fs::path path) {
    while (!path.empty()) {
        const auto attrs = GetFileAttributesW(path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
        const auto parent = path.parent_path();
        if (parent == path) break;
        path = parent;
    }
    return true;
}

void resource_file(int id, const wchar_t* name) {
    auto resource = FindResourceW(nullptr, MAKEINTRESOURCEW(id), MAKEINTRESOURCEW(10));
    auto loaded = resource ? LoadResource(nullptr, resource) : nullptr;
    const DWORD size = resource ? SizeofResource(nullptr, resource) : 0;
    if (!loaded || !size || size > 268435456) throw std::runtime_error("Embedded setup package is unavailable.");
    auto path = workspace / name;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) throw std::runtime_error("Cannot prepare setup package.");
    DWORD written{};
    const auto ok = WriteFile(file, LockResource(loaded), size, &written, nullptr);
    CloseHandle(file);
    if (!ok || written != size) throw std::runtime_error("Cannot write setup package.");
    file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                       nullptr);
    if (file == INVALID_HANDLE_VALUE) throw std::runtime_error("Cannot lock setup package.");
    held.push_back(file);
}

void cleanup() {
    if (child) {
        CloseHandle(child);
        child = nullptr;
    }
    if (log_handle) {
        CloseHandle(log_handle);
        log_handle = nullptr;
    }
    for (auto handle : held) CloseHandle(handle);
    held.clear();
    // Only the unique directory created by this process, with checked ancestry.
    if (workspace_created && !workspace.empty() && unlinked(workspace) &&
        workspace.filename().wstring().starts_with(L"LanPilot-Setup-")) {
        std::error_code error;
        fs::remove_all(workspace, error);
    }
    workspace_created = false;
}

void start(bool verify) {
    if (running) return;
    wchar_t temp[32768]{};
    if (!GetTempPathW(32768, temp) || !unlinked(fs::path(temp)))
        throw std::runtime_error("A regular local temporary directory is required.");
    GUID guid{};
    if (FAILED(CoCreateGuid(&guid))) throw std::runtime_error("Cannot create setup workspace.");
    wchar_t unique[40]{};
    StringFromGUID2(guid, unique, 40);
    workspace = fs::path(temp) / (std::wstring(L"LanPilot-Setup-") + unique);
    workspace_created = create_workspace(workspace);
    if (!workspace_created || !unlinked(workspace)) throw std::runtime_error("Cannot create a private setup workspace.");
    resource_file(101, L"payload.zip");
    resource_file(102, L"driver.ps1");
    SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
    log_handle = CreateFileW((workspace / L"result.log").c_str(), GENERIC_WRITE, FILE_SHARE_READ, &security,
                             CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (log_handle == INVALID_HANDLE_VALUE) {
        log_handle = nullptr;
        throw std::runtime_error("Cannot create setup result log.");
    }
    wchar_t system[MAX_PATH]{};
    if (!GetSystemDirectoryW(system, MAX_PATH)) throw std::runtime_error("System PowerShell is unavailable.");
    auto host = fs::path(system) / L"WindowsPowerShell/v1.0/powershell.exe";
    auto command = quote(host.wstring()) + L" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File " +
                   quote((workspace / L"driver.ps1").wstring()) +
                   (verify ? (pair_probe ? L" pair-check" : L" verify") : L" install");
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    startup.wShowWindow = SW_HIDE;
    startup.hStdOutput = log_handle;
    startup.hStdError = log_handle;
    HANDLE input = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &security, OPEN_EXISTING, 0,
                               nullptr);
    startup.hStdInput = input;
    PROCESS_INFORMATION process{};
    // Deliberately do NOT kill the installer mid-transaction when setup closes.
    // Normal UI close is disabled during activation; OS interruption is journaled.
    const auto ok = CreateProcessW(host.c_str(), command.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr,
                                   workspace.c_str(), &startup, &process);
    if (input != INVALID_HANDLE_VALUE) CloseHandle(input);
    if (!ok) throw std::runtime_error("Cannot start the Windows installer.");
    child = process.hProcess;
    CloseHandle(process.hThread);
    running = true;
}

// ---- why an install failed (fix M3) ---------------------------------------------

// The last "setup_reason=<code>" line the driver wrote (Setup-Driver.ps1):
// app_running, integrity, damaged or anything else (other). The log holds no path
// setup shows; only this code is read from it.
[[nodiscard]] Failure failure_from_log(const std::string_view log) {
    constexpr std::string_view key = "setup_reason=";
    const auto at = log.rfind(key);
    if (at == std::string_view::npos || (at > 0 && log[at - 1] != '\n')) return Failure::other;
    auto code = log.substr(at + key.size());
    code = code.substr(0, code.find_first_of("\r\n"));
    if (code == "app_running") return Failure::app_running;
    if (code == "integrity") return Failure::integrity;
    if (code == "damaged") return Failure::damaged;
    return Failure::other;
}

// The reason in this install's result.log (at most its last 64 KiB).
[[nodiscard]] Failure read_failure() {
    if (workspace.empty()) return Failure::other;
    const HANDLE file = CreateFileW((workspace / L"result.log").c_str(), GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return Failure::other;
    std::string bytes;
    LARGE_INTEGER size{};
    if (GetFileSizeEx(file, &size) && size.QuadPart > 0) {
        constexpr LONGLONG tail = 64 * 1024;
        LARGE_INTEGER from{};
        from.QuadPart = size.QuadPart > tail ? size.QuadPart - tail : 0;
        bytes.resize(static_cast<std::size_t>(size.QuadPart - from.QuadPart));
        DWORD read{};
        if (!SetFilePointerEx(file, from, nullptr, FILE_BEGIN) ||
            !ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr))
            read = 0;
        bytes.resize(read);
    }
    CloseHandle(file);
    return failure_from_log(bytes);
}

// M7: the option starts ticked when LanPilotHost is already installed, so
// an update also updates the service. `installed` is the SCM query in
// production and a fake in the probes.
[[nodiscard]] bool initial_host_option(const std::function<bool()>& installed) {
    return installed && installed();
}

// Whether the LanPilotHost service exists (a read-only query).
[[nodiscard]] bool host_service_installed() {
    const SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return false;
    const SC_HANDLE service = OpenServiceW(manager, L"LanPilotHost", SERVICE_QUERY_STATUS);
    if (service) CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return service != nullptr;
}

// ---- the host option (R6.1, R6.2) ------------------------------------------------

// After a successful per-user install: off elevates nothing; on runs the one
// elevated, verified --install-service. Any outcome keeps the install.
HostOutcome run_host_option(const bool on, const fs::path& install, const fs::path& data, const HWND owner,
                            const ElevationLauncher& launch) {
    if (!on) return HostOutcome::off;
    const ElevationLauncher counting = [&](const ElevationRequest& request) {
        ++elevations;
        return launch(request);
    };
    switch (rwn::app::run_verified_agent(install, data, L"--install-service", owner, cancelled, counting)) {
    case InstallResult::installed: return HostOutcome::installed;
    case InstallResult::declined: return HostOutcome::declined;
    case InstallResult::failed: return HostOutcome::failed;
    case InstallResult::unavailable: break;
    }
    return HostOutcome::unverified;
}

[[nodiscard]] const char* outcome_name(const HostOutcome outcome) {
    switch (outcome) {
    case HostOutcome::off: return "off";
    case HostOutcome::installed: return "installed";
    case HostOutcome::declined: return "declined";
    case HostOutcome::failed: return "failed";
    case HostOutcome::unverified: break;
    }
    return "unverified";
}

[[nodiscard]] Str outcome_text(const HostOutcome outcome) {
    switch (outcome) {
    case HostOutcome::installed: return Str::setup_host_done;
    case HostOutcome::declined: return Str::setup_host_declined;
    case HostOutcome::failed: return Str::setup_host_failed;
    case HostOutcome::unverified: return Str::setup_host_unverified;
    case HostOutcome::off: break;
    }
    return Str::setup_done_detail;
}

// ---- drawing ---------------------------------------------------------------------

[[nodiscard]] ui::Scale scale() { return ui::Scale{state.dpi}; }

[[nodiscard]] HFONT type_font(const ui::Scale s, const Type type) {
    const auto spec = type_spec(type);
    return ui::font(s, spec.size, spec.weight);
}

void fill(const HDC dc, const RECT& rect, const COLORREF color) {
    SetDCBrushColor(dc, color);
    FillRect(dc, &rect, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
}

void draw_wrapped(const HDC dc, RECT rect, const std::wstring_view text, const HFONT font, const COLORREF color,
                  const UINT extra = 0) {
    const auto old = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, color);
    DrawTextW(dc, text.data(), static_cast<int>(text.size()), &rect,
              DT_LEFT | DT_TOP | DT_WORDBREAK | DT_NOPREFIX | extra);
    SelectObject(dc, old);
}

// One text of the window: its text, place, type and colours now.
struct TextItem {
    std::wstring text;
    RECT rect;
    Type type;
    COLORREF color;
    COLORREF background;
    UINT extra;  // DT_PATH_ELLIPSIS for the location
};

[[nodiscard]] std::vector<TextItem> text_items() {
    const auto s = scale();
    const auto l = layout_for(s);
    const auto& t = state.theme;
    const COLORREF status = state.status_error ? t.error_text : state.status_success ? t.online_text : t.text;
#ifdef LANPILOT_PERSONAL_SETUP
    const Str edition = Str::setup_edition_personal, license = Str::setup_license_personal;
#else
    const Str edition = Str::setup_edition, license = Str::setup_license;
#endif
    // The status texts stay last (set_status announces the last one).
    return {
        {std::wstring(ui::text(edition)), l.edition, Type::strong, t.text, t.background, 0},
        {ui::format(Str::setup_version, LANPILOT_SETUP_VERSION), l.version, Type::caption, t.muted, t.background, 0},
        {std::wstring(ui::text(state.installed_before ? Str::setup_update_title : Str::setup_install_title)),
         l.heading, Type::heading, t.text, t.background, 0},
        {std::wstring(ui::text(Str::setup_intro)), l.intro, Type::body, t.muted, t.background, 0},
        {std::wstring(ui::text(Str::setup_location)), l.location_label, Type::caption, t.muted, t.background, 0},
        {display_location(), l.location, Type::caption, t.text, t.background, DT_PATH_ELLIPSIS | DT_SINGLELINE},
        {std::wstring(ui::text(Str::setup_host_detail)), l.host_detail, Type::caption, t.muted, t.surface, 0},
        {std::wstring(ui::text(license)), l.license, Type::caption, t.muted, t.background, 0},
        {std::wstring(ui::text(state.status_title)), l.status_title, Type::strong, status, t.background, 0},
        {std::wstring(ui::text(state.status_detail)), l.status_detail, Type::caption, t.muted, t.background, 0},
    };
}

void draw_text_item(const HDC dc, const TextItem& item, const RECT& at) {
    fill(dc, at, item.background);
    draw_wrapped(dc, at, item.text, type_font(scale(), item.type), item.color, item.extra);
}

[[nodiscard]] bool busy() {
    return running || state.phase == Phase::closing_app || state.phase == Phase::installing ||
           state.phase == Phase::host;
}

void paint_background(const HDC dc) {
    const auto s = scale();
    const auto l = layout_for(s);
    const auto& t = state.theme;
    RECT client{0, 0, s.px(client_width), s.px(client_height)};
    fill(dc, client, t.background);
    fill(dc, l.footer, t.surface);
    ui::draw_card(dc, l.card, t, s);
    // The LanPilot mark: a screen on a stand, in the accent.
    SetDCBrushColor(dc, t.accent);
    SetDCPenColor(dc, t.accent);
    const auto old_brush = SelectObject(dc, GetStockObject(DC_BRUSH));
    const auto old_pen = SelectObject(dc, GetStockObject(DC_PEN));
    const int radius = s.px(ui::corner_radius_dip);
    RoundRect(dc, l.mark.left, l.mark.top, l.mark.right, l.mark.bottom, radius, radius);
    SelectObject(dc, GetStockObject(NULL_BRUSH));
    const auto pen = CreatePen(PS_SOLID, std::max(1, s.px(2)), t.accent_text);
    SelectObject(dc, pen);
    Rectangle(dc, l.mark.left + s.px(7), l.mark.top + s.px(8), l.mark.right - s.px(7), l.mark.top + s.px(24));
    MoveToEx(dc, l.mark.left + s.px(18), l.mark.top + s.px(24), nullptr);
    LineTo(dc, l.mark.left + s.px(18), l.mark.top + s.px(30));
    MoveToEx(dc, l.mark.left + s.px(12), l.mark.top + s.px(30), nullptr);
    LineTo(dc, l.mark.left + s.px(25), l.mark.top + s.px(30));
    SelectObject(dc, old_pen);
    SelectObject(dc, old_brush);
    DeleteObject(pen);
    // While something runs: an indeterminate bar, moved by the timer.
    if (busy()) {
        fill(dc, l.progress, t.border);
        const int width = l.progress.right - l.progress.left;
        const int segment = width / 4;
        const int offset =
            static_cast<int>((GetTickCount64() / 8) % static_cast<ULONGLONG>(width + segment)) - segment;
        RECT bar{std::max(l.progress.left, l.progress.left + offset), l.progress.top,
                 std::min(l.progress.right, l.progress.left + offset + segment), l.progress.bottom};
        if (bar.right > bar.left) fill(dc, bar, t.accent);
    }
}

void draw_checkbox(const HDC dc, const RECT& control, const bool checked, const bool focused, const bool disabled) {
    const auto s = scale();
    const auto l = layout_for(s);
    const auto& t = state.theme;
    // Coordinates relative to the control.
    const auto local = [&](RECT r) {
        OffsetRect(&r, -l.host.left, -l.host.top);
        return r;
    };
    fill(dc, control, t.surface);
    const RECT box = local(l.host_box);
    SetDCBrushColor(dc, disabled ? t.disabled_fill : checked ? t.accent : t.surface);
    SetDCPenColor(dc, disabled ? t.disabled_text : checked ? t.accent : t.muted);
    const auto old_brush = SelectObject(dc, GetStockObject(DC_BRUSH));
    const auto old_pen = SelectObject(dc, GetStockObject(DC_PEN));
    RoundRect(dc, box.left, box.top, box.right, box.bottom, s.px(4), s.px(4));
    if (checked) {
        const auto pen = CreatePen(PS_SOLID, std::max(1, s.px(2)), disabled ? t.disabled_text : t.accent_text);
        SelectObject(dc, pen);
        const LONG w = box.right - box.left, h = box.bottom - box.top;
        const POINT mark[3]{{box.left + w * 22 / 100, box.top + h * 52 / 100},
                            {box.left + w * 42 / 100, box.top + h * 72 / 100},
                            {box.left + w * 78 / 100, box.top + h * 30 / 100}};
        Polyline(dc, mark, 3);
        SelectObject(dc, GetStockObject(DC_PEN));
        DeleteObject(pen);
    }
    draw_wrapped(dc, local(l.host_label), ui::text(Str::setup_host_option), type_font(s, Type::body),
                 disabled ? t.disabled_text : t.text);
    if (focused) {
        // The kit's ring: 2 DIP outside the row, 2 DIP wide.
        RECT r = control;
        InflateRect(&r, -s.px(1), -s.px(1));
        const auto ring_pen = CreatePen(PS_SOLID, std::max(1, s.px(2)),
                                        ui::contrast_ratio(t.accent, t.surface) >= 3.0 ? t.accent : t.text);
        SelectObject(dc, ring_pen);
        SelectObject(dc, GetStockObject(NULL_BRUSH));
        const int diameter = s.px(ui::corner_radius_dip) * 2;
        RoundRect(dc, r.left, r.top, r.right, r.bottom, diameter, diameter);
        SelectObject(dc, GetStockObject(DC_PEN));
        DeleteObject(ring_pen);
    }
    SelectObject(dc, old_pen);
    SelectObject(dc, old_brush);
}

// ---- controls, names and state ------------------------------------------------

// MSAA annotation ids (oleacc.h), spelled out so no GUID library is needed:
// CLSID_AccPropServices, IID_IAccPropServices, PROPID_ACC_ROLE, PROPID_ACC_STATE.
constexpr GUID acc_prop_services_class{0xb5f8350b, 0x0548, 0x48b1, {0xa6, 0xee, 0x88, 0xbd, 0x00, 0xb4, 0xa5, 0xe7}};
constexpr GUID acc_prop_services_interface{
    0x6e26e776, 0x04f0, 0x495d, {0x80, 0xe4, 0x33, 0x30, 0x35, 0x2e, 0x31, 0x69}};
constexpr GUID acc_role{0xcb905ff2, 0x7bd1, 0x4c05, {0xb3, 0xc8, 0xe6, 0xc2, 0x41, 0x36, 0x4d, 0x70}};
constexpr GUID acc_state{0xa8d4d5b0, 0x0a21, 0x42d0, {0xa5, 0xc0, 0x51, 0x4e, 0x98, 0x4f, 0x45, 0x7b}};

void annotate(const HWND window, const MSAAPROPID& property, const LONG value) {
    if (!state.accessibility || !window) return;
    VARIANT variant{};
    variant.vt = VT_I4;
    variant.lVal = value;
    static_cast<void>(state.accessibility->SetHwndProp(window, static_cast<DWORD>(OBJID_CLIENT), CHILDID_SELF,
                                                       property, variant));
}

[[nodiscard]] Str action_label() {
    switch (state.phase) {
    case Phase::done: return Str::setup_finish;
    // An integrity failure is not retried (fix M3): 關閉.
    case Phase::failed: return no_retry(state.failure) ? Str::setup_close : Str::setup_retry;
    default: break;
    }
    return state.installed_before ? Str::setup_update_button : Str::setup_install_button;
}

// The controls' names (their window text), visibility, enablement and the
// checkbox's MSAA role and state, from the current state.
void sync_controls() {
    if (!state.window) return;
    SetWindowTextW(state.window, std::wstring(ui::text(Str::setup_window_title)).c_str());
    SetWindowTextW(state.action, std::wstring(ui::text(action_label())).c_str());
    SetWindowTextW(state.open, std::wstring(ui::text(Str::setup_open)).c_str());
    SetWindowTextW(state.host, std::wstring(ui::text(Str::setup_host_option)).c_str());
    EnableWindow(state.action, !busy());
    // The option can change until the install has started.
    EnableWindow(state.host, state.phase == Phase::ready || state.phase == Phase::failed);
    ShowWindow(state.open, state.phase == Phase::done ? SW_SHOWNA : SW_HIDE);
    const auto items = text_items();
    for (std::size_t i = 0; i < state.texts.size() && i < items.size(); ++i)
        SetWindowTextW(state.texts[i], items[i].text.c_str());
    annotate(state.host, acc_role, ROLE_SYSTEM_CHECKBUTTON);
    LONG flags = STATE_SYSTEM_FOCUSABLE;
    if (state.host_option) flags |= STATE_SYSTEM_CHECKED;
    if (!IsWindowEnabled(state.host)) flags |= STATE_SYSTEM_UNAVAILABLE;
    if (GetFocus() == state.host) flags |= STATE_SYSTEM_FOCUSED;
    annotate(state.host, acc_state, flags);
    InvalidateRect(state.window, nullptr, TRUE);
    for (const auto control : {state.action, state.open, state.host}) InvalidateRect(control, nullptr, TRUE);
    for (const auto text : state.texts) InvalidateRect(text, nullptr, TRUE);
}

void set_status(const Str title, const Str detail, const bool error = false, const bool success = false) {
    state.status_title = title;
    state.status_detail = detail;
    state.status_error = error;
    state.status_success = success;
    sync_controls();
    // The status line is announced as it changes.
    if (!state.texts.empty())
        NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, state.texts.back(), OBJID_CLIENT, CHILDID_SELF);
}

void place_controls() {
    const auto s = scale();
    const auto l = layout_for(s);
    const auto move = [](const HWND control, const RECT& r) {
        if (control)
            SetWindowPos(control, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
    };
    const auto outset = [&](RECT r) {
        InflateRect(&r, s.px(ring), s.px(ring));
        return r;
    };
    const auto items = text_items();
    for (std::size_t i = 0; i < state.texts.size() && i < items.size(); ++i) move(state.texts[i], items[i].rect);
    move(state.host, l.host);
    move(state.open, outset(l.open));
    move(state.action, outset(l.action));
}

void create_controls(const HWND window) {
    const auto instance = GetModuleHandleW(nullptr);
    const auto count = text_items().size();
    for (std::size_t i = 0; i < count; ++i)
        state.texts.push_back(CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_OWNERDRAW | SS_NOPREFIX, 0,
                                              0, 0, 0, window, nullptr, instance, nullptr));
    // Creation order is the tab order and the visual order: the option, then
    // the footer's buttons from left to right (G5).
    state.host = CreateWindowExW(0, L"BUTTON", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 0, 0,
                                 window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id_host)), instance, nullptr);
    state.open = CreateWindowExW(0, L"BUTTON", L"", WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 0, 0, window,
                                 reinterpret_cast<HMENU>(static_cast<INT_PTR>(id_open)), instance, nullptr);
    state.action = CreateWindowExW(0, L"BUTTON", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 0, 0,
                                   window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id_action)), instance, nullptr);
    IAccPropServices* services{};
    if (SUCCEEDED(CoCreateInstance(acc_prop_services_class, nullptr, CLSCTX_INPROC_SERVER,
                                   acc_prop_services_interface, reinterpret_cast<void**>(&services))))
        state.accessibility = services;
    place_controls();
    sync_controls();
}

void release_accessibility() {
    if (!state.accessibility) return;
    const MSAAPROPID properties[]{acc_role, acc_state};
    static_cast<void>(state.accessibility->ClearHwndProps(state.host, static_cast<DWORD>(OBJID_CLIENT), CHILDID_SELF,
                                                          properties, 2));
    state.accessibility->Release();
    state.accessibility = nullptr;
}

// Deterministic layout probe: render only our own hidden window's contents
// into a new BMP. Never captures the desktop, clicks Install, or changes the
// installed product.
bool write_layout(const fs::path& path) {
    if (!path.is_absolute() || !unlinked(path.parent_path())) return false;
    const auto s = scale();
    const int width = s.px(client_width), height = s.px(client_height);
    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = width;
    info.bmiHeader.biHeight = -height;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    void* pixels{};
    auto dc = CreateCompatibleDC(nullptr);
    auto bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
    if (!bitmap) {
        DeleteDC(dc);
        return false;
    }
    auto old = SelectObject(dc, bitmap);
    paint_background(dc);
    for (const auto& item : text_items()) draw_text_item(dc, item, item.rect);
    const auto l = layout_for(s);
    {
        const int saved = SaveDC(dc);
        SetViewportOrgEx(dc, l.host.left, l.host.top, nullptr);
        draw_checkbox(dc, RECT{0, 0, l.host.right - l.host.left, l.host.bottom - l.host.top}, state.host_option, false,
                      false);
        RestoreDC(dc, saved);
    }
    ui::draw_button(dc, l.action, ui::text(action_label()), ui::ButtonKind::primary, {}, state.theme, s);
    GdiFlush();
    const DWORD bytes = static_cast<DWORD>(width * height * 4);
    BITMAPFILEHEADER header{};
    header.bfType = 0x4d42;
    header.bfOffBits = sizeof(header) + sizeof(BITMAPINFOHEADER);
    header.bfSize = header.bfOffBits + bytes;
    auto file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    bool ok = false;
    DWORD written{};
    if (file != INVALID_HANDLE_VALUE) {
        ok = WriteFile(file, &header, sizeof(header), &written, nullptr) && written == sizeof(header) &&
             WriteFile(file, &info.bmiHeader, sizeof(BITMAPINFOHEADER), &written, nullptr) &&
             written == sizeof(BITMAPINFOHEADER) && WriteFile(file, pixels, bytes, &written, nullptr) &&
             written == bytes;
        CloseHandle(file);
    }
    SelectObject(dc, old);
    DeleteObject(bitmap);
    DeleteDC(dc);
    return ok;
}

// ---- the flow ----------------------------------------------------------------------

// M8: `"<install>\LanPilot.exe" --tray`, the Run value's command (setup
// installs with the default data root, so no --data-root), once.
void relaunch_app() {
    if (!app_was_running) return;
    app_was_running = false;
    const auto program = install_root / L"LanPilot.exe";
    auto command = quote(program.wstring()) + L" --tray";
    // Every hidden probe (not only the UI one) records the command: no probe
    // ever starts the installed app.
    if (ui_probe || hidden) {
        relaunched = command;
        return;
    }
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (CreateProcessW(program.c_str(), command.data(), nullptr, nullptr, FALSE, 0, nullptr, install_root.c_str(),
                       &startup, &process)) {
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
}

void begin_install(const HWND window) {
    try {
        start(ui_probe);
        state.phase = Phase::installing;
        set_status(Str::setup_installing, Str::setup_installing_detail);
        SetTimer(window, tick, 100, nullptr);
    } catch (const std::exception&) {
        cleanup();
        state.phase = Phase::failed;
        set_status(Str::setup_start_failed, Str::setup_start_failed_detail, true);
        relaunch_app();  // follow-up: nothing changed; the closed app comes back
        if (ui_probe) {
            probe_result = 1;
            DestroyWindow(window);
        }
    }
}

void on_action(const HWND window) {
    if (busy()) return;
    if (state.phase == Phase::done || (state.phase == Phase::failed && no_retry(state.failure))) {
        DestroyWindow(window);
        return;
    }
    if (ui_probe) {
        // The probe never asks a real app to quit: it acts as if one had
        // (M8: so the finished install starts it again).
        PostMessageW(window, msg_app_quit, static_cast<WPARAM>(AppQuit::quit), 0);
        return;
    }
    // Task 6 (Task 2 M1): a running app holds the runtime; ask it to quit
    // (its own 結束 LanPilot path) before the update replaces files.
    state.phase = Phase::closing_app;
    set_status(Str::setup_closing_app, Str::setup_closing_app_detail);
    SetTimer(window, tick, 100, nullptr);
    const auto image = install_root / L"runtime" / L"rwn-viewer.exe";
    rwn::platform::windows::start_detached([window, image] {
        const auto result = rwn::app::request_app_quit(rwn::app::app_window_class, image, std::chrono::seconds{10});
        PostMessageW(window, msg_app_quit, static_cast<WPARAM>(result), 0);
    });
}

// The failed state for `failure`, each with its own words (fix M3).
void show_failure(const Failure failure) {
    state.phase = Phase::failed;
    state.failure = failure;
    switch (failure) {
    case Failure::app_running: set_status(Str::setup_app_running, Str::setup_app_running_detail, true); return;
    case Failure::integrity:
        set_status(Str::setup_integrity_failed, Str::setup_integrity_failed_detail, true);
        return;
    case Failure::damaged:
        set_status(Str::setup_damaged_failed, Str::setup_damaged_failed_detail, true);
        return;
    case Failure::other: break;
    }
    set_status(Str::setup_failed, Str::setup_failed_detail, true);
}

void finish_install(const HWND window, const bool succeeded, const Failure failure) {
    if (!succeeded) {
        show_failure(failure);
        // Follow-up: the update closed the app and then failed (the old
        // programs stay): start it again so its consent client comes back.
        // Not after a damaged installation, which never runs an unverified
        // program.
        if (failure == Failure::damaged)
            app_was_running = false;
        else
            relaunch_app();
        return;
    }
    if (!state.host_option || ui_probe) {
        state.host_outcome = HostOutcome::off;
        state.phase = Phase::done;
        set_status(Str::setup_done, Str::setup_done_detail, false, true);
        relaunch_app();
        return;
    }
    // R6.2: exactly one administrator prompt, for the agent just installed.
    state.phase = Phase::host;
    set_status(Str::setup_host_installing, Str::setup_host_installing_detail);
    SetTimer(window, tick, 100, nullptr);
    const auto install = install_root, data = data_root;
    const auto launch = launcher;
    rwn::platform::windows::start_detached([window, install, data, launch] {
        const auto outcome = run_host_option(true, install, data, window, launch);
        PostMessageW(window, msg_host_done, static_cast<WPARAM>(outcome), 0);
    });
}

LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wp, LPARAM lp) {
    switch (message) {
    case WM_CREATE:
        state.window = window;
        state.dpi = ui::Scale::for_window(window).dpi;  // --render-screens forces it
        create_controls(window);
        return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        const auto dc = BeginPaint(window, &paint);
        paint_background(dc);
        EndPaint(window, &paint);
        return 0;
    }
    case WM_PRINTCLIENT: paint_background(reinterpret_cast<HDC>(wp)); return 0;
    case WM_DRAWITEM: {
        const auto item = reinterpret_cast<DRAWITEMSTRUCT*>(lp);
        const auto s = scale();
        if (item->CtlType == ODT_STATIC) {
            const auto items = text_items();
            for (std::size_t i = 0; i < state.texts.size() && i < items.size(); ++i)
                if (state.texts[i] == item->hwndItem) draw_text_item(item->hDC, items[i], item->rcItem);
            return TRUE;
        }
        const bool disabled = (item->itemState & ODS_DISABLED) != 0;
        const bool focused = (item->itemState & ODS_FOCUS) != 0;
        if (item->hwndItem == state.host) {
            draw_checkbox(item->hDC, item->rcItem, state.host_option, focused, disabled);
            return TRUE;
        }
        fill(item->hDC, item->rcItem, state.theme.surface);
        RECT visual = item->rcItem;
        InflateRect(&visual, -s.px(ring), -s.px(ring));
        wchar_t label[128]{};
        GetWindowTextW(item->hwndItem, label, 128);
        ui::draw_button(item->hDC, visual, label,
                        item->hwndItem == state.action ? ui::ButtonKind::primary : ui::ButtonKind::secondary,
                        {.hot = false,
                         .pressed = (item->itemState & ODS_SELECTED) != 0,
                         .disabled = disabled,
                         .focused = focused},
                        state.theme, s);
        return TRUE;
    }
    case WM_DPICHANGED: {
        const auto rect = reinterpret_cast<RECT*>(lp);
        state.dpi = HIWORD(wp);
        SetWindowPos(window, nullptr, rect->left, rect->top, rect->right - rect->left, rect->bottom - rect->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        place_controls();
        InvalidateRect(window, nullptr, TRUE);
        return 0;
    }
    case WM_SETTINGCHANGE:
        if (ui::is_theme_change(message, lp)) {
            state.theme = ui::Theme::current();
            sync_controls();
        }
        break;
    case WM_SETFOCUS:
    case WM_KILLFOCUS: break;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case id_action: on_action(window); return 0;
        case id_open:
            if (state.phase == Phase::done)
                ShellExecuteW(window, L"open", (install_root / L"LanPilot.exe").c_str(), nullptr, install_root.c_str(),
                              SW_SHOWNORMAL);
            return 0;
        case id_host:
            if (HIWORD(wp) == BN_CLICKED && (state.phase == Phase::ready || state.phase == Phase::failed)) {
                state.host_option = !state.host_option;
                sync_controls();
                NotifyWinEvent(EVENT_OBJECT_STATECHANGE, state.host, OBJID_CLIENT, CHILDID_SELF);
            } else if (HIWORD(wp) == BN_SETFOCUS || HIWORD(wp) == BN_KILLFOCUS) {
                sync_controls();
            }
            return 0;
        case IDCANCEL: SendMessageW(window, WM_CLOSE, 0, 0); return 0;
        default: return 0;  // IDOK (Enter alone) does nothing
        }
    case WM_TIMER:
        if (running && WaitForSingleObject(child, 0) == WAIT_OBJECT_0) {
            DWORD code{};
            GetExitCodeProcess(child, &code);
            running = false;
            const auto failure = code == 0 ? Failure::other : read_failure();
            cleanup();
            finish_install(window, code == 0, failure);
            if (ui_probe) {
                const bool passed = state.phase == Phase::done && IsWindowEnabled(state.action) &&
                                    (GetWindowLongW(state.open, GWL_STYLE) & WS_VISIBLE) != 0 && !state.host_option &&
                                    elevations == 0 &&
                                    relaunched == quote((install_root / L"LanPilot.exe").wstring()) + L" --tray";
                probe_result = passed ? 0 : 1;
                if (passed) print("setup_ui=PASS host_option=0 elevations=0 app_relaunch=tray");
                DestroyWindow(window);
                return 0;
            }
        }
        if (busy()) {
            const RECT bar = layout_for(scale()).progress;
            InvalidateRect(window, &bar, FALSE);
        } else {
            KillTimer(window, tick);
            InvalidateRect(window, nullptr, FALSE);
        }
        return 0;
    default:
        if (message == msg_app_quit) {
            if (static_cast<AppQuit>(wp) == AppQuit::still_running) {
                show_failure(Failure::app_running);
            } else {
                app_was_running = static_cast<AppQuit>(wp) == AppQuit::quit;
                begin_install(window);
            }
            return 0;
        }
        if (message == msg_host_done) {
            // The install itself succeeded whatever the outcome (R6.2).
            state.host_outcome = static_cast<HostOutcome>(wp);
            state.phase = Phase::done;
            set_status(Str::setup_done, outcome_text(state.host_outcome), false,
                       state.host_outcome == HostOutcome::installed);
            relaunch_app();  // M8: after the host option, so its tray finds the helper
            return 0;
        }
        break;
    case WM_CLOSE:
        if (busy()) {
            state.status_detail = Str::setup_close_blocked;
            sync_controls();
            return 0;
        }
        DestroyWindow(window);
        return 0;
    case WM_DESTROY:
        release_accessibility();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wp, lp);
}

HWND create_window(const HINSTANCE instance) {
    static bool registered = false;
    if (!registered) {
        WNDCLASSW type{};
        type.lpfnWndProc = window_proc;
        type.hInstance = instance;
        type.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        type.lpszClassName = L"LanPilot.Setup";
        if (!RegisterClassW(&type)) throw std::runtime_error("Cannot register setup window.");
        registered = true;
    }
    const ui::Scale s{state.dpi};
    constexpr DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT size{0, 0, s.px(client_width), s.px(client_height)};
    AdjustWindowRectExForDpi(&size, style, FALSE, 0, state.dpi);
    const auto window = CreateWindowW(L"LanPilot.Setup", std::wstring(ui::text(Str::setup_window_title)).c_str(), style,
                                      CW_USEDEFAULT, CW_USEDEFAULT, size.right - size.left, size.bottom - size.top,
                                      nullptr, nullptr, instance, nullptr);
    if (!window) throw std::runtime_error("Cannot create setup window.");
    return window;
}

// ---- probes ------------------------------------------------------------------------

// --check-setup-layout (G3, G5): every text of every state fits its box at
// 100/150/200 % in zh-TW and en; the boxes stay inside the window; the
// option starts unticked; the controls have names and follow the visual
// order; Enter alone starts nothing. A hidden window; nothing is installed.
int check_setup_layout(const HINSTANCE instance) {
    int failures = 0, checks = 0;
    const auto expect = [&](const bool ok, const std::string& what) {
        ++checks;
        if (!ok) {
            ++failures;
            print("[FAIL] " + what);
        }
    };
    const auto dc = CreateCompatibleDC(nullptr);
    const auto fit = [&](const std::wstring_view text, const TextBox& box, const ui::Scale s) {
        const auto spec = type_spec(box.type);
        return ui::fits(dc, text, ui::FitSpec{box.width_dip, spec.size, spec.weight, box.lines}, s);
    };
    const Str titles[]{Str::setup_ready_install, Str::setup_ready_update, Str::setup_closing_app,
                       Str::setup_app_running,   Str::setup_installing,   Str::setup_host_installing,
                       Str::setup_done,          Str::setup_failed,       Str::setup_start_failed,
                       Str::setup_integrity_failed, Str::setup_damaged_failed};
    const Str details[]{Str::setup_ready_detail,          Str::setup_closing_app_detail, Str::setup_app_running_detail,
                        Str::setup_installing_detail,     Str::setup_host_installing_detail,
                        Str::setup_done_detail,           Str::setup_host_done,          Str::setup_host_declined,
                        Str::setup_host_failed,           Str::setup_host_unverified,    Str::setup_failed_detail,
                        Str::setup_start_failed_detail,   Str::setup_close_blocked,      Str::setup_integrity_failed_detail,
                        Str::setup_damaged_failed_detail};
    const Str buttons[]{Str::setup_install_button, Str::setup_update_button, Str::setup_retry, Str::setup_finish,
                        Str::setup_close, Str::setup_open};
    for (const std::uint16_t language : {std::uint16_t{0x0404}, std::uint16_t{0x0409}}) {
        ui::force_language(language);
        const std::string tag = language == 0x0404 ? "zh-TW" : "en";
        for (const UINT dpi : {96U, 144U, 192U}) {
            const ui::Scale s{dpi};
            const std::string at = " (" + tag + ", " + std::to_string(dpi) + " dpi)";
            for (const auto edition : {Str::setup_edition, Str::setup_edition_personal})
                expect(fit(ui::text(edition), edition_box, s), "edition" + at);
            expect(fit(ui::format(Str::setup_version, LANPILOT_SETUP_VERSION), version_box, s), "version" + at);
            for (const auto heading : {Str::setup_install_title, Str::setup_update_title})
                expect(fit(ui::text(heading), heading_box, s), "heading" + at);
            expect(fit(ui::text(Str::setup_intro), intro_box, s), "intro" + at);
            expect(fit(ui::text(Str::setup_location), location_box, s), "location label" + at);
            expect(fit(ui::text(Str::setup_host_option), host_label_box, s), "host option" + at);
            expect(fit(ui::text(Str::setup_host_detail), host_detail_box, s), "host detail" + at);
            for (const auto license : {Str::setup_license, Str::setup_license_personal})
                expect(fit(ui::text(license), license_box, s), "license" + at);
            for (const auto title : titles)
                expect(fit(ui::text(title), status_title_box, s),
                       "status title " + std::to_string(static_cast<int>(title)) + at);
            for (const auto detail : details)
                expect(fit(ui::text(detail), status_detail_box, s),
                       "status detail " + std::to_string(static_cast<int>(detail)) + at);
            for (const auto button : buttons)
                expect(fit(ui::text(button), button_box, s), "button " + std::to_string(static_cast<int>(button)) + at);
            // Every box inside the window; each box tall enough for its lines.
            const auto l = layout_for(s);
            const RECT client{0, 0, s.px(client_width), s.px(client_height)};
            for (const auto& r : {l.edition, l.version, l.heading, l.intro, l.location, l.card, l.host, l.host_detail,
                                  l.license, l.status_title, l.status_detail, l.progress, l.open, l.action}) {
                RECT inside{};
                expect(IntersectRect(&inside, &r, &client) && EqualRect(&inside, &r), "box inside the window" + at);
            }
            const auto line_height = [&](const Type type) {
                const auto old = SelectObject(dc, type_font(s, type));
                TEXTMETRICW metrics{};
                GetTextMetricsW(dc, &metrics);
                SelectObject(dc, old);
                return static_cast<int>(metrics.tmHeight);
            };
            expect(l.heading.bottom - l.heading.top >= line_height(Type::heading), "heading height" + at);
            expect(l.intro.bottom - l.intro.top >= 2 * line_height(Type::body), "intro height" + at);
            // M1: the option card holds its texts' measured lines, and no empty one.
            const auto calc = [&](const Type type, const std::wstring_view text, const RECT& box) {
                const auto old = SelectObject(dc, type_font(s, type));
                RECT r{0, 0, box.right - box.left, 0};
                DrawTextW(dc, text.data(), static_cast<int>(text.size()), &r,
                          DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX | DT_LEFT);
                SelectObject(dc, old);
                return static_cast<int>(r.bottom);
            };
            const int option_h = calc(Type::body, ui::text(Str::setup_host_option), l.host_label);
            const int detail_h = calc(Type::caption, ui::text(Str::setup_host_detail), l.host_detail);
            expect(l.host_label.bottom - l.host_label.top >= option_h &&
                       l.host_label.bottom - l.host_label.top - option_h < line_height(Type::body),
                   "option height fits its lines, no empty one (M1)" + at);
            expect(l.host_detail.bottom - l.host_detail.top >= detail_h &&
                       l.host_detail.bottom - l.host_detail.top - detail_h < line_height(Type::caption),
                   "detail height fits its lines, no empty one (M1)" + at);
            expect(l.card.bottom - l.host_detail.bottom == s.px(20) && l.card.bottom < l.license.top &&
                       l.license.bottom < l.status_title.top && l.status_title.bottom <= l.status_detail.top &&
                       l.status_detail.bottom - l.status_detail.top >= 3 * line_height(Type::caption) &&
                       l.status_detail.bottom <= l.progress.top,
                   "the card ends at its text; the rest follows it (M1)" + at);
            expect(l.status_detail.bottom - l.status_detail.top >= 3 * line_height(Type::caption), "status height" + at);
            expect(l.status_title.bottom - l.status_title.top >= line_height(Type::strong), "title height" + at);
            // The footer's buttons keep room for their focus rings (G5).
            expect(l.action.left - l.open.right >= s.px(2 * ring), "button ring room" + at);
            expect(l.open.top - l.footer.top >= s.px(ring) && l.footer.bottom - l.open.bottom >= s.px(ring),
                   "footer ring room" + at);
        }
    }
    DeleteDC(dc);
    ui::clear_forced_language();
    expect(client_width >= ui::min_window_width_dip && client_height >= ui::min_window_height_dip,
           "minimum window size");
    // The window itself: default off, names, order, Enter.
    const auto window = create_window(instance);
    expect(!state.host_option, "the host option starts unticked");
    for (const auto control : {state.host, state.open, state.action}) {
        wchar_t name[256]{};
        expect(GetWindowTextW(control, name, 256) > 0, "every control has a name");
    }
    expect(GetNextDlgTabItem(window, state.host, FALSE) == state.action, "tab order: option, then the action button");
    SendMessageW(window, WM_COMMAND, IDOK, 0);
    expect(state.phase == Phase::ready && !running, "Enter alone never starts the install");
    SendMessageW(window, WM_COMMAND, MAKEWPARAM(id_host, BN_CLICKED), reinterpret_cast<LPARAM>(state.host));
    expect(state.host_option, "the option ticks");
    SendMessageW(window, WM_COMMAND, MAKEWPARAM(id_host, BN_CLICKED), reinterpret_cast<LPARAM>(state.host));
    expect(!state.host_option, "the option unticks");
    DestroyWindow(window);
    MSG message{};
    while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
    print(failures == 0 ? "setup_layout=PASS checks=" + std::to_string(checks) : "setup_layout=FAIL");
    return failures == 0 ? 0 : 1;
}

// --check-failure-reasons (fix M3): each driver reason code shows its own
// words and button in both languages; an integrity or damaged failure never
// offers to try again, and its button closes setup. Task 7: only the package
// check (integrity) says nothing was changed; a damaged installation (a check
// that may fail after changes were made and rolled back) never claims that.
// A hidden window; nothing runs.
int check_failure_reasons(const HINSTANCE instance) {
    int failures = 0;
    const auto expect = [&](const bool ok, const std::string& what) {
        if (!ok) {
            ++failures;
            print("[FAIL] " + what);
        }
    };
    struct Case {
        const char* log;
        Failure failure;
        Str title, detail, button;
    };
    const Case cases[]{
        {"Setup could not finish: x\r\nsetup_reason=app_running\r\n", Failure::app_running, Str::setup_app_running,
         Str::setup_app_running_detail, Str::setup_retry},
        {"Setup could not finish: x\r\nsetup_reason=integrity\r\n", Failure::integrity, Str::setup_integrity_failed,
         Str::setup_integrity_failed_detail, Str::setup_close},
        {"Setup could not finish: x\r\nsetup_reason=damaged\r\n", Failure::damaged, Str::setup_damaged_failed,
         Str::setup_damaged_failed_detail, Str::setup_close},
        {"Setup could not finish: x\r\nsetup_reason=other\r\n", Failure::other, Str::setup_failed,
         Str::setup_failed_detail, Str::setup_retry},
    };
    expect(failure_from_log("") == Failure::other && failure_from_log("no reason here\n") == Failure::other &&
               failure_from_log("xsetup_reason=integrity\n") == Failure::other,
           "a log without a reason line is another failure");
    auto window = create_window(instance);
    for (const auto& c : cases) {
        expect(failure_from_log(c.log) == c.failure, std::string("reason code read: ") + c.log);
        show_failure(failure_from_log(c.log));
        wchar_t action[128]{};
        GetWindowTextW(state.action, action, 128);
        expect(state.phase == Phase::failed && state.status_title == c.title && state.status_detail == c.detail &&
                   std::wstring_view(action) == ui::text(c.button) && IsWindowEnabled(state.action),
               std::string("failure texts and button: ") + c.log);
    }
    for (const std::uint16_t language : {std::uint16_t{0x0404}, std::uint16_t{0x0409}}) {
        ui::force_language(language);
        for (const auto key : {Str::setup_integrity_failed, Str::setup_integrity_failed_detail, Str::setup_close,
                               Str::setup_damaged_failed, Str::setup_damaged_failed_detail}) {
            const std::wstring text(ui::text(key));
            expect(text.find(L"再試") == std::wstring::npos && text.find(L"重試") == std::wstring::npos &&
                       text.find(L"try again") == std::wstring::npos && text.find(L"Retry") == std::wstring::npos,
                   "an integrity or damaged failure never says try again");
        }
        for (const auto key : {Str::setup_damaged_failed, Str::setup_damaged_failed_detail}) {
            const std::wstring text(ui::text(key));
            expect(text.find(L"沒有變更") == std::wstring::npos && text.find(L"Nothing was changed") == std::wstring::npos,
                   "a damaged installation never claims nothing was changed");
        }
    }
    ui::clear_forced_language();
    // Its button closes setup (no new install).
    for (const auto failure : {Failure::integrity, Failure::damaged}) {
        if (!IsWindow(window)) window = create_window(instance);
        show_failure(failure);
        SendMessageW(window, WM_COMMAND, MAKEWPARAM(id_action, BN_CLICKED), reinterpret_cast<LPARAM>(state.action));
        expect(!IsWindow(window) && !running, "an integrity or damaged failure's button closes setup");
        if (IsWindow(window)) DestroyWindow(window);
        MSG message{};
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
    }
    // Follow-up: an update that asked the app to quit and then failed starts
    // it again in the notification area (its consent client comes back),
    // except a damaged installation (no unverified program is run). Hidden
    // probes only record the command.
    for (const auto failure : {Failure::other, Failure::app_running, Failure::integrity, Failure::damaged}) {
        if (!IsWindow(window)) window = create_window(instance);
        relaunched.clear();
        app_was_running = true;
        finish_install(window, false, failure);
        const auto expected = failure == Failure::damaged
                                  ? std::wstring()
                                  : quote((install_root / L"LanPilot.exe").wstring()) + L" --tray";
        expect(state.phase == Phase::failed && relaunched == expected,
               failure == Failure::damaged ? "a damaged installation never starts the app again"
                                           : "a failed update starts the app it closed again");
        relaunched.clear();
        app_was_running = false;
        finish_install(window, false, failure);
        expect(relaunched.empty(), "a failed install never starts an app that was not running");
    }
    app_was_running = false;
    if (IsWindow(window)) DestroyWindow(window);
    if (failures == 0) print("setup_failure=PASS reasons=4 relaunch_after_failure=1");
    return failures == 0 ? 0 : 1;
}

// --check-host-default <present|absent> (fix M7): the option's state when
// setup opens, with the service query faked; nothing is asked of the SCM.
int check_host_default(const HINSTANCE instance, const std::wstring& service) {
    if (service != L"present" && service != L"absent") return 2;
    state.host_option = initial_host_option([&] { return service == L"present"; });
    const auto window = create_window(instance);
    const bool ticked = state.host_option;
    DestroyWindow(window);
    MSG message{};
    while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
    print(std::string("setup_host_default=") + (ticked ? "1" : "0"));
    return 0;
}

// --check-host-option <root> <on|off> <installed|declined|failed>: the step
// after a (fixture) install at <root>\Programs\LanPilot with its state at
// <root>\state, with a launcher that only records (no elevation, no service).
int check_host_option(const fs::path& root, const std::wstring& choice, const std::wstring& answer) {
    if (!root.is_absolute() || !unlinked(root) || (choice != L"on" && choice != L"off")) return 2;
    InstallResult reply{};
    if (answer == L"installed") reply = InstallResult::installed;
    else if (answer == L"declined") reply = InstallResult::declined;
    else if (answer == L"failed") reply = InstallResult::failed;
    else return 2;
    const auto install = root / L"Programs" / L"LanPilot";
    std::string file, parameters;
    bool pinned = false;
    const ElevationLauncher fake = [&](const ElevationRequest& request) {
        file = request.program == install / L"runtime" / rwn::app::host_agent_file ? "runtime-agent" : "other";
        parameters = request.parameters == L"--install-service" ? "--install-service" : "other";
        const HANDLE writer =
            CreateFileW(request.program.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        pinned = writer == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION;
        if (writer != INVALID_HANDLE_VALUE) CloseHandle(writer);
        return reply;
    };
    const auto outcome = run_host_option(choice == L"on", install, root / L"state", nullptr, fake);
    std::string line = std::string("setup_host_option=") + outcome_name(outcome) +
                       " installed=1 elevations=" + std::to_string(elevations.load());
    if (elevations > 0) line += " file=" + file + " parameters=" + parameters + " pinned=" + (pinned ? "1" : "0");
    print(line);
    return 0;
}

// --render-screens <dir> (Task 7, R7.1): setup's screens for the
// documentation, drawn off screen into PNG files in an existing absolute
// folder: the first screen (the host option at its default), installing,
// done (with the host option set up, declined, failed or unverified), the
// app still running, an integrity failure and damaged files, in zh-TW
// (light and dark, 96 and 192 DPI) and en (96 DPI, light). Hidden windows;
// nothing is extracted, installed, elevated or asked of the SCM.
int render_setup_screens(const HINSTANCE instance, const fs::path& folder) {
    if (!folder.is_absolute() || !fs::is_directory(folder) || !unlinked(folder)) return 64;
    struct Variant {
        std::uint16_t langid;
        const wchar_t* language;
        bool dark;
        UINT dpi;
    };
    constexpr Variant variants[]{{0x0404, L"zh-TW", false, 96},
                                 {0x0404, L"zh-TW", true, 96},
                                 {0x0404, L"zh-TW", false, 192},
                                 {0x0404, L"zh-TW", true, 192},
                                 {0x0409, L"en", false, 96}};
    int written = 0, failed = 0;
    for (const auto& variant : variants) {
        ui::force_language(variant.langid);
        ui::force_theme(variant.dark);
        ui::force_dpi(variant.dpi);
        const std::wstring suffix = L"_" + std::wstring(variant.language) + (variant.dark ? L"_dark_" : L"_light_") +
                                    std::to_wstring(variant.dpi) + L"dpi.png";
        const auto screen = [&](const wchar_t* name, const std::function<void()>& prepare) {
            state = Setup{};
            state.dpi = variant.dpi;
            state.theme = ui::Theme::current();
            const auto window = create_window(instance);
            // The client area setup opens with, at this DPI; the frame is the
            // real monitor's.
            RECT frame{0, 0, scale().px(client_width), scale().px(client_height)};
            AdjustWindowRectExForDpi(&frame, static_cast<DWORD>(GetWindowLongPtrW(window, GWL_STYLE)), FALSE,
                                     static_cast<DWORD>(GetWindowLongPtrW(window, GWL_EXSTYLE)),
                                     GetDpiForWindow(window));
            SetWindowPos(window, nullptr, 0, 0, frame.right - frame.left, frame.bottom - frame.top,
                         SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
            place_controls();
            prepare();
            const auto file = folder / (std::wstring(name) + suffix);
            if (ui::write_png(file, ui::render_client(window))) {
                ++written;
                print("render_screens file=" + fs::path(file.filename()).string());
            } else {
                ++failed;
                print("render_screens=FAIL file=" + fs::path(file.filename()).string());
            }
            KillTimer(window, tick);
            state.phase = Phase::ready;  // nothing runs: the window may go
            DestroyWindow(window);
            MSG message{};
            while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
        };
        screen(L"setup-initial", [] {});
        screen(L"setup-installing", [] {
            state.phase = Phase::installing;
            set_status(Str::setup_installing, Str::setup_installing_detail);
        });
        screen(L"setup-done", [] {
            state.host_option = true;
            state.host_outcome = HostOutcome::installed;
            state.phase = Phase::done;
            set_status(Str::setup_done, outcome_text(state.host_outcome), false, true);
        });
        screen(L"setup-integrity-failure", [] { show_failure(Failure::integrity); });
        // Final fix wave M11: the host option's other outcomes (the install itself
        // succeeded) and the other failures.
        for (const auto& [outcome, name] : {std::pair{HostOutcome::declined, L"setup-host-declined"},
                                            std::pair{HostOutcome::failed, L"setup-host-failed"},
                                            std::pair{HostOutcome::unverified, L"setup-host-unverified"}}) {
            screen(name, [outcome] {
                state.host_option = true;
                state.host_outcome = outcome;
                state.phase = Phase::done;
                set_status(Str::setup_done, outcome_text(state.host_outcome), false, false);
            });
        }
        screen(L"setup-app-running", [] { show_failure(Failure::app_running); });
        screen(L"setup-damaged-failure", [] { show_failure(Failure::damaged); });
    }
    ui::clear_forced_display();
    ui::clear_forced_language();
    print(failed == 0 ? "render_screens=PASS files=" + std::to_string(written) : "render_screens=FAIL");
    return failed == 0 ? 0 : 1;
}
// LanPilot's connections are TLS 1.3 only, which Windows 10 does not have:
// installed there it reaches nobody and nobody reaches it. Said before
// anything is changed; the person may still go on.
bool install_on_this_windows() {
    if (rwn::platform::windows::tls13_available()) return true;
    return MessageBoxW(nullptr, std::wstring(ui::text(Str::setup_no_tls13)).c_str(),
                       std::wstring(ui::text(Str::setup_window_title)).c_str(),
                       MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES;
}
}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int) {
    int argc{};
    auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;
    const std::wstring first = argc >= 2 ? argv[1] : L"";
    const bool verify = argc == 2 && first == L"--check-package";
    const bool check_ui = argc == 2 && first == L"--check-ui";
    const bool check_layout = argc == 3 && first == L"--check-layout";
    const bool check_setup = argc == 2 && first == L"--check-setup-layout";
    const bool check_host = argc == 5 && first == L"--check-host-option";
    const bool check_failures = argc == 2 && first == L"--check-failure-reasons";
    const bool check_default = argc == 3 && first == L"--check-host-default";
    const bool render = argc == 3 && first == L"--render-screens";
    const auto render_path = render ? fs::path(argv[2]) : fs::path{};
    const std::wstring default_service = check_default ? argv[2] : L"";
    const auto layout_path = check_layout ? fs::path(argv[2]) : fs::path{};
    const std::vector<std::wstring> host_args =
        check_host ? std::vector<std::wstring>{argv[2], argv[3], argv[4]} : std::vector<std::wstring>{};
    pair_probe = argc == 2 && first == L"--check-existing-pair";
    const bool valid = argc == 1 || verify || check_ui || check_layout || check_setup || check_host || pair_probe ||
                       check_failures || check_default || render;
    LocalFree(argv);
    if (!valid) return ERROR_INVALID_PARAMETER;
    hidden = verify || check_ui || check_layout || check_setup || check_host || pair_probe || check_failures ||
             check_default || render;
    ui_probe = check_ui;
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    int result = 1;
    try {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        state.dpi = GetDpiForSystem();
        install_root = local_data() / L"Programs" / L"LanPilot";
        data_root = local_data() / L"LanPilot";
        state.installed_before = fs::exists(install_root / L"LanPilot.exe");
        state.status_title = state.installed_before ? Str::setup_ready_update : Str::setup_ready_install;
        // M7: a hidden probe never asks the SCM (the option stays unticked).
        state.host_option = initial_host_option(hidden ? std::function<bool()>{} : host_service_installed);
        if (render) {
            result = render_setup_screens(instance, render_path);
        } else if (check_failures) {
            result = check_failure_reasons(instance);
        } else if (check_default) {
            result = check_host_default(instance, default_service);
        } else if (check_host) {
            result = check_host_option(fs::path(host_args[0]), host_args[1], host_args[2]);
        } else if (verify || pair_probe) {
            start(true);
            WaitForSingleObject(child, INFINITE);
            DWORD code{};
            GetExitCodeProcess(child, &code);
            running = false;
            cleanup();
            result = static_cast<int>(code);
        } else if (check_setup) {
            result = check_setup_layout(instance);
        } else if (!hidden && !install_on_this_windows()) {
            result = 0;  // as closing the window does
        } else {
            const auto window = create_window(instance);
            if (check_layout) {
                const auto ok = write_layout(layout_path);
                DestroyWindow(window);
                cleanup();
                result = ok ? 0 : 1;
            } else {
                if (check_ui) {
                    if (state.texts.empty() || !state.action || !state.open || !state.host) {
                        DestroyWindow(window);
                        throw std::runtime_error("setup controls");
                    }
                    PostMessageW(window, WM_COMMAND, id_action, 0);
                } else {
                    ShowWindow(window, SW_SHOWNORMAL);
                }
                MSG message{};
                while (GetMessageW(&message, nullptr, 0, 0) > 0) {
                    if (!IsDialogMessageW(window, &message)) {
                        TranslateMessage(&message);
                        DispatchMessageW(&message);
                    }
                }
                cleanup();
                result = check_ui ? probe_result : 0;
            }
        }
    } catch (const std::exception&) {
        cleanup();
        if (!hidden)
            MessageBoxW(nullptr, std::wstring(ui::text(Str::setup_error_box)).c_str(),
                        std::wstring(ui::text(Str::setup_window_title)).c_str(), MB_OK | MB_ICONERROR);
        result = 1;
    }
    ui::release_fonts();
    if (SUCCEEDED(com)) CoUninitialize();
    return result;
}
