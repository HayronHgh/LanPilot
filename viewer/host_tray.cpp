// The user's tray for the unattended host: consent prompts and the "being
// controlled" bar, fed by the SYSTEM helper over the consent pipe. Plain
// Win32, running on the LanPilot app's UI thread (EmbeddedHostTray); the
// secure pipe probe runs the same Tray with its own message loop.
//
// Focus rules (R7.4): both windows are WS_EX_NOACTIVATE | WS_EX_TOPMOST |
// WS_EX_TOOLWINDOW, are shown with SWP_SHOWWINDOW | SWP_NOACTIVATE (the
// no-activate show that STARTUPINFO cannot override) and have no child
// controls. Buttons and the checkbox are drawn and hit-tested by the window
// itself, so nothing can take keyboard focus, there is no default button,
// keys are ignored, and Accept needs a press and release on it. Presses in
// the first 750 ms after a prompt appears are ignored (stray clicks).
#include "host_tray.hpp"

#include "rwn/host/consent_wire.hpp"
#include "rwn/platform/windows/secure_pipe.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <variant>

namespace {

namespace host = rwn::host;
namespace win = rwn::platform::windows;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr wchar_t tray_mutex_name[] = L"Local\\LanPilot.Tray";
constexpr wchar_t run_key_path[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t run_value_name[] = L"LanPilot";
constexpr wchar_t message_class[] = L"LanPilot.TrayMessages.v1";
constexpr UINT frame_message = WM_APP + 41;
constexpr UINT disconnected_message = WM_APP + 42;
constexpr UINT_PTR countdown_timer = 1;
constexpr UINT_PTR elapsed_timer = 2;
constexpr auto read_slice = 250ms;
constexpr auto connect_slice = 1s;
constexpr auto retry_delay = 1s;
// After a pipe server fails the process check, wait longer before trying
// again so a squatter cannot keep the tray busy.
constexpr auto rejected_server_delay = 5s;
constexpr auto reply_timeout = 2s;
// Stray-click guard: a press that starts sooner than this after the prompt
// appeared is ignored, so a click aimed at whatever was under the cursor
// (a game, a button the user was about to press) cannot land on Accept or
// the checkbox. Only a press after this, released on the same target, acts.
constexpr DWORD prompt_arm_delay_ms = host_tray_prompt_arm_ms;

struct TrayOptions {
    std::wstring pipe_name;
    std::wstring mutex_name;
    win::PipeServerExpectation server;
    std::chrono::seconds countdown{host::consent_prompt_timeout};
    // A pairing comparison (request.pairing) counts down this instead.
    std::chrono::seconds pairing_countdown{host::pairing_prompt_timeout};
    bool register_startup{};
    // The app's tray icon: a session started (device name) or ended.
    std::function<void(bool, std::wstring_view)> on_session;
};

enum class Hit { none, accept, decline, always_accept, disconnect };

[[nodiscard]] int px(const int dip, const UINT dpi) { return MulDiv(dip, static_cast<int>(dpi), 96); }

// Layouts in DIP, anchored to the bottom (prompt) or right (bar) of the
// client area so the probe can find each target from the window alone.
constexpr int prompt_width = 400;
constexpr int prompt_height = 156;
constexpr int pairing_prompt_height = 204;
constexpr int bar_width = 460;
constexpr int bar_height = 52;
constexpr int screen_margin = 16;

RECT accept_rect(const RECT client, const UINT dpi) {
    const auto bottom = client.bottom - px(16, dpi);
    const auto right = client.right - px(16, dpi);
    return {right - px(100, dpi), bottom - px(32, dpi), right, bottom};
}
RECT decline_rect(const RECT client, const UINT dpi) {
    const auto accept = accept_rect(client, dpi);
    const auto right = accept.left - px(8, dpi);
    return {right - px(100, dpi), accept.top, right, accept.bottom};
}
RECT countdown_rect(const RECT client, const UINT dpi) {
    const auto decline = decline_rect(client, dpi);
    return {px(16, dpi), decline.top, decline.left - px(8, dpi), decline.bottom};
}
RECT always_rect(const RECT client, const UINT dpi) {
    const auto bottom = accept_rect(client, dpi).top - px(10, dpi);
    return {px(16, dpi), bottom - px(22, dpi), client.right - px(16, dpi), bottom};
}
RECT disconnect_rect(const RECT client, const UINT dpi) {
    const auto right = client.right - px(10, dpi);
    return {right - px(110, dpi), px(10, dpi), right, client.bottom - px(10, dpi)};
}
RECT elapsed_rect(const RECT client, const UINT dpi) {
    const auto disconnect = disconnect_rect(client, dpi);
    const auto right = disconnect.left - px(8, dpi);
    return {right - px(76, dpi), 0, right, client.bottom};
}

[[nodiscard]] bool inside(const RECT& rect, const POINT point) { return PtInRect(&rect, point) != 0; }

[[maybe_unused]] [[nodiscard]] POINT centre(const RECT& rect) {
    return {(rect.left + rect.right) / 2, (rect.top + rect.bottom) / 2};
}

// Names were validated as UTF-8 without controls or bidi formatting by the
// wire decoder; a conversion failure shows nothing rather than a guess.
[[nodiscard]] std::wstring widen(const std::string_view text) {
    if (text.empty() || text.size() > host::maximum_consent_frame_bytes) return {};
    const auto size =
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (size <= 0) return {};
    std::wstring wide(static_cast<std::size_t>(size), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), wide.data(),
                            size) != size)
        return {};
    return wide;
}

[[nodiscard]] std::wstring own_executable() {
    std::wstring path(32768, L'\0');
    const auto size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (size == 0 || size >= path.size()) return {};
    path.resize(size);
    return path;
}

// An installed app runs as <install>\runtime\rwn-viewer.exe, where
// <install> is a directory named LanPilot holding LanPilot.exe; sign-in then
// goes through that stable launcher (its startup check runs first). Outside
// an installation (a development build) it is this executable itself. Any
// link or junction on the way disqualifies the launcher.
[[nodiscard]] std::wstring startup_executable() {
    auto executable = own_executable();
    if (executable.empty()) return {};
    namespace fs = std::filesystem;
    const fs::path self(executable);
    const auto runtime = self.parent_path();
    const auto install = runtime.parent_path();
    if (_wcsicmp(runtime.filename().c_str(), L"runtime") != 0 || _wcsicmp(install.filename().c_str(), L"LanPilot") != 0)
        return executable;
    const auto launcher = install / L"LanPilot.exe";
    for (auto path = launcher; !path.empty(); path = path.parent_path()) {
        const auto attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (path == launcher && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0))
            return executable;
        if (path.parent_path() == path) break;
    }
    return launcher.wstring();
}

// R7.7: HKCU only, value exactly "<executable>" --tray: "<install>\LanPilot.exe"
// when installed (Global Constraint "Startup"), else this executable. Failure
// only means no start at sign-in, so it is not fatal.
void register_startup() {
    const auto executable = startup_executable();
    if (executable.empty() || executable.find(L'"') != std::wstring::npos) return;
    const auto value = L"\"" + executable + L"\" --tray";
    HKEY key{};
    if (RegCreateKeyExW(HKEY_CURRENT_USER, run_key_path, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_QUERY_VALUE | KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS)
        return;
    std::wstring existing(1024, L'\0');
    DWORD type{};
    auto bytes = static_cast<DWORD>(existing.size() * sizeof(wchar_t));
    const bool same = RegQueryValueExW(key, run_value_name, nullptr, &type,
                                       reinterpret_cast<BYTE*>(existing.data()), &bytes) == ERROR_SUCCESS &&
                      type == REG_SZ && bytes == (value.size() + 1U) * sizeof(wchar_t) &&
                      std::wstring_view(existing.data(), value.size()) == value;
    if (!same)
        static_cast<void>(RegSetValueExW(key, run_value_name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()),
                                         static_cast<DWORD>((value.size() + 1U) * sizeof(wchar_t))));
    RegCloseKey(key);
}

// No UI for SYSTEM, service accounts or session 0.
[[nodiscard]] bool interactive_user() {
    try {
        const auto me = win::OwnedSid::current_user();
        for (const auto type : {WinLocalSystemSid, WinLocalServiceSid, WinNetworkServiceSid})
            if (IsWellKnownSid(me.get(), type)) return false;
        DWORD session{};
        return ProcessIdToSessionId(GetCurrentProcessId(), &session) && session != 0;
    } catch (const std::exception&) {
        return false;
    }
}

struct Fonts {
    HFONT normal{}, bold{}, mono{};
    void create(const UINT dpi) {
        release();
        normal = CreateFontW(-px(14, dpi), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0,
                             CLEARTYPE_QUALITY, 0, L"Segoe UI");
        bold = CreateFontW(-px(16, dpi), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0,
                           CLEARTYPE_QUALITY, 0, L"Segoe UI");
        mono = CreateFontW(-px(16, dpi), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0,
                           CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");
    }
    void release() {
        for (auto* font : {&normal, &bold, &mono}) {
            if (*font) DeleteObject(*font);
            *font = nullptr;
        }
    }
};

// DT_NOPREFIX: an '&' in a device name is text, not a mnemonic.
void text(const HDC dc, const HFONT font, const std::wstring_view value, RECT rect, const UINT format) {
    SelectObject(dc, font);
    DrawTextW(dc, value.data(), static_cast<int>(value.size()), &rect,
              format | DT_NOPREFIX | DT_SINGLELINE | DT_END_ELLIPSIS);
}

void button(const HDC dc, const HFONT font, const RECT& rect, const std::wstring_view label, const bool pushed) {
    RECT frame = rect;
    DrawFrameControl(dc, &frame, DFC_BUTTON, DFCS_BUTTONPUSH | (pushed ? DFCS_PUSHED : 0U));
    text(dc, font, label, rect, DT_CENTER | DT_VCENTER);
}

class Tray {
public:
    explicit Tray(TrayOptions options) : options_(std::move(options)) {}
    Tray(const Tray&) = delete;
    Tray& operator=(const Tray&) = delete;

    ~Tray() { stop(); }

    // Standalone (the fixture): its own message loop until WM_QUIT.
    int run() {
        if (!start()) return 1;
        MSG message{};
        while (GetMessageW(&message, nullptr, 0, 0) > 0) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        stop();
        return static_cast<int>(message.wParam);
    }

    // Creates the message window and starts the pipe worker; the windows are
    // then served by whatever message loop runs on this thread.
    bool start() {
        const auto instance = GetModuleHandleW(nullptr);
        if (!register_class(instance, message_class, &Tray::message_procedure) ||
            !register_class(instance, host_tray_prompt_class, &Tray::prompt_procedure) ||
            !register_class(instance, host_tray_bar_class, &Tray::bar_procedure))
            return false;
        messages_ = CreateWindowExW(0, message_class, L"LanPilot", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, instance, this);
        if (!messages_) return false;
        stop_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!stop_) {
            DestroyWindow(messages_);
            messages_ = nullptr;
            return false;
        }
        try {
            worker_ = std::thread([this] { work(); });
        } catch (const std::system_error&) {
            CloseHandle(stop_);
            stop_ = nullptr;
            DestroyWindow(messages_);
            messages_ = nullptr;
            return false;
        }
        return true;
    }

    // On the thread that called start(). Idempotent.
    void stop() {
        if (!messages_) return;
        // The app is going away: its tray icon no longer listens.
        options_.on_session = nullptr;
        SetEvent(stop_);
        if (worker_.joinable()) worker_.join();
        // The worker has stopped, so nothing more is posted. Free the frames
        // it posted that were never dispatched, before destroying the window
        // discards them from the queue.
        MSG message{};
        while (PeekMessageW(&message, messages_, frame_message, frame_message, PM_REMOVE))
            delete reinterpret_cast<Posted*>(message.lParam);
        if (prompt_) DestroyWindow(prompt_->window);
        if (bar_) DestroyWindow(bar_->window);
        DestroyWindow(messages_);
        messages_ = nullptr;
        CloseHandle(stop_);
        stop_ = nullptr;
    }

private:
    struct Posted {
        std::uint64_t generation{};
        host::ConsentMessage message;
    };
    struct Prompt {
        HWND window{};
        host::ConsentRequest request;
        std::wstring name;
        std::uint64_t generation{};
        Clock::time_point deadline{};
        DWORD armed_tick{};  // GetTickCount() from which presses count
        bool always_accept{};
        bool answered{};
        Hit pressed{Hit::none};
        Fonts fonts;
    };
    struct Bar {
        HWND window{};
        std::wstring name;
        std::uint64_t generation{};
        Clock::time_point started{};
        Hit pressed{Hit::none};
        Fonts fonts;
    };

    static bool register_class(const HINSTANCE instance, const wchar_t* name, WNDPROC procedure) {
        WNDCLASSEXW type{};
        type.cbSize = sizeof(type);
        type.lpfnWndProc = procedure;
        type.hInstance = instance;
        type.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        type.lpszClassName = name;
        return RegisterClassExW(&type) != 0 || GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    }

    static Tray* self(const HWND window, const UINT message, const LPARAM lparam) {
        if (message == WM_NCCREATE) {
            auto* tray = static_cast<Tray*>(reinterpret_cast<CREATESTRUCTW*>(lparam)->lpCreateParams);
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(tray));
            return tray;
        }
        return reinterpret_cast<Tray*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    }

    // ---- worker thread: the pipe ------------------------------------------

    [[nodiscard]] bool stopping(const std::chrono::milliseconds wait) const {
        return WaitForSingleObject(stop_, static_cast<DWORD>(wait.count())) == WAIT_OBJECT_0;
    }

    void work() {
        while (!stopping(0ms)) {
            std::shared_ptr<win::SecurePipe> pipe;
            try {
                pipe = win::connect_secure_pipe(options_.pipe_name, connect_slice);
            } catch (const std::exception&) {
                pipe.reset();  // e.g. access denied: not a pipe for this user
            }
            if (!pipe) {
                if (stopping(retry_delay)) return;
                continue;
            }
            // R7.3: nothing is read from a server that is not the helper.
            if (!win::pipe_server_matches(*pipe, options_.server)) {
                pipe.reset();
                if (stopping(rejected_server_delay)) return;
                continue;
            }
            std::uint64_t generation{};
            {
                const std::lock_guard lock(mutex_);
                generation = ++generation_;
                pipe_ = pipe;
            }
            try {
                while (!stopping(0ms)) {
                    const auto frame = pipe->read(read_slice);
                    if (!frame) continue;
                    auto message = host::decode_consent_message(*frame);
                    // Only the tray sends replies.
                    if (std::holds_alternative<host::ConsentReply>(message))
                        throw std::invalid_argument("consent reply from the pipe server");
                    auto* posted = new Posted{generation, std::move(message)};
                    if (!PostMessageW(messages_, frame_message, 0, reinterpret_cast<LPARAM>(posted))) {
                        delete posted;
                        throw std::runtime_error("tray message queue unavailable");
                    }
                }
            } catch (const std::exception&) {
                // Disconnect, oversize or malformed frame: drop this
                // connection; open prompts close unanswered.
            }
            {
                const std::lock_guard lock(mutex_);
                if (generation_ == generation) pipe_.reset();
            }
            PostMessageW(messages_, disconnected_message, static_cast<WPARAM>(generation), 0);
            pipe.reset();
            if (stopping(retry_delay)) return;
        }
    }

    // UI thread. False when the connection that asked is gone.
    bool send(const host::ConsentReply& reply, const std::uint64_t generation) {
        std::shared_ptr<win::SecurePipe> pipe;
        {
            const std::lock_guard lock(mutex_);
            if (generation != generation_ || !pipe_) return false;
            pipe = pipe_;
        }
        try {
            pipe->write(host::encode_consent_message(reply), reply_timeout);
            return true;
        } catch (const std::exception&) {
            return false;  // the worker sees the failed pipe and drops it
        }
    }

    // ---- UI thread ---------------------------------------------------------

    // The app's tray icon follows the bar: shown = a session runs.
    void notify_session(const bool controlled, const std::wstring_view name) const {
        if (options_.on_session) options_.on_session(controlled, name);
    }

    static LRESULT CALLBACK message_procedure(const HWND window, const UINT message, const WPARAM wparam,
                                              const LPARAM lparam) {
        auto* tray = self(window, message, lparam);
        if (tray && message == frame_message) {
            const std::unique_ptr<Posted> posted(reinterpret_cast<Posted*>(lparam));
            tray->on_message(posted->generation, std::move(posted->message));
            return 0;
        }
        if (tray && message == disconnected_message) {
            tray->on_disconnected(static_cast<std::uint64_t>(wparam));
            return 0;
        }
        return DefWindowProcW(window, message, wparam, lparam);
    }

    void on_message(const std::uint64_t generation, host::ConsentMessage message) {
        if (auto* request = std::get_if<host::ConsentRequest>(&message)) {
            show_prompt(std::move(*request), generation);
        } else if (const auto* notice = std::get_if<host::SessionNotice>(&message)) {
            // A session started: another device's prompt still open answers
            // nothing any more (the helper cancelled it), so it closes
            // without an answer.
            if (notice->started && prompt_ && prompt_->generation == generation && !prompt_->request.pairing) {
                prompt_->answered = true;
                DestroyWindow(prompt_->window);
            }
            if (notice->started)
                show_bar(notice->device_name, generation);
            else if (bar_ && bar_->generation == generation)
                DestroyWindow(bar_->window);
        }
    }

    void on_disconnected(const std::uint64_t generation) {
        // The helper is gone: it counts an unanswered prompt as a reject.
        if (prompt_ && prompt_->generation == generation) {
            prompt_->answered = true;
            DestroyWindow(prompt_->window);
        }
        if (bar_ && bar_->generation == generation) DestroyWindow(bar_->window);
    }

    static RECT work_area_at_cursor() {
        POINT cursor{};
        GetCursorPos(&cursor);
        MONITORINFO info{};
        info.cbSize = sizeof(info);
        GetMonitorInfoW(MonitorFromPoint(cursor, MONITOR_DEFAULTTOPRIMARY), &info);
        return info.rcWork;
    }

    // Creates a hidden tool window on the monitor of `work` (so it takes
    // that monitor's DPI); the caller sizes and shows it.
    HWND create_overlay(const wchar_t* class_name, const wchar_t* title, const RECT& work) {
        return CreateWindowExW(WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW, class_name, title,
                               WS_POPUP | WS_BORDER, work.left, work.top, 1, 1, nullptr, nullptr,
                               GetModuleHandleW(nullptr), this);
    }

    // Shown without activation. Not ShowWindow(SW_SHOWNOACTIVATE): the
    // first ShowWindow call of a process takes STARTUPINFO.wShowWindow
    // instead of its argument, so a tray started hidden would hide the
    // first prompt, and one started with SW_SHOWNORMAL would activate it.
    // SetWindowPos is never overridden.
    static void show_overlay(const HWND window, const int x, const int y, const int width, const int height) {
        SetWindowPos(window, HWND_TOPMOST, x, y, width, height, SWP_NOACTIVATE | SWP_SHOWWINDOW);
    }

    void show_prompt(host::ConsentRequest request, const std::uint64_t generation) {
        // One prompt at a time: a second request is refused, never stacked.
        auto name = widen(request.device_name);
        if (prompt_ || name.empty()) {
            static_cast<void>(send({.id = request.id, .accept = false, .always_accept = false}, generation));
            return;
        }
        const auto work = work_area_at_cursor();
        const auto pairing = request.pairing;
        prompt_.emplace();
        prompt_->request = std::move(request);
        prompt_->name = std::move(name);
        prompt_->generation = generation;
        const auto window = create_overlay(host_tray_prompt_class, L"LanPilot connection request", work);
        if (!window) {
            const auto id = prompt_->request.id;
            prompt_.reset();
            static_cast<void>(send({.id = id, .accept = false, .always_accept = false}, generation));
            return;
        }
        prompt_->window = window;
        const auto dpi = GetDpiForWindow(window);
        prompt_->fonts.create(dpi);
        prompt_->deadline = Clock::now() + (pairing ? options_.pairing_countdown : options_.countdown);
        prompt_->armed_tick = GetTickCount() + prompt_arm_delay_ms;
        const auto width = px(prompt_width, dpi);
        const auto height = px(pairing ? pairing_prompt_height : prompt_height, dpi);
        const auto margin = px(screen_margin, dpi);
        SetTimer(window, countdown_timer, 200, nullptr);
        show_overlay(window, work.right - width - margin, work.bottom - height - margin, width, height);
    }

    void answer(const bool accept) {
        if (!prompt_ || prompt_->answered) return;
        prompt_->answered = true;
        const auto& request = prompt_->request;
        static_cast<void>(send({.id = request.id,
                                .accept = accept,
                                .always_accept = accept && !request.pairing && prompt_->always_accept},
                               prompt_->generation));
        DestroyWindow(prompt_->window);
    }

    [[nodiscard]] Hit prompt_hit(const POINT point) const {
        RECT client{};
        GetClientRect(prompt_->window, &client);
        const auto dpi = GetDpiForWindow(prompt_->window);
        if (inside(accept_rect(client, dpi), point)) return Hit::accept;
        if (inside(decline_rect(client, dpi), point)) return Hit::decline;
        if (!prompt_->request.pairing && inside(always_rect(client, dpi), point)) return Hit::always_accept;
        return Hit::none;
    }

    void paint_prompt(const HDC dc) const {
        const auto& prompt = *prompt_;
        RECT client{};
        GetClientRect(prompt.window, &client);
        const auto dpi = GetDpiForWindow(prompt.window);
        FillRect(dc, &client, GetSysColorBrush(COLOR_WINDOW));
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, GetSysColor(COLOR_WINDOWTEXT));
        const LONG left = px(16, dpi), right = client.right - px(16, dpi);
        // The device name stands alone on its line, so right-to-left
        // characters in it cannot reorder the sentence around it.
        text(dc, prompt.fonts.bold, prompt.name, {left, px(14, dpi), right, px(38, dpi)}, DT_LEFT | DT_VCENTER);
        const auto* what = prompt.request.pairing      ? L"wants to pair with this computer"
                           : prompt.request.wants_input ? L"wants to control this computer (keyboard and mouse)"
                                                        : L"wants to see this screen (view only)";
        text(dc, prompt.fonts.normal, what, {left, px(40, dpi), right, px(60, dpi)}, DT_LEFT | DT_VCENTER);
        if (prompt.request.pairing) {
            text(dc, prompt.fonts.normal, L"Allow only if the other device shows the same code:",
                 {left, px(66, dpi), right, px(86, dpi)}, DT_LEFT | DT_VCENTER);
            const std::wstring code(prompt.request.comparison.begin(), prompt.request.comparison.end());
            const auto half = host::pairing_comparison_text_bytes / 2U;  // 8 groups per line
            text(dc, prompt.fonts.mono, std::wstring_view(code).substr(0, half),
                 {left, px(92, dpi), right, px(114, dpi)}, DT_LEFT | DT_VCENTER);
            text(dc, prompt.fonts.mono, std::wstring_view(code).substr(half + 1U),
                 {left, px(116, dpi), right, px(138, dpi)}, DT_LEFT | DT_VCENTER);
        } else {
            const auto row = always_rect(client, dpi);
            const auto box_size = px(16, dpi);
            RECT box{row.left, (row.top + row.bottom - box_size) / 2, row.left + box_size,
                     (row.top + row.bottom + box_size) / 2};
            DrawFrameControl(dc, &box, DFC_BUTTON, DFCS_BUTTONCHECK | (prompt.always_accept ? DFCS_CHECKED : 0U));
            text(dc, prompt.fonts.normal, L"Always accept this device",
                 {box.right + px(8, dpi), row.top, row.right, row.bottom}, DT_LEFT | DT_VCENTER);
        }
        const auto remaining = std::max<Clock::rep>(
            0, std::chrono::ceil<std::chrono::seconds>(prompt.deadline - Clock::now()).count());
        wchar_t countdown[48]{};
        std::swprintf(countdown, std::size(countdown), L"Declines in %lld s", static_cast<long long>(remaining));
        text(dc, prompt.fonts.normal, countdown, countdown_rect(client, dpi), DT_LEFT | DT_VCENTER);
        button(dc, prompt.fonts.normal, decline_rect(client, dpi), L"Decline", prompt.pressed == Hit::decline);
        button(dc, prompt.fonts.normal, accept_rect(client, dpi), L"Accept", prompt.pressed == Hit::accept);
    }

    static LRESULT CALLBACK prompt_procedure(const HWND window, const UINT message, const WPARAM wparam,
                                             const LPARAM lparam) {
        auto* tray = self(window, message, lparam);
        if (!tray || !tray->prompt_ || tray->prompt_->window != window) {
            return message == WM_MOUSEACTIVATE ? MA_NOACTIVATE : DefWindowProcW(window, message, wparam, lparam);
        }
        auto& prompt = *tray->prompt_;
        switch (message) {
        case WM_MOUSEACTIVATE:
            return MA_NOACTIVATE;
        case WM_PAINT: {
            PAINTSTRUCT paint{};
            const auto dc = BeginPaint(window, &paint);
            tray->paint_prompt(dc);
            EndPaint(window, &paint);
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_LBUTTONDOWN: {
            // GetMessageTime is when the click happened, not when it was
            // processed, so a stray click is ignored even if the UI thread
            // was busy. The wrap-safe difference handles tick rollover.
            const auto pressed_at = static_cast<DWORD>(GetMessageTime());
            if (static_cast<LONG>(pressed_at - prompt.armed_tick) < 0) {
                prompt.pressed = Hit::none;
                return 0;
            }
            prompt.pressed = tray->prompt_hit({static_cast<short>(LOWORD(lparam)), static_cast<short>(HIWORD(lparam))});
            if (prompt.pressed != Hit::none) SetCapture(window);
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        }
        case WM_LBUTTONUP: {
            const auto pressed = std::exchange(prompt.pressed, Hit::none);
            const auto hit = tray->prompt_hit({static_cast<short>(LOWORD(lparam)), static_cast<short>(HIWORD(lparam))});
            if (GetCapture() == window) ReleaseCapture();
            InvalidateRect(window, nullptr, FALSE);
            // Press and release on the same target; Accept never has a
            // keyboard path.
            if (pressed == Hit::none || pressed != hit) return 0;
            if (hit == Hit::always_accept)
                prompt.always_accept = !prompt.always_accept;
            else
                tray->answer(hit == Hit::accept);
            return 0;
        }
        case WM_CAPTURECHANGED:
            if (reinterpret_cast<HWND>(lparam) != window) prompt.pressed = Hit::none;
            return 0;
        case WM_TIMER:
            if (wparam == countdown_timer) {
                // R7.5: no answer before the deadline is a reject.
                if (Clock::now() >= prompt.deadline)
                    tray->answer(false);
                else
                    InvalidateRect(window, nullptr, FALSE);
            }
            return 0;
        case WM_DPICHANGED: {
            prompt.fonts.create(HIWORD(wparam));
            const auto* suggested = reinterpret_cast<const RECT*>(lparam);
            SetWindowPos(window, nullptr, suggested->left, suggested->top, suggested->right - suggested->left,
                         suggested->bottom - suggested->top, SWP_NOACTIVATE | SWP_NOZORDER);
            return 0;
        }
        case WM_KEYDOWN:
        case WM_KEYUP:
        case WM_CHAR:
        case WM_SYSKEYDOWN:
        case WM_SYSCHAR:
        case WM_COMMAND:
            return 0;  // no keyboard accept, no IDOK
        case WM_CLOSE:
            tray->answer(false);
            return 0;
        case WM_DESTROY:
            KillTimer(window, countdown_timer);
            // Destroyed without an answer (not by the pipe dropping): reject.
            if (!prompt.answered) {
                prompt.answered = true;
                static_cast<void>(tray->send({.id = prompt.request.id, .accept = false, .always_accept = false},
                                             prompt.generation));
            }
            return 0;
        case WM_NCDESTROY:
            prompt.fonts.release();
            tray->prompt_.reset();
            return DefWindowProcW(window, message, wparam, lparam);
        default:
            return DefWindowProcW(window, message, wparam, lparam);
        }
    }

    void show_bar(const std::string& device_name, const std::uint64_t generation) {
        auto name = widen(device_name);
        if (name.empty()) return;
        if (bar_) {
            bar_->name = std::move(name);
            bar_->generation = generation;
            bar_->started = Clock::now();
            InvalidateRect(bar_->window, nullptr, FALSE);
            notify_session(true, bar_->name);
            return;
        }
        const auto work = work_area_at_cursor();
        bar_.emplace();
        bar_->name = std::move(name);
        bar_->generation = generation;
        bar_->started = Clock::now();
        const auto window = create_overlay(host_tray_bar_class, L"LanPilot remote control", work);
        if (!window) {
            bar_.reset();
            return;
        }
        bar_->window = window;
        const auto dpi = GetDpiForWindow(window);
        bar_->fonts.create(dpi);
        const auto width = px(bar_width, dpi);
        const auto height = px(bar_height, dpi);
        SetTimer(window, elapsed_timer, 1000, nullptr);
        show_overlay(window, work.left + (work.right - work.left - width) / 2, work.top + px(8, dpi), width, height);
        notify_session(true, bar_->name);
    }

    void paint_bar(const HDC dc) const {
        const auto& bar = *bar_;
        RECT client{};
        GetClientRect(bar.window, &client);
        const auto dpi = GetDpiForWindow(bar.window);
        FillRect(dc, &client, GetSysColorBrush(COLOR_INFOBK));
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, GetSysColor(COLOR_INFOTEXT));
        const auto elapsed = elapsed_rect(client, dpi);
        const LONG left = px(12, dpi), right = elapsed.left - px(8, dpi);
        const auto middle = (client.top + client.bottom) / 2;
        text(dc, bar.fonts.normal, L"This computer is being controlled by", {left, client.top, right, middle},
             DT_LEFT | DT_BOTTOM);
        text(dc, bar.fonts.bold, bar.name, {left, middle, right, client.bottom}, DT_LEFT | DT_TOP);
        const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - bar.started).count();
        wchar_t time[32]{};
        std::swprintf(time, std::size(time), L"%02lld:%02lld:%02lld", static_cast<long long>(seconds / 3600),
                      static_cast<long long>(seconds / 60 % 60), static_cast<long long>(seconds % 60));
        text(dc, bar.fonts.normal, time, elapsed, DT_CENTER | DT_VCENTER);
        button(dc, bar.fonts.normal, disconnect_rect(client, dpi), L"Disconnect", bar.pressed == Hit::disconnect);
    }

    [[nodiscard]] Hit bar_hit(const POINT point) const {
        RECT client{};
        GetClientRect(bar_->window, &client);
        return inside(disconnect_rect(client, GetDpiForWindow(bar_->window)), point) ? Hit::disconnect : Hit::none;
    }

    static LRESULT CALLBACK bar_procedure(const HWND window, const UINT message, const WPARAM wparam,
                                          const LPARAM lparam) {
        auto* tray = self(window, message, lparam);
        if (!tray || !tray->bar_ || tray->bar_->window != window) {
            return message == WM_MOUSEACTIVATE ? MA_NOACTIVATE : DefWindowProcW(window, message, wparam, lparam);
        }
        auto& bar = *tray->bar_;
        switch (message) {
        case WM_MOUSEACTIVATE:
            return MA_NOACTIVATE;
        case WM_PAINT: {
            PAINTSTRUCT paint{};
            const auto dc = BeginPaint(window, &paint);
            tray->paint_bar(dc);
            EndPaint(window, &paint);
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_LBUTTONDOWN:
            bar.pressed = tray->bar_hit({static_cast<short>(LOWORD(lparam)), static_cast<short>(HIWORD(lparam))});
            if (bar.pressed != Hit::none) SetCapture(window);
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_LBUTTONUP: {
            const auto pressed = std::exchange(bar.pressed, Hit::none);
            const auto hit = tray->bar_hit({static_cast<short>(LOWORD(lparam)), static_cast<short>(HIWORD(lparam))});
            if (GetCapture() == window) ReleaseCapture();
            InvalidateRect(window, nullptr, FALSE);
            if (pressed == Hit::disconnect && hit == Hit::disconnect) {
                // Disconnect ends the session: ConsentReply{id=0, accept=false}.
                static_cast<void>(tray->send({.id = 0, .accept = false, .always_accept = false}, bar.generation));
                DestroyWindow(window);
            }
            return 0;
        }
        case WM_CAPTURECHANGED:
            if (reinterpret_cast<HWND>(lparam) != window) bar.pressed = Hit::none;
            return 0;
        case WM_TIMER:
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_DPICHANGED: {
            bar.fonts.create(HIWORD(wparam));
            const auto* suggested = reinterpret_cast<const RECT*>(lparam);
            SetWindowPos(window, nullptr, suggested->left, suggested->top, suggested->right - suggested->left,
                         suggested->bottom - suggested->top, SWP_NOACTIVATE | SWP_NOZORDER);
            return 0;
        }
        case WM_KEYDOWN:
        case WM_KEYUP:
        case WM_CHAR:
        case WM_SYSKEYDOWN:
        case WM_SYSCHAR:
        case WM_COMMAND:
        case WM_CLOSE:
            return 0;
        case WM_DESTROY:
            KillTimer(window, elapsed_timer);
            return 0;
        case WM_NCDESTROY:
            bar.fonts.release();
            tray->bar_.reset();
            tray->notify_session(false, {});
            return DefWindowProcW(window, message, wparam, lparam);
        default:
            return DefWindowProcW(window, message, wparam, lparam);
        }
    }

    TrayOptions options_;
    HWND messages_{};
    HANDLE stop_{};
    std::thread worker_;
    std::optional<Prompt> prompt_;
    std::optional<Bar> bar_;
    std::mutex mutex_;
    std::shared_ptr<win::SecurePipe> pipe_;
    std::uint64_t generation_{};
};

#if defined(LANPILOT_TEST_FIXTURES)
// The standalone tray of the secure pipe probe: its own message loop.
int run_tray(TrayOptions options) {
    if (!interactive_user()) return 1;
    static_cast<void>(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
    // R7.6: one tray per session. A mutex that cannot be created (for
    // example squatted with a hostile DACL) also stops this tray: no tray
    // means the helper rejects, which fails closed.
    const auto mutex = CreateMutexW(nullptr, FALSE, options.mutex_name.c_str());
    if (!mutex) return 1;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(mutex);
        return 0;
    }
    if (options.register_startup) register_startup();
    int result = 1;
    try {
        Tray tray(std::move(options));
        result = tray.run();
    } catch (const std::exception&) {
        result = 1;
    }
    CloseHandle(mutex);
    return result;
}
#endif

}  // namespace

bool host_tray_session_allowed() { return interactive_user(); }

struct EmbeddedHostTray::Impl {
    HANDLE mutex{};
    std::unique_ptr<Tray> tray;
};

EmbeddedHostTray::EmbeddedHostTray(SessionObserver observer) : impl_(std::make_unique<Impl>()) {
    if (!interactive_user()) return;
    DWORD session{};
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) return;
    // R7.6: one tray per session. A mutex that cannot be created (for
    // example squatted with a hostile DACL) also stops this tray: no tray
    // means the helper rejects, which fails closed.
    const auto mutex = CreateMutexW(nullptr, FALSE, tray_mutex_name);
    if (!mutex) return;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(mutex);
        return;
    }
    impl_->mutex = mutex;
    register_startup();
    try {
        auto tray = std::make_unique<Tray>(TrayOptions{.pipe_name = win::consent_pipe_name(session),
                                                       .mutex_name = tray_mutex_name,
                                                       .server = win::consent_server_expectation(),
                                                       .countdown = host::consent_prompt_timeout,
                                                       .pairing_countdown = host::pairing_prompt_timeout,
                                                       .register_startup = true,
                                                       .on_session = std::move(observer)});
        if (tray->start()) impl_->tray = std::move(tray);
    } catch (const std::exception&) {
        impl_->tray.reset();
    }
    if (!impl_->tray) {
        CloseHandle(impl_->mutex);
        impl_->mutex = nullptr;
    }
}

EmbeddedHostTray::~EmbeddedHostTray() {
    if (impl_->tray) {
        impl_->tray->stop();
        impl_->tray.reset();
    }
    if (impl_->mutex) CloseHandle(impl_->mutex);
}

bool EmbeddedHostTray::running() const { return impl_->tray != nullptr; }

#if defined(LANPILOT_TEST_FIXTURES)
int run_host_tray_fixture(const HostTrayFixture& fixture) {
    return run_tray({.pipe_name = fixture.pipe_name,
                     .mutex_name = fixture.mutex_name,
                     .server = fixture.server,
                     .countdown = fixture.countdown,
                     .pairing_countdown = fixture.pairing_countdown,
                     .register_startup = false,
                     .on_session = {}});
}

POINT host_tray_fixture_point(const HWND window, const HostTrayTarget target) {
    RECT client{};
    GetClientRect(window, &client);
    const auto dpi = GetDpiForWindow(window);
    switch (target) {
    case HostTrayTarget::accept:
        return centre(accept_rect(client, dpi));
    case HostTrayTarget::decline:
        return centre(decline_rect(client, dpi));
    case HostTrayTarget::always_accept: {
        const auto row = always_rect(client, dpi);
        return {row.left + px(8, dpi), (row.top + row.bottom) / 2};
    }
    case HostTrayTarget::disconnect:
        return centre(disconnect_rect(client, dpi));
    }
    return {};
}
#endif
