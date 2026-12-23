// The Windows clipboard backend and its owner window against the real
// clipboard of a window station made for this test, so that the user's own
// clipboard is neither read nor written. The parent makes the station and
// runs itself in it.
#include "rwn/desktop/text_clipboard.hpp"
#include "rwn/platform/windows/desktop_runtime.hpp"

#include <Windows.h>

#include <chrono>
#include <iostream>
#include <memory>
#include <string>
#include <thread>

namespace {
using namespace rwn::desktop;
using namespace rwn::platform::windows;

void check(const bool value, const char* what) {
    if (!value) throw std::runtime_error(what);
}

template <class F>
void eventually(F condition, const char* what) {
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!condition() && std::chrono::steady_clock::now() < until) Sleep(5);
    check(condition(), what);
}

std::wstring station_name(const HWINSTA station) {
    wchar_t name[128]{};
    DWORD needed{};
    return GetUserObjectInformationW(station, UOI_NAME, name, sizeof(name) - sizeof(wchar_t), &needed) ? name : L"";
}

// Another program copying `text`: its window owns the clipboard.
void copy(WindowsClipboardOwner& program, const std::string_view text) {
    WindowsClipboardBackend(program.window()).write_utf8_text(text);
}

int inside() {
    const auto station = station_name(GetProcessWindowStation());
    check(!station.empty() && _wcsicmp(station.c_str(), L"WinSta0") != 0, "not in the test's window station");
    // Nobody else is in it, so only Windows itself can refuse.
    if (!OpenClipboard(nullptr)) {
        const auto why = windows_clipboard_refusal();
        if (why != "the screen is locked") throw std::runtime_error("this station's clipboard: " + why);
        std::cout << "windows_clipboard=SKIP " << why << '\n';
        return 77;
    }
    CloseClipboard();
    WindowsClipboardOwner owner, program;
    WindowsClipboardBackend host(owner.window());
    // Round trip, up to the largest text shared.
    for (const std::string& text : {std::string("繁中 😀\r\nabc"), std::string(), std::string(text_clipboard_large_limit, 'x')}) {
        const auto before = host.change_token();
        host.write_utf8_text(text);
        check(host.change_token() != before && host.read_available_utf8_text() == text, "round trip");
    }
    // Longer than shared is refused as such, not as a busy clipboard.
    check(OpenClipboard(static_cast<HWND>(program.window())) && EmptyClipboard(), "open");
    const auto memory = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, (text_clipboard_large_limit + 4096) * sizeof(wchar_t));
    std::fill_n(static_cast<wchar_t*>(GlobalLock(memory)), text_clipboard_large_limit + 4000, L'y');
    GlobalUnlock(memory);
    check(SetClipboardData(CF_UNICODETEXT, memory) != nullptr, "set");
    CloseClipboard();
    bool refused = false;
    try { static_cast<void>(host.read_available_utf8_text()); }
    catch (const std::length_error&) { refused = true; }
    check(refused, "an oversized text was not refused");
    // Another program has it open: that is what is said, and who.
    check(OpenClipboard(static_cast<HWND>(program.window())) != 0, "open");
    std::string failure, holder;
    std::thread([&] {
        try { static_cast<void>(host.read_available_utf8_text()); }
        catch (const std::runtime_error& error) { failure = error.what(); holder = windows_clipboard_refusal(); }
    }).join();
    CloseClipboard();
    check(failure == "OpenClipboard failed (error 5)" && holder == "rwn_windows_clipboard_tests.exe has it open",
          "a clipboard held open");
    // What a password manager marks is not read.
    check(OpenClipboard(static_cast<HWND>(program.window())) && EmptyClipboard(), "open");
    const auto secret = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 8 * sizeof(wchar_t));
    *static_cast<wchar_t*>(GlobalLock(secret)) = L's';
    GlobalUnlock(secret);
    SetClipboardData(CF_UNICODETEXT, secret);
    SetClipboardData(RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing"),
                     GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 4));
    CloseClipboard();
    check(!host.read_available_utf8_text(), "an excluded text was read");

    // The host's side of a session: this clipboard against a Viewer's.
    std::mutex mutex;
    std::string viewer_text = "preexisting";
    std::atomic_uint64_t viewer_token{1};
    std::unique_ptr<TextClipboardPump> viewer, server;
    server = std::make_unique<TextClipboardPump>(true, true, TextClipboardCallbacks{
        [&] { return host.change_token(); }, [&] { return host.read_available_utf8_text(); },
        [&](const std::string_view text) { host.write_utf8_text(text); },
        [&](const TextClipboardMessage& message) { viewer->receive(decode_text_clipboard(encode_text_clipboard(message))); }},
        true);
    viewer = std::make_unique<TextClipboardPump>(false, true, TextClipboardCallbacks{
        [&] { return viewer_token.load(); },
        [&]() -> std::optional<std::string> { std::lock_guard lock(mutex); return viewer_text; },
        [&](const std::string_view text) { std::lock_guard lock(mutex); viewer_text = text; ++viewer_token; },
        [&](const TextClipboardMessage& message) { server->receive(decode_text_clipboard(encode_text_clipboard(message))); }},
        true);
    const auto viewer_has = [&](const std::string& text) { std::lock_guard lock(mutex); return viewer_text == text; };
    copy(program, "copied before sharing");
    viewer->set_enabled(true);
    eventually([&] { return viewer->active() && server->active(); }, "sharing did not start");
    Sleep(250);
    check(viewer_has("preexisting"), "a copy from before the session was shared");
    copy(program, "from the host");
    eventually([&] { return viewer_has("from the host"); }, "host to Viewer");
    std::string longer;
    while (longer.size() < 3'000'000) longer += "一段很長的文字 😀\r\n";
    copy(program, longer);
    eventually([&] { return viewer_has(longer); }, "a long text, host to Viewer");
    longer += "back";
    { std::lock_guard lock(mutex); viewer_text = longer; ++viewer_token; }
    eventually([&] { return server->received == 1; }, "a long text, Viewer to host");
    check(host.read_available_utf8_text() == longer, "the host's clipboard after a long text");
    // The host owns the clipboard now; another program's copy is not held up.
    const auto from = GetTickCount64();
    copy(program, "later");
    check(GetTickCount64() - from < 1000, "the owner window did not answer");
    eventually([&] { return viewer_has("later"); }, "a copy after the host's");
    check(!viewer->failed && !server->failed && server->sent == 3 && viewer->sent == 1, "counts");
    viewer.reset();
    server.reset();
    std::cout << "windows_clipboard=PASS\n";
    return 0;
}

int outside() {
    // Without a name Windows picks one: naming it takes an administrator.
    const auto original = GetProcessWindowStation();
    const auto station = CreateWindowStationW(nullptr, 0, WINSTA_ALL_ACCESS, nullptr);
    if (station == nullptr) throw std::runtime_error("create window station: " + std::to_string(GetLastError()));
    check(SetProcessWindowStation(station) != 0, "enter window station");
    const auto name = station_name(station);
    const auto desktop = CreateDesktopW(L"Default", nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    SetProcessWindowStation(original);
    check(desktop != nullptr, "create desktop");
    wchar_t path[MAX_PATH]{};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring command = L"\"" + std::wstring(path) + L"\" --inside", where = name + L"\\Default";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.lpDesktop = where.data();
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION process{};
    check(CreateProcessW(nullptr, command.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &startup, &process) != 0,
          "start in window station");
    if (WaitForSingleObject(process.hProcess, 50'000) != WAIT_OBJECT_0) TerminateProcess(process.hProcess, 2);
    DWORD code = 1;
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    CloseDesktop(desktop);
    CloseWindowStation(station);
    return static_cast<int>(code);
}
}  // namespace

int main(const int argc, char**) {
    try {
        return argc == 2 ? inside() : outside();
    } catch (const std::exception& error) {
        std::cerr << "windows_clipboard=FAIL " << error.what() << '\n';
        return 1;
    }
}
