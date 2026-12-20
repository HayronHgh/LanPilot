// Stands in for runtime\rwn-viewer.exe in launcher_app_route_workflow.ps1.
// Records how LanPilot.exe started it in the file named by
// LANPILOT_LAUNCHER_FIXTURE_RECEIPT, then exits 0: line 1 its own image
// path, line 2 "startup_flags=<STARTUPINFO.dwFlags>", then one line per
// argument after argv[0]. No window, network, registry or key access.
#include <windows.h>
#include <shellapi.h>

#include <cwchar>
#include <string>

namespace {

// `--fake-app <lease> [--stubborn]` (final fix wave I1, copied over an
// installed fixture runtime's rwn-viewer.exe): stands in for the running
// LanPilot app. It holds the runtime lease as the app does (shared
// read/write) and owns a never-shown top-level window of the app's class
// (installed_runtime.hpp app_window_class); the quit request an uninstall or
// update posts (LanPilot.App.Quit.v1) ends it, unless --stubborn.
bool stubborn = false;

LRESULT CALLBACK fake_app_procedure(const HWND window, const UINT message, const WPARAM wparam, const LPARAM lparam) {
    static const UINT quit = RegisterWindowMessageW(L"LanPilot.App.Quit.v1");
    if (quit != 0 && message == quit) {
        if (!stubborn) DestroyWindow(window);
        return 0;
    }
    if (message == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

int run_fake_app(const std::wstring& lease_path) {
    WNDCLASSW type{};
    type.lpfnWndProc = fake_app_procedure;
    type.hInstance = GetModuleHandleW(nullptr);
    type.lpszClassName = L"LanPilot.App.v1";
    if (!RegisterClassW(&type)) return 8;
    // WS_POPUP without WS_VISIBLE: a top-level window that is never shown.
    const HWND window = CreateWindowExW(WS_EX_TOOLWINDOW, type.lpszClassName, L"LanPilot", WS_POPUP, 0, 0, 1, 1,
                                        nullptr, nullptr, type.hInstance, nullptr);
    if (!window) return 9;
    // The lease last: a test that sees it held finds the window too.
    // Retried: the test's probe of the lease may hold it for a moment.
    HANDLE lease = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 100 && lease == INVALID_HANDLE_VALUE; ++attempt) {
        lease = CreateFileW(lease_path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (lease == INVALID_HANDLE_VALUE) Sleep(50);
    }
    if (lease == INVALID_HANDLE_VALUE) return 7;
    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) DispatchMessageW(&message);
    CloseHandle(lease);
    return 0;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    {
        int count{};
        auto** words = CommandLineToArgvW(GetCommandLineW(), &count);
        if (words && (count == 3 || count == 4) && wcscmp(words[1], L"--fake-app") == 0) {
            stubborn = count == 4 && wcscmp(words[3], L"--stubborn") == 0;
            const std::wstring lease(words[2]);
            LocalFree(words);
            return run_fake_app(lease);
        }
        if (words) LocalFree(words);
    }
    wchar_t receipt[32768]{};
    const auto length = GetEnvironmentVariableW(L"LANPILOT_LAUNCHER_FIXTURE_RECEIPT", receipt, 32768);
    if (length == 0 || length >= 32768) return 2;
    std::wstring image(32768, L'\0');
    const auto size = GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size()));
    if (size == 0 || size >= image.size()) return 3;
    image.resize(size);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    GetStartupInfoW(&startup);
    int argc{};
    auto** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 4;
    std::wstring text = image + L"\nstartup_flags=" + std::to_wstring(startup.dwFlags) + L"\n";
    for (int i = 1; i < argc; ++i) text += std::wstring(argv[i]) + L"\n";
    LocalFree(argv);
    const auto bytes = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), nullptr, 0,
                                           nullptr, nullptr);
    std::string utf8(static_cast<std::size_t>(bytes), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), utf8.data(), bytes, nullptr, nullptr);
    const auto file = CreateFileW(receipt, GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return 5;
    DWORD written{};
    const bool ok = WriteFile(file, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr) &&
                    written == utf8.size();
    CloseHandle(file);
    return ok ? 0 : 6;
}
