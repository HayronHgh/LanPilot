// Stands in for runtime\rwn-viewer.exe in launcher_app_route_workflow.ps1.
// Records how LanPilot.exe started it in the file named by
// LANPILOT_LAUNCHER_FIXTURE_RECEIPT, then exits 0: line 1 its own image
// path, line 2 "startup_flags=<STARTUPINFO.dwFlags>", then one line per
// argument after argv[0]. No window, network, registry or key access.
#include <windows.h>
#include <shellapi.h>

#include <string>

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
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
