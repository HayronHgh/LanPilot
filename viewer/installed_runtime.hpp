#pragma once
// The installed per-user runtime (%LOCALAPPDATA%\Programs\LanPilot\runtime)
// and the few things that act on it from outside: the one elevated step
// (rwn-desktop-agent.exe --install-service / --uninstall-service, Task 6
// ruling 1), the runtime lease the running app holds, and the quit request an
// update sends to it. Shared by setup.cpp and the 這台電腦 tab; it links only
// system libraries (setup has no other).
//
// The elevated program is the installed runtime's own agent, and only after
// the unelevated caller has (a) opened it share-read only, so neither the
// file nor any directory above it can be replaced or renamed while it is
// open, (b) checked its SHA-256 against the runtime hash inventory
// ProductInstall recorded (<data>\maintenance\program-transaction.json) and
// found nothing in the runtime folder that inventory does not list (fix
// I2(c): no DLL it would load from beside itself), then (c) started it
// with ShellExecuteExW "runas", and (d) kept the handle open until the
// elevated process ended. Plan 1's --install-service then copies
// its own image into the protected %ProgramFiles%\LanPilot\host. A
// development build outside an installed runtime elevates nothing.
#include <windows.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace rwn::app {

// The LanPilotHost install the 允許遠端控制 switch (and setup's host option)
// starts: declined when the administrator prompt was refused, unavailable
// when no verified installed agent exists (nothing was elevated).
enum class InstallResult { installed, declined, failed, unavailable };

inline constexpr wchar_t host_agent_file[] = L"rwn-desktop-agent.exe";
// The app window's class (app_window.cpp production_app_names).
inline constexpr wchar_t app_window_class[] = L"LanPilot.App.v1";

// %LOCALAPPDATA%\LanPilot; empty when the known folder is unavailable.
[[nodiscard]] std::filesystem::path default_data_root();

// True when `path` is absolute and local, and it and every ancestor exist
// and none is a reparse point (junction or symbolic link).
[[nodiscard]] bool unlinked_path(const std::filesystem::path& path);

// <install> when `executable` is <install>\runtime\<file>, <install> is a
// directory named LanPilot holding the LanPilot.exe launcher, and nothing on
// the way is a link; nullopt otherwise (a development build).
[[nodiscard]] std::optional<std::filesystem::path> install_root_of(const std::filesystem::path& executable);

// The SHA-256 (64 lowercase hex digits) ProductInstall recorded for runtime
// `file` in the journal text `journal` (program-transaction.json, schema 2)
// of `install_root`: the committed inventory (afterHashes), or after a
// rollback the restored one (beforeHashes). nullopt for anything else: an
// unfinished transaction, another installation, a malformed or oversized
// journal, an inventory of other files, or a file it does not list.
[[nodiscard]] std::optional<std::string> runtime_inventory_hash(std::string_view journal,
                                                                const std::filesystem::path& install_root,
                                                                std::wstring_view file);
// The same, read from <data_root>\maintenance\program-transaction.json (at
// most 8 KiB; no link on the way).
[[nodiscard]] std::optional<std::string> installed_runtime_hash(const std::filesystem::path& data_root,
                                                                const std::filesystem::path& install_root,
                                                                std::wstring_view file);

// SHA-256 (lowercase hex) of everything `file` reads from its start.
[[nodiscard]] std::optional<std::string> sha256_of(HANDLE file);

// One elevated start. `pinned` is `program` opened share-read only; the
// launcher keeps it open until the elevated process has ended.
struct ElevationRequest {
    HWND owner{};
    std::filesystem::path program;
    std::wstring parameters;
    HANDLE pinned{};
    const std::atomic_bool* cancelled{};
};
using ElevationLauncher = std::function<InstallResult(const ElevationRequest&)>;

// The started install's end: installed for exit code 0; failed for any other
// code, an unreadable code, or no end within `limit`.
inline constexpr std::chrono::minutes install_wait_limit{3};
InstallResult wait_for_install(HANDLE process, const std::atomic_bool& cancelled,
                               std::chrono::milliseconds limit = install_wait_limit);

// ShellExecuteExW(runas) of request.program with request.parameters: one
// administrator prompt, then wait_for_install. An elevated process still
// running at the limit keeps a duplicate of `pinned` (and its own handle)
// on a detached waiter until it ends.
InstallResult shell_execute_elevated(const ElevationRequest& request);

// <install_root>\runtime\rwn-desktop-agent.exe `parameters`, elevated through
// `launch` exactly once, and only when it is unlinked, pinned (share-read
// only) and its SHA-256 equals installed_runtime_hash(data_root, ...).
// Otherwise unavailable, and `launch` is never called.
InstallResult run_verified_agent(const std::filesystem::path& install_root, const std::filesystem::path& data_root,
                                 std::wstring_view parameters, HWND owner, const std::atomic_bool& cancelled,
                                 const ElevationLauncher& launch = shell_execute_elevated);

// ---- the running app -----------------------------------------------------------

// The registered message an update posts to the app's window: quit, as
// 結束 LanPilot does.
[[nodiscard]] UINT app_quit_message();
enum class AppQuit { none, quit, still_running };
// Asks every top-level `window_class` window whose process runs `image`
// to quit, and waits up to `limit` for the windows to go and their processes
// to end (a window of this process, as in the probe, has no process to wait
// for). none: no such window was found.
AppQuit request_app_quit(std::wstring_view window_class, const std::filesystem::path& image,
                         std::chrono::milliseconds limit);

// ProductInstall's runtime lease (<data>\maintenance\runtime-in-use.lock,
// shared read/write): while it is open an update or uninstall refuses to
// replace the runtime. nullptr when the maintenance folder is missing or
// linked.
[[nodiscard]] HANDLE open_runtime_lease(const std::filesystem::path& data_root);

}  // namespace rwn::app
