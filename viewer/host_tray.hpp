#pragma once

// `rwn-viewer.exe --tray`: the signed-in user's side of the consent pipe.
// Runs only as an interactive user (never as SYSTEM or a service account,
// never in session 0), once per session (Local\LanPilot.Tray), registers
// HKCU\Software\Microsoft\Windows\CurrentVersion\Run\LanPilot =
// "<this executable>" --tray, and connects to
// \\.\pipe\LanPilot.Consent.<own session id>. It shows prompts only for a
// pipe served by rwn-desktop-agent.exe from its own directory running as
// SYSTEM. Returns 0 when another tray already runs in this session.
int run_host_tray();

// Window classes of the consent prompt and the "being controlled" bar.
inline constexpr wchar_t host_tray_prompt_class[] = L"LanPilot.ConsentPrompt.v1";
inline constexpr wchar_t host_tray_bar_class[] = L"LanPilot.ControlledBar.v1";
// A press on the prompt counts only if it starts at least this long after
// the prompt appeared (stray-click guard).
inline constexpr unsigned long host_tray_prompt_arm_ms = 750;

#if defined(LANPILOT_TEST_FIXTURES)
// Fixture builds only (the secure pipe probe). Never compiled into
// rwn-viewer.exe: a tray that accepts another pipe server, mutex and
// countdown, and never writes the Run key.
#include "rwn/platform/windows/secure_pipe.hpp"

#include <chrono>
#include <string>

struct HostTrayFixture {
    std::wstring pipe_name;
    std::wstring mutex_name;
    rwn::platform::windows::PipeServerExpectation server;
    std::chrono::seconds countdown{30};
    std::chrono::seconds pairing_countdown{120};
};
int run_host_tray_fixture(const HostTrayFixture& fixture);

enum class HostTrayTarget { accept, decline, always_accept, disconnect };
// Client-area centre of `target` in a prompt or bar window, for the probe's
// synthetic clicks.
POINT host_tray_fixture_point(HWND window, HostTrayTarget target);
#endif
