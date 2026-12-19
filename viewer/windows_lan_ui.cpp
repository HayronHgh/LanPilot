#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include "pairing_client.hpp"
#include "../desktop-agent/windows_lan_host.hpp"

#include <cstdio>
#include <optional>
#include <system_error>

namespace {

enum ControlId { pair_host = 101, pair_client, start_host, stop_host, connect, system_audio };
constexpr auto host_ready = WM_APP + 110;
constexpr auto host_done = WM_APP + 111;

struct LocalAddress {
    std::wstring ip;
    std::wstring interface_name;
};

std::vector<LocalAddress> local_lan_addresses() {
    PMIB_UNICASTIPADDRESS_TABLE raw{};
    const auto result = GetUnicastIpAddressTable(AF_INET, &raw);
    if (result == ERROR_NOT_FOUND) return {};
    if (result != NO_ERROR) throw std::system_error(static_cast<int>(result), std::system_category());
    const std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> table(raw, FreeMibTable);
    std::vector<LocalAddress> addresses;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto& entry = table->Table[i];
        if (entry.DadState != IpDadStatePreferred) continue;
        std::array<std::byte,4> ip{};
        std::memcpy(ip.data(), &entry.Address.Ipv4.sin_addr, ip.size());
        if (ip[0] == std::byte{127} || !rwn::core::enrollment::is_enrollment_ipv4(ip)) continue;
        MIB_IF_ROW2 interface_row{};
        interface_row.InterfaceLuid = entry.InterfaceLuid;
        const auto status = GetIfEntry2(&interface_row);
        if (status == ERROR_FILE_NOT_FOUND || status == ERROR_NOT_FOUND) continue;
        if (status != NO_ERROR) throw std::system_error(static_cast<int>(status), std::system_category());
        if (interface_row.OperStatus != IfOperStatusUp) continue;
        std::wstring text;
        for (const auto byte : ip) {
            if (!text.empty()) text += L'.';
            text += std::to_wstring(std::to_integer<unsigned>(byte));
        }
        if (std::ranges::find(addresses, text, &LocalAddress::ip) == addresses.end())
            addresses.push_back({std::move(text), interface_row.Alias});
    }
    return addresses;
}

struct State {
    HWND window{}, local_address{}, remote_address{}, control{}, status{}, pair_host_button{}, pair_client_button{};
    HWND start_button{}, stop_button{}, connect_button{}, audio{};
    HFONT font{};
    std::thread worker;
    std::optional<rwn::core::CancellationSource> stop;
    std::wstring worker_error;
    std::vector<LocalAddress> local_addresses;
    std::wstring host_address;
    std::wstring viewer_address;
    std::wstring pair_address;
    bool address_lookup_failed{};
    std::optional<PairingTarget> pair_target;
    WindowsLanChoice choice{WindowsLanChoice::closed};
    bool close_pending{};
};

std::wstring widen(std::string_view text) {
    if (text.empty()) return {};
    const auto count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (count <= 0) return L"Could not start sharing.";
    std::wstring result(static_cast<std::size_t>(count), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), result.data(), count);
    return result;
}

bool interactive(const State& state) {
    return SendMessageW(state.control, BM_GETCHECK, 0, 0) == BST_CHECKED;
}

void host_controls(const State& state, const bool sharing) {
    for (auto handle : {state.remote_address, state.control, state.audio,
                        state.pair_client_button, state.start_button, state.connect_button})
        EnableWindow(handle, !sharing);
    EnableWindow(state.local_address, !sharing && !state.local_addresses.empty());
    EnableWindow(state.pair_host_button, !sharing && !state.local_addresses.empty());
    EnableWindow(state.stop_button, sharing);
}

void request_stop(State& state) {
    if (!state.stop) return;
    EnableWindow(state.stop_button, FALSE);
    SetWindowTextW(state.status, L"Stopping screen sharing…");
    state.stop->request_stop();
}

LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    auto* state = reinterpret_cast<State*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        state = static_cast<State*>(reinterpret_cast<CREATESTRUCTW*>(lparam)->lpCreateParams);
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
        state->window = window;
    }
    if (!state) return DefWindowProcW(window, message, wparam, lparam);
    switch (message) {
    case WM_COMMAND:
        switch (LOWORD(wparam)) {
        case pair_host: {
            if (state->stop) return 0;
            const auto selected = SendMessageW(state->local_address, CB_GETCURSEL, 0, 0);
            if (selected < 0 || static_cast<std::size_t>(selected) >= state->local_addresses.size()) {
                SetWindowTextW(state->status, L"Choose the LAN or Tailscale address the Viewer can reach.");
                SetFocus(state->local_address);
                return 0;
            }
            state->host_address = state->local_addresses[static_cast<std::size_t>(selected)].ip;
            state->pair_address = state->host_address;
            state->pair_target = PairingTarget::windows_host;
            DestroyWindow(window);
            return 0;
        }
        case pair_client: {
            if (state->stop) return 0;
            wchar_t text[16]{};
            if (!GetWindowTextW(state->remote_address, text, static_cast<int>(std::size(text)))) {
                SetWindowTextW(state->status, L"Enter the Windows host's LAN or Tailscale IPv4 address.");
                SetFocus(state->remote_address);
                return 0;
            }
            state->pair_address = text;
            state->viewer_address = text;
            state->pair_target = PairingTarget::windows_client;
            DestroyWindow(window);
            return 0;
        }
        case start_host:
            if (state->stop) return 0;
            try {
                state->stop.emplace();
                state->worker_error.clear();
                const bool allow_audio = SendMessageW(state->audio, BM_GETCHECK, 0, 0) == BST_CHECKED;
                state->worker = std::thread([state, allow_input=interactive(*state), allow_audio] {
                    try {
                        rwn::preview::stream_paired_windows_lan(allow_input, allow_audio, state->stop->token(),
                            [state](std::string_view) { PostMessageW(state->window, host_ready, 0, 0); });
                    } catch (const std::exception& error) {
                        state->worker_error = widen(error.what());
                    }
                    PostMessageW(state->window, host_done, 0, 0);
                });
                host_controls(*state, true);
                SetWindowTextW(state->status, L"Starting screen sharing…");
            } catch (const std::exception&) {
                state->stop.reset();
                SetWindowTextW(state->status, L"Could not start screen sharing.");
            }
            return 0;
        case stop_host:
            request_stop(*state);
            return 0;
        case connect:
            if (state->stop) return 0;
            state->choice = interactive(*state) ? WindowsLanChoice::control : WindowsLanChoice::view;
            DestroyWindow(window);
            return 0;
        default:
            break;
        }
        break;
    case host_ready:
        if (state->stop && !state->stop->token().stop_requested())
            SetWindowTextW(state->status, L"Screen sharing is on for the paired Windows computer.");
        return 0;
    case host_done:
        if (state->worker.joinable()) state->worker.join();
        state->stop.reset();
        if (state->close_pending) DestroyWindow(window);
        else {
            host_controls(*state, false);
            SetWindowTextW(state->status, state->worker_error.empty()
                ? L"Screen sharing stopped." : state->worker_error.c_str());
        }
        return 0;
    case WM_CLOSE:
        if (state->stop) {
            state->close_pending = true;
            request_stop(*state);
        } else DestroyWindow(window);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

void open_panel(State& state, const bool check_only) {
    const auto instance = GetModuleHandleW(nullptr);
    constexpr auto class_name = L"LanPilot.WindowsLan";
    WNDCLASSW definition{};
    definition.hInstance = instance;
    definition.lpszClassName = class_name;
    definition.lpfnWndProc = window_proc;
    definition.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    definition.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    if (!RegisterClassW(&definition) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
        throw std::runtime_error("Could not register the Windows LAN window");
    constexpr DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT bounds{0, 0, 620, 330};
    AdjustWindowRectEx(&bounds, style, FALSE, WS_EX_DLGMODALFRAME);
    if (!CreateWindowExW(WS_EX_DLGMODALFRAME, class_name, L"LanPilot - Windows LAN",
            style, CW_USEDEFAULT, CW_USEDEFAULT, bounds.right - bounds.left, bounds.bottom - bounds.top,
            nullptr, nullptr, instance, &state))
        throw std::runtime_error("Could not open the Windows LAN window");
    state.font = CreateFontW(-17, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    const auto control = [&](const wchar_t* type, const wchar_t* text, const DWORD flags,
                             int x, int y, int width, int height, ControlId id = {}) {
        auto handle = CreateWindowW(type, text, WS_CHILD | WS_VISIBLE | flags, x, y, width, height,
            state.window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance, nullptr);
        if (handle) SendMessageW(handle, WM_SETFONT, reinterpret_cast<WPARAM>(state.font), TRUE);
        return handle;
    };
    control(L"STATIC", L"This computer's LAN / Tailscale IP", 0, 24, 22, 276, 24);
    control(L"STATIC", L"Host address (for the Viewer)", 0, 318, 22, 276, 24);
    state.local_address = control(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 24, 49, 276, 180);
    state.remote_address = control(L"EDIT", state.viewer_address.c_str(), WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, 318, 49, 276, 26);
    SendMessageW(state.remote_address, EM_SETLIMITTEXT, 15, 0);
    for (const auto& address : state.local_addresses) {
        const auto label = address.ip + L"  (" + address.interface_name + L")";
        if (SendMessageW(state.local_address, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str())) < 0)
            throw std::runtime_error("Could not show the local address list");
    }
    const auto remembered = std::ranges::find(state.local_addresses, state.host_address, &LocalAddress::ip);
    if (remembered != state.local_addresses.end() || state.local_addresses.size() == 1)
        SendMessageW(state.local_address, CB_SETCURSEL,
            static_cast<WPARAM>(remembered == state.local_addresses.end() ? 0 : remembered - state.local_addresses.begin()), 0);
    state.pair_host_button = control(L"BUTTON", L"Pair this computer as host", WS_TABSTOP, 24, 86, 276, 34, pair_host);
    state.pair_client_button = control(L"BUTTON", L"Pair with a Windows host", WS_TABSTOP, 318, 86, 276, 34, pair_client);
    state.control = control(L"BUTTON", L"Enable keyboard and mouse control", BS_AUTOCHECKBOX | WS_TABSTOP, 24, 137, 570, 24);
    state.audio = control(L"BUTTON", L"Share this computer's system audio", BS_AUTOCHECKBOX | WS_TABSTOP, 24, 167, 570, 24, system_audio);
    state.start_button = control(L"BUTTON", L"Start sharing", WS_TABSTOP, 24, 207, 175, 34, start_host);
    state.stop_button = control(L"BUTTON", L"Stop sharing", WS_TABSTOP, 220, 207, 175, 34, stop_host);
    state.connect_button = control(L"BUTTON", L"Connect to saved Windows host", BS_MULTILINE | WS_TABSTOP, 416, 207, 178, 54, connect);
    const auto guidance = state.address_lookup_failed ? L"Could not read this computer's LAN addresses. Reopen this panel to try again." :
        state.local_addresses.empty() ? L"Connect to your LAN or Tailscale to find an address for sharing." :
        L"Give the Viewer the selected address for first-time pairing.";
    state.status = control(L"STATIC", guidance, 0, 24, 277, 570, 42);
    host_controls(state, false);
    if (!check_only) {
        ShowWindow(state.window, SW_SHOW);
        MSG message{};
        while (GetMessageW(&message, nullptr, 0, 0) > 0) {
            if (!IsDialogMessageW(state.window, &message)) {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }
    if (state.worker.joinable()) {
        state.stop->request_stop();
        state.worker.join();
    }
    if (!check_only && IsWindow(state.window)) DestroyWindow(state.window);
    if (!check_only && state.font) DeleteObject(state.font);
}

} // namespace

WindowsLanChoice run_windows_lan_ui() {
    std::wstring host_address, viewer_address;
    for (;;) {
        State state;
        state.host_address = host_address;
        state.viewer_address = viewer_address;
        try { state.local_addresses = local_lan_addresses(); }
        catch (const std::system_error&) { state.address_lookup_failed = true; }
        open_panel(state, false);
        if (!state.pair_target) return state.choice;
        host_address = std::move(state.host_address);
        viewer_address = std::move(state.viewer_address);
        static_cast<void>(run_pairing_client_ui(state.pair_address, false, *state.pair_target));
    }
}

int check_windows_lan_layout(bool probe_local_adapters) {
    if (probe_local_adapters) {
        const auto addresses = local_lan_addresses();
        std::printf("windows_lan_adapter_lookup=PASS private_ipv4_count=%zu network=0\n", addresses.size());
    }
    State state;
    state.local_addresses = {{L"192.168.1.2", L"Wi-Fi"}, {L"100.96.8.10", L"Tailscale"}};
    state.viewer_address = L"192.168.1.5";
    open_panel(state, true);
    RECT client{};
    GetClientRect(state.window, &client);
    bool okay = !IsWindowVisible(state.window) && !interactive(state) &&
        SendMessageW(state.audio, BM_GETCHECK, 0, 0) == BST_UNCHECKED &&
        IsWindowEnabled(state.start_button) && !IsWindowEnabled(state.stop_button);
    for (auto handle : {state.local_address, state.remote_address, state.control, state.audio, state.status, state.pair_host_button,
                        state.pair_client_button, state.start_button, state.stop_button, state.connect_button}) {
        RECT child{};
        okay &= GetWindowRect(handle, &child) != FALSE;
        MapWindowPoints(nullptr, state.window, reinterpret_cast<POINT*>(&child), 2);
        okay &= child.left >= 0 && child.top >= 0 && child.right <= client.right && child.bottom <= client.bottom;
    }
    host_controls(state, true);
    okay &= !IsWindowEnabled(state.start_button) && !IsWindowEnabled(state.connect_button) &&
        IsWindowEnabled(state.stop_button) && !IsWindowEnabled(state.control) && !IsWindowEnabled(state.audio) &&
        !IsWindowEnabled(state.local_address);
    host_controls(state, false);
    SendMessageW(state.window, WM_COMMAND, pair_host, 0);
    okay &= IsWindow(state.window) && !state.pair_target &&
        SendMessageW(state.local_address, CB_GETCURSEL, 0, 0) == CB_ERR;
    SendMessageW(state.local_address, CB_SETCURSEL, 1, 0);
    SendMessageW(state.window, WM_COMMAND, pair_host, 0);
    okay &= !IsWindow(state.window) && state.pair_target == PairingTarget::windows_host &&
        state.pair_address == L"100.96.8.10" && state.viewer_address == L"192.168.1.5";
    if (IsWindow(state.window)) DestroyWindow(state.window);
    if (state.font) DeleteObject(state.font);
    State viewer;
    viewer.local_addresses = {{L"192.168.1.2", L"Wi-Fi"}};
    viewer.viewer_address = L"10.0.0.3";
    open_panel(viewer, true);
    okay &= SendMessageW(viewer.local_address, CB_GETCURSEL, 0, 0) == 0;
    SendMessageW(viewer.window, WM_COMMAND, pair_client, 0);
    okay &= !IsWindow(viewer.window) && viewer.pair_target == PairingTarget::windows_client &&
        viewer.pair_address == L"10.0.0.3";
    if (IsWindow(viewer.window)) DestroyWindow(viewer.window);
    if (viewer.font) DeleteObject(viewer.font);
    std::printf("windows_lan_layout=%s window_shown=0 network=0 control_default_off=1 audio_default_off=1\n", okay ? "PASS" : "FAIL");
    return okay ? 0 : 1;
}
