#pragma once
// The "這台電腦" tab of the LanPilot window: 允許遠端控制 (the LanPilotHost
// service's hosting switch, or its elevated install), this computer's name,
// device code and addresses, 信任的裝置 with 一律接受 / 鍵鼠 / 聲音 and ⋯
// (rename, remove), and the global 分享系統聲音.
//
// Trust boundary (G4): every read and change goes through the management
// pipe (HostAdminClient); the tab never touches trusted-devices.json or
// %ProgramData%. It shows only what a fresh `list` returned after each
// change, never what it asked for (R4.3). No key, fingerprint, full device
// id or private path is shown or logged: the device code is 8 hex digits.
#include "app_window.hpp"
#include "host_admin_client.hpp"
#include "local_addresses.hpp"

#include <windows.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace rwn::app {

// ---- pure layout (pixels at `scale`, content coordinates) -------------------

inline constexpr std::size_t maximum_shown_addresses = 4;
inline constexpr int host_message_lines = 4;
inline constexpr int host_notice_lines = 2;
inline constexpr int host_panel_message_lines = 3;

// What the tab shows decides its rectangles.
struct HostTabShape {
    bool retry{};      // missing, stopped, unreadable
    bool notice{};     // a change or install result to report
    bool code{};       // the service gave its device code
    std::size_t addresses{};  // shown address lines (0 = "no address")
    std::size_t devices{};    // trusted device blocks (0 = the empty card)
    bool audio{};      // the 分享系統聲音 card (the service answers)
    // Final fix wave M1: the lines the explanation and the notice take
    // (measured, rwn::ui::wrapped_lines); the defaults are the most they take.
    int message_lines{host_message_lines};
    int notice_lines{host_notice_lines};
};

// One trusted device: its name and ⋯ on the first line, then 一律接受,
// 鍵鼠 and 聲音, each a label with its switch on the right.
// 一律接受, 鍵鼠, 聲音, 剪貼簿.
inline constexpr std::size_t host_device_switches = 4;

struct HostDeviceLayout {
    RECT block{}, name{}, more{};
    std::array<RECT, host_device_switches> label{}, toggle{};
};

struct HostTabLayout {
    RECT hosting_title{}, hosting_toggle{};
    RECT status_card{}, status_dot{}, status_label{}, message{}, notice{}, retry{};
    RECT name_label{}, name_value{}, code_label{}, code_value{}, addresses_label{};
    std::vector<RECT> addresses;
    RECT trusted_heading{}, trusted_card{};
    std::vector<HostDeviceLayout> devices;
    RECT audio_card{}, audio_title{}, audio_detail{}, audio_toggle{};
    int height{};
};
HostTabLayout layout_host_tab(const HostTabShape& shape, rwn::ui::Scale scale, int width);

// The ⋯ panel of one device (in place of the list): rename, or remove after
// a confirmation. Every mode uses the same rectangles.
struct HostPanelLayout {
    RECT card{}, heading{}, message{}, label{}, edit{}, save{}, close{}, remove{};
    int height{};
};
// M1: the message box holds `message_lines` lines (at least 1).
HostPanelLayout layout_host_panel(rwn::ui::Scale scale, int width, int message_lines = host_panel_message_lines);
// The width the status card's and the panel's text wraps at.
int host_text_width(rwn::ui::Scale scale, int width);

// ---- the elevated install (R4.4, Task 6 ruling 1) ------------------------------

// <install>\runtime\rwn-desktop-agent.exe beside this executable when it
// runs as <install>\runtime\rwn-viewer.exe of an installed (per-user)
// LanPilot (installed_runtime.hpp: install_root_of, no link on the way);
// nullopt otherwise (a development build). Never any other program.
std::optional<std::filesystem::path> installed_agent();
// run_verified_agent(<install>, data root, "--install-service"): the
// installed agent, pinned and hash-verified against the runtime inventory of
// `data_root` (empty: %LOCALAPPDATA%\LanPilot), elevated once; unavailable
// (nothing elevated) for a development build or an unverified agent.
InstallResult launch_service_install(HWND owner, const std::atomic_bool& cancelled,
                                     const std::wstring& data_root = {});

// GetComputerNameExW(ComputerNameDnsHostname).
std::wstring this_computer_name();

// ---- the tab ------------------------------------------------------------------

class HostTab {
public:
    struct Options {
        HWND viewport{};  // parent of every control of the tab
        bool probe{};     // no timer; without a transport nothing real is asked
        // Default system_host_admin_transport() (a probe: a service that is
        // missing, without touching the SCM or the pipe).
        std::optional<HostAdminTransport> transport;
        ServiceInstaller install;  // default launch_service_install (a probe: unavailable)
        std::wstring data_root;    // the app's settings root (empty: the default) for the install check
        std::function<std::vector<LocalAddress>()> addresses;  // default local_ipv4_addresses
        std::function<std::wstring()> computer_name;           // default this_computer_name
        std::function<bool()> active;   // the tab shows (the timer re-reads only then)
        std::function<void()> changed;  // content changed: re-layout, redraw
    };
    // The four states (R4.1), before the first answer and an unusable answer.
    // refused: the service answers, but only to the console's signed-in user.
    enum class View { checking, missing, stopped, unreadable, refused, off, on };
    enum class Panel { closed, edit, confirm };
    // A device's switches, in their visual order.
    enum class Field { always_accept = 0, allow_input = 1, allow_audio = 2, allow_clipboard = 3 };

    explicit HostTab(Options options);
    ~HostTab();
    HostTab(const HostTab&) = delete;
    HostTab& operator=(const HostTab&) = delete;

    // Reads the state again (a list() on the worker; at most one queued).
    void refresh();
    [[nodiscard]] bool busy() const;  // a request is queued or running
    // Final fix wave M7: an elevated install started here is in flight (the
    // app's quit waits for it).
    [[nodiscard]] bool installing() const;
    [[nodiscard]] View view() const;
    [[nodiscard]] const std::optional<HostState>& state() const;

    int layout(rwn::ui::Scale scale, int width, int scroll, bool visible);
    void paint(HDC dc, rwn::ui::Scale scale, const rwn::ui::Theme& theme, int width, int scroll) const;
    bool draw_item(const DRAWITEMSTRUCT& item, rwn::ui::Scale scale, const rwn::ui::Theme& theme) const;
    bool handle(UINT message, WPARAM wparam, LPARAM lparam, LRESULT* result);
    [[nodiscard]] std::optional<RECT> content_rect_of(HWND child) const;

    // Actions (the controls call these; probes too). Each change is one
    // management command followed by a fresh list().
    void toggle_hosting();  // missing, stopped: the elevated install (repair); on/off: hosting 0|1
    void retry();
    void toggle_audio();
    void toggle_device(std::size_t device, Field field);
    void open_device(std::size_t device);  // ⋯
    void save_name();
    void ask_remove();      // 移除這台裝置: the confirmation, nothing sent
    void confirm_remove();  // 移除: remove <id>
    void close_panel();

    [[nodiscard]] Panel panel() const;
    [[nodiscard]] std::wstring status_message() const;  // the explanation under the status
    [[nodiscard]] std::wstring notice() const;          // a change or install result ("" none)
    [[nodiscard]] std::wstring panel_message() const;
    [[nodiscard]] HWND control(int id) const;
    [[nodiscard]] std::size_t device_count() const;
    // ⋯, 一律接受, 鍵鼠, 聲音, 剪貼簿 of a shown device.
    [[nodiscard]] std::array<HWND, 1 + host_device_switches> device_controls(std::size_t device) const;
    // Every control of the tab (for probes: names, texts, order).
    [[nodiscard]] std::vector<HWND> controls() const;

    // Control ids (children of the viewport).
    static constexpr int hosting_id = 1000, retry_id = 1001, message_id = 1002, notice_id = 1003,
                         name_id = 1004, code_id = 1005, address_first_id = 1006 /* ..1009 */,
                         audio_id = 1010, panel_heading_id = 1011, panel_message_id = 1012,
                         panel_label_id = 1013, edit_id = 1014, save_id = 1015, close_id = 1016,
                         remove_id = 1017, cancel_id = 1018, confirm_id = 1019,
                         // Final fix wave M6: 請更新主機服務 in the 分享系統聲音 card.
                         audio_update_id = 1020;
    // A device's controls: device_first_id + device_stride * index + (0 ⋯, then the switches).
    static constexpr int device_first_id = 1100;
    static constexpr int device_stride = 1 + static_cast<int>(host_device_switches);
    // The worker's answers are waiting (posted to the viewport).
    static constexpr UINT result_message = WM_APP + 81;
    static constexpr UINT_PTR timer_id = 81;

private:
    struct State;
    std::unique_ptr<State> state_;
};

}  // namespace rwn::app
