#pragma once
// The "連到其他電腦" tab of the LanPilot window: 我的裝置 (paired Windows
// hosts and the Mac), 附近的裝置 (DNS-SD), "＋ 用位址新增（LAN 或 VPN）",
// the in-window pairing panel and the connect actions.
//
// Trust boundary (G4): this tab never creates or changes trust. Pairing runs
// the existing enrollment (run_pairing_enrollment, target unattended_host);
// only the local 相符，配對 click approves it. A connect starts the existing
// programs with fixed arguments: rwn-viewer.exe --connect-host <pairing-id>
// interactive for a Windows host, LanPilot.exe --connection tls for the Mac.
// No key, fingerprint or private path is shown or logged.
#include "app_window.hpp"
#include "device_list_model.hpp"
#include "pairing_client.hpp"
#include "rwn/core/pairing_consent.hpp"

#include <windows.h>

#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace rwn::app {

// ---- pure layout (pixels at `scale`, content coordinates) -------------------

// The connect tab in a content area `width` pixels wide: each section's
// heading and card (rows are relative to their card's top-left), then the
// "＋ 用位址新增" button; `height` is the whole content height.
struct ConnectLayout {
    RECT my_heading{}, my_card{};
    LayoutResult mine;
    RECT nearby_heading{}, nearby_card{};
    LayoutResult nearby;
    RECT add{};
    int height{};
};
ConnectLayout layout_connect_tab(const std::vector<DeviceRow>& mine, const std::vector<DeviceRow>& nearby,
                                 rwn::ui::Scale scale, int width);

// Scrolling: the offset clamped to [0, content - viewport], and the offset
// that brings `target` (content coordinates) fully into view with `margin`.
int clamp_scroll(int offset, int content_height, int viewport_height);
int scroll_into_view(int offset, RECT target, int viewport_height, int margin);

// The pairing panel (a card in the same content area). Every mode uses the
// same rectangles; a mode shows only its own parts.
struct PairingPanelLayout {
    RECT card{}, heading{}, message{}, label{}, edit{}, code[2]{}, countdown{}, cancel{}, primary{};
    int height{};
};
// Final fix wave M1: the message box holds `message_lines` lines (the
// message's own wrapped line count, rwn::ui::wrapped_lines(); 0 without a
// message), and the panel holds only the parts its mode shows: `band` the
// address field or the comparison, `countdown` the comparison's countdown.
PairingPanelLayout layout_pairing_panel(rwn::ui::Scale scale, int width, int message_lines = 1, bool band = true,
                                        bool countdown = true);

// The fonts the panel draws with.
HFONT pairing_message_font(rwn::ui::Scale scale);
HFONT pairing_code_font(rwn::ui::Scale scale);  // monospace; cached until release_connect_fonts()
void release_connect_fonts();

// The 16 comparison groups of the enrollment transcript, 8 per line: the
// consent-wire text the other computer shows (format_pairing_comparison).
std::array<std::wstring, 2> comparison_lines(const rwn::core::PairingConsent::Binding& binding);

// Whole seconds left of the 120 s comparison window (0 once over).
int pairing_seconds_left(std::chrono::steady_clock::time_point shown_at, std::chrono::steady_clock::time_point now);
inline constexpr std::chrono::seconds pairing_window{120};

// ---- the rows the tab shows -------------------------------------------------

struct ConnectRows {
    std::vector<DeviceRow> mine, nearby;
    std::vector<std::size_t> mine_entry, nearby_entry;  // index into the entries
};
// Paired devices under 我的裝置 (error when their last connect failed),
// everything else under 附近的裝置 with 配對. Names from discovery are list
// hints only.
ConnectRows connect_rows(const std::vector<DeviceEntry>& entries, const std::set<std::string>& failed);

// Final fix wave I3: a row's ⋯ menu, in order. The Mac: 診斷 (M9, it opens the
// form without connecting). A paired Windows device: 重新配對, 移除.
enum class RowCommand { diagnostics = 1, repair = 2, remove = 3 };
std::vector<RowCommand> row_menu_items(DeviceEntry::Kind kind);
rwn::ui::Str row_command_label(RowCommand command);

// ---- programs the tab starts --------------------------------------------------

// <install>\LanPilot.exe when this executable runs as
// <install>\runtime\rwn-viewer.exe (no link on the way); nullopt otherwise.
std::optional<std::filesystem::path> installed_launcher();
// `"<launcher>" --connection tls [--data-root "<root>"]`: today's Mac connect
// (Start-LanPilotTls.ps1 through the bootstrap), unchanged. Final fix wave M9:
// `diagnostics` adds --diagnostics, which opens the same WinForms window
// with its Diagnostics without connecting.
std::wstring mac_command(const std::filesystem::path& launcher, const std::wstring& data_root, bool diagnostics);
// `"<self>" --connect-host <pairing-id> interactive`.
std::wstring windows_connect_command(const std::filesystem::path& self, const std::string& pairing_id);
// <data root>\connections\default.json exists (data root empty = default).
bool mac_profile_present(const std::wstring& data_root);
// GetAddrInfoW, AF_INET only.
std::vector<Ipv4> resolve_ipv4(std::wstring_view name);

// ---- the tab ------------------------------------------------------------------

class ConnectTab {
public:
    struct Options {
        HWND viewport{};          // parent of every control of the tab
        bool probe{};             // no discovery or menus; hosts.json only through `hosts`
        std::wstring data_root;   // empty = %LOCALAPPDATA%\LanPilot
        std::optional<std::filesystem::path> launcher;  // default: installed_launcher()
        PairingEngine engine;     // default: run_pairing_enrollment(unattended_host)
        NameResolver resolver;    // default: resolve_ipv4
        // The paired records (default: hosts.json, read under
        // hosts_file_mutex(); a probe without it reads nothing).
        std::function<std::vector<rwn::viewer::PairedHost>()> hosts;
        // Final fix wave I3: 移除 (and a re-pair's replacement of the old
        // record): default rwn::viewer::forget_paired_host; a probe without it
        // removes nothing.
        std::function<rwn::viewer::ForgetHostResult(const std::string& pairing_id)> forget_host;
        // Whether the window shows (default: IsWindowVisible(viewport)); the
        // timer refreshes the lists only then.
        std::function<bool()> visible;
        // This computer (its addresses and, when the 這台電腦 tab knows it, its
        // device code), so its own host service is never listed or offered.
        // Default: cached_this_computer_ipv4() only (nothing in a probe).
        std::function<LocalIdentity()> local_identity;
        std::function<void()> changed;  // content changed: re-layout, redraw
    };
    // remove: 移除's confirmation (final fix wave I3).
    enum class Panel { closed, address, connecting, compare, waiting, failed, remove };

    explicit ConnectTab(Options options);
    ~ConnectTab();
    ConnectTab(const ConnectTab&) = delete;
    ConnectTab& operator=(const ConnectTab&) = delete;

    // Probes set the entries; the app reloads them on refresh().
    void set_entries(std::vector<DeviceEntry> entries);
    void refresh();  // hosts.json + Mac profile + discovery (not in a probe)
    [[nodiscard]] const std::vector<DeviceEntry>& entries() const;
    [[nodiscard]] const ConnectRows& rows() const;

    // Layout at `scroll`; the content height.
    int layout(rwn::ui::Scale scale, int width, int scroll, bool visible);
    void paint(HDC dc, rwn::ui::Scale scale, const rwn::ui::Theme& theme, int width, int scroll) const;
    bool draw_item(const DRAWITEMSTRUCT& item, rwn::ui::Scale scale, const rwn::ui::Theme& theme) const;
    // A message for the viewport (WM_COMMAND from its children, the worker's
    // posts, the timer); true when handled.
    bool handle(UINT message, WPARAM wparam, LPARAM lparam, LRESULT* result);
    // The content rectangle of a child (for scroll-into-view), if it is one.
    [[nodiscard]] std::optional<RECT> content_rect_of(HWND child) const;

    // Panel and actions (the controls call these; probes too).
    void open_address_entry();
    void submit_address();
    void approve();         // 相符，配對: the only local_decision(true)
    void cancel_pairing();  // 取消: local_decision(false)
    void close_panel();
    void tick(std::chrono::steady_clock::time_point now);  // countdown; timeout = local_decision(false)
    void activate_row(std::size_t row);   // 連線 / 配對 of the visible row (mine, then nearby)
    void show_more(std::size_t row);      // ⋯ of the row
    // Final fix wave I3: a ⋯ menu choice (the menu calls it; probes too).
    void row_command(std::size_t row, RowCommand command);
    void confirm_remove();  // 移除 in the confirmation: the record and its pairing go
    void run_diagnostics();
    void poll_processes();

    [[nodiscard]] Panel panel() const;
    [[nodiscard]] std::wstring panel_message() const;
    [[nodiscard]] std::vector<std::wstring> panel_texts() const;  // the shown panel controls' text
    [[nodiscard]] HWND control(int id) const;
    [[nodiscard]] std::shared_ptr<rwn::core::PairingConsent> pairing_model() const;
    [[nodiscard]] bool failed(const std::string& key) const;
    [[nodiscard]] bool busy() const;  // a started program still runs
    // The command line of the last program the tab started (or, in a probe,
    // would have started for a Windows connect); never logged.
    [[nodiscard]] const std::wstring& last_command() const;
    [[nodiscard]] std::vector<HWND> row_buttons() const;
    [[nodiscard]] std::vector<HWND> more_buttons() const;
    [[nodiscard]] HWND add_button() const;

    // Control ids (children of the viewport).
    static constexpr int add_id = 300;
    static constexpr int label_id = 310, edit_id = 311, cancel_id = 312, pair_id = 313, match_id = 314,
                         close_id = 315, remove_id = 321;
    // The panel's text, as named (owner-drawn) STATIC children: what it draws
    // is what assistive technology reads.
    static constexpr int heading_id = 316, message_id = 317, code_first_id = 318 /* and 319 */, countdown_id = 320;
    static constexpr int row_first_id = 200, more_first_id = 400;
    // Messages the worker posts to the viewport.
    static constexpr UINT comparison_message = WM_APP + 71, done_message = WM_APP + 72,
                          refused_message = WM_APP + 73;
    // The address field's Enter (lParam: the field): submits the address.
    static constexpr UINT submit_message = WM_APP + 74;
    static constexpr UINT_PTR timer_id = 71;

private:
    struct State;
    std::unique_ptr<State> state_;
};

}  // namespace rwn::app
