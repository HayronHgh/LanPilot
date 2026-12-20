// The "連到其他電腦" tab: devices, nearby, add by address, the in-window
// pairing panel and the connect actions. See app_connect_tab.hpp for the
// trust boundary. Every visible string comes from viewer/ui/strings.hpp.
#include "app_connect_tab.hpp"

#include "rwn/host/consent_wire.hpp"
#include "host_reachability.hpp"
#include "rwn/platform/windows/dns_sd_discovery.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <shlobj.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <cwctype>
#include <map>
#include <thread>
#include <utility>

namespace rwn::app {

namespace {

namespace ui = rwn::ui;
using ui::Scale;
using ui::Str;
using Clock = std::chrono::steady_clock;

// Content grid (DIP); content coordinates start below the tabs.
constexpr int margin_dip = 24;
constexpr int section_top_dip = 8;
constexpr int heading_height_dip = 24;
constexpr int heading_gap_dip = 8;
constexpr int section_gap_dip = 24;
constexpr int empty_card_dip = 64;
constexpr int card_padding_dip = 16;
constexpr int add_height_dip = 40;
constexpr int bottom_dip = 24;
constexpr int focus_room_dip = 4;
// The pairing panel.
constexpr int panel_line_dip = 20;
constexpr int label_height_dip = 20;
constexpr int edit_height_dip = 32;
constexpr int code_line_dip = 28;
constexpr int code_font_dip = 18;
constexpr int button_height_dip = 32;
constexpr int cancel_width_dip = 112;
constexpr int primary_width_dip = 160;

[[nodiscard]] RECT shifted(RECT rect, const int x, const int y) {
    OffsetRect(&rect, x, y);
    return rect;
}
[[nodiscard]] RECT grown(RECT rect, const int by) {
    InflateRect(&rect, by, by);
    return rect;
}

void fill(const HDC dc, const RECT& rect, const COLORREF color) {
    SetDCBrushColor(dc, color);
    FillRect(dc, &rect, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
}

// Multi-line text (word wrap) in `rect`, top aligned.
void draw_wrapped(const HDC dc, RECT rect, const std::wstring_view text, const HFONT font, const COLORREF color) {
    const auto old_font = SelectObject(dc, font);
    const auto old_mode = SetBkMode(dc, TRANSPARENT);
    const auto old_color = SetTextColor(dc, color);
    DrawTextW(dc, text.data(), static_cast<int>(text.size()), &rect,
              DT_LEFT | DT_TOP | DT_WORDBREAK | DT_NOPREFIX | DT_END_ELLIPSIS);
    SetTextColor(dc, old_color);
    SetBkMode(dc, old_mode);
    SelectObject(dc, old_font);
}

[[nodiscard]] std::wstring wide_ascii(const std::string_view text) { return {text.begin(), text.end()}; }

[[nodiscard]] std::wstring detail_text(const std::optional<std::string>& address) {
    if (!address) return {};
    const auto wide = wide_ascii(*address);
    if (address->starts_with("100.")) {
        const auto second = std::atoi(address->c_str() + 4);
        if (second >= 64 && second <= 127) return ui::format(Str::detail_tailscale, wide);
    }
    return wide;
}

[[nodiscard]] std::wstring quote(const std::wstring& value) {
    std::wstring result = L"\"";
    std::size_t slashes{};
    for (const auto ch : value) {
        if (ch == L'\\') {
            ++slashes;
            continue;
        }
        result.append(ch == L'"' ? slashes * 2 + 1 : slashes, L'\\');
        slashes = 0;
        result += ch;
    }
    result.append(slashes * 2, L'\\');
    return result + L'"';
}

[[nodiscard]] std::filesystem::path own_executable() {
    std::wstring path(32768, L'\0');
    const auto size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (size == 0 || size >= path.size()) return {};
    path.resize(size);
    return path;
}

// Starts `command` (its program is the quoted first word) in `directory`;
// the process handle, or nullptr.
[[nodiscard]] HANDLE spawn(std::wstring command, const std::filesystem::path& directory) {
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, 0, nullptr,
                        directory.empty() ? nullptr : directory.c_str(), &startup, &process))
        return nullptr;
    // The started program opens its own window in front.
    AllowSetForegroundWindow(process.dwProcessId);
    CloseHandle(process.hThread);
    return process.hProcess;
}

[[nodiscard]] Str refusal_text(const PairAddress::Outcome outcome) {
    switch (outcome) {
    case PairAddress::Outcome::not_found: return Str::pairing_not_found;
    case PairAddress::Outcome::not_admissible: return Str::pairing_refused;
    case PairAddress::Outcome::malformed:
    case PairAddress::Outcome::accepted: break;
    }
    return Str::pairing_malformed;
}

[[nodiscard]] std::wstring window_text(const HWND control) {
    if (!control) return {};
    std::wstring out(static_cast<std::size_t>(GetWindowTextLengthW(control)) + 1U, L'\0');
    out.resize(static_cast<std::size_t>(GetWindowTextW(control, out.data(), static_cast<int>(out.size()))));
    return out;
}

// A row button's accessible name: its action, the device, the status the
// row shows next to it and, when it has one, its address ("連線 Office-PC，
// 離線，192.168.0.15"; M12: the address is not on the row itself).
[[nodiscard]] std::wstring row_control_name(const std::wstring_view action, const DeviceRow& row) {
    const std::wstring separator(ui::text(Str::status_separator));
    auto name = std::wstring(action) + L" " + row.name + separator +
                std::wstring(status_label(row.state, ui::current_language()));
    if (!row.address.empty()) name += separator + row.address;
    return name;
}

// M12: the second line names the kind of device and, for Windows, its route.
[[nodiscard]] std::wstring kind_text(const bool mac, const std::optional<std::string>& address) {
    if (mac) return std::wstring(ui::text(Str::kind_mac));
    // A Tailscale address (100.64.0.0/10) or MagicDNS name (*.ts.net).
    const bool tailscale =
        address && (detail_text(address) != wide_ascii(*address) || address->ends_with(".ts.net"));
    return std::wstring(ui::text(tailscale ? Str::kind_windows_tailscale : Str::kind_windows_lan));
}

// The address field: Enter submits it (the dialog manager asks the field
// first, so Enter never reaches IDOK from here). The original procedure is
// kept in GWLP_USERDATA.
LRESULT CALLBACK address_edit_proc(const HWND edit, const UINT message, const WPARAM wparam, const LPARAM lparam) {
    const auto original = reinterpret_cast<WNDPROC>(GetWindowLongPtrW(edit, GWLP_USERDATA));
    switch (message) {
    case WM_GETDLGCODE:
        if (wparam == VK_RETURN) return CallWindowProcW(original, edit, message, wparam, lparam) | DLGC_WANTMESSAGE;
        break;
    case WM_KEYDOWN:
        if (wparam == VK_RETURN) {
            SendMessageW(GetParent(edit), ConnectTab::submit_message, 0, reinterpret_cast<LPARAM>(edit));
            return 0;
        }
        break;
    case WM_CHAR:
        if (wparam == L'\r') return 0;  // the submit, without the edit's beep
        break;
    case WM_NCDESTROY:
        SetWindowLongPtrW(edit, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(original));
        break;
    default:
        break;
    }
    return CallWindowProcW(original, edit, message, wparam, lparam);
}

}  // namespace

// ---- pure layout ------------------------------------------------------------

ConnectLayout layout_connect_tab(const std::vector<DeviceRow>& mine, const std::vector<DeviceRow>& nearby,
                                 const Scale scale, const int width) {
    ConnectLayout out;
    const int left = scale.px(margin_dip);
    const int right = std::max(left + 1, width - scale.px(margin_dip));
    int y = scale.px(section_top_dip);
    const auto section = [&](RECT& heading, RECT& card, LayoutResult& list, const std::vector<DeviceRow>& rows) {
        heading = {left, y, right, y + scale.px(heading_height_dip)};
        y = heading.bottom + scale.px(heading_gap_dip);
        list = layout_device_list(rows, scale, right - left);
        const int height = rows.empty() ? scale.px(empty_card_dip) : list.height;
        card = {left, y, right, y + height};
        y = card.bottom + scale.px(section_gap_dip);
    };
    section(out.my_heading, out.my_card, out.mine, mine);
    section(out.nearby_heading, out.nearby_card, out.nearby, nearby);
    // The "＋ 用位址新增" button, with room for its focus ring.
    y += scale.px(focus_room_dip) - scale.px(section_gap_dip) + scale.px(card_padding_dip);
    // Final fix wave M3: its edges are the cards' edges (its focus ring in the margin).
    out.add = {left, y, right, y + scale.px(add_height_dip)};
    out.height = out.add.bottom + scale.px(focus_room_dip) + scale.px(bottom_dip);
    return out;
}

int clamp_scroll(const int offset, const int content_height, const int viewport_height) {
    return std::clamp(offset, 0, std::max(0, content_height - viewport_height));
}

int scroll_into_view(const int offset, const RECT target, const int viewport_height, const int margin) {
    if (target.top - margin < offset) return std::max(0, static_cast<int>(target.top) - margin);
    if (target.bottom + margin > offset + viewport_height)
        return std::max(0, static_cast<int>(target.bottom) + margin - viewport_height);
    return offset;
}

PairingPanelLayout layout_pairing_panel(const Scale scale, const int width, const int message_lines, const bool band,
                                        const bool countdown) {
    PairingPanelLayout out;
    const int left = scale.px(margin_dip);
    const int right = std::max(left + 1, width - scale.px(margin_dip));
    const int inner_left = left + scale.px(card_padding_dip);
    const int inner_right = std::max(inner_left + 1, right - scale.px(card_padding_dip));
    const int top = scale.px(section_top_dip);
    int y = top + scale.px(card_padding_dip);
    out.heading = {inner_left, y, inner_right, y + scale.px(heading_height_dip)};
    y = out.heading.bottom + scale.px(heading_gap_dip);
    out.message = {inner_left, y, inner_right, y + scale.px(panel_line_dip * std::max(0, message_lines))};
    if (message_lines > 0) y = out.message.bottom + scale.px(heading_gap_dip);
    // Address entry and the comparison share this band (never shown together).
    out.label = {inner_left, y, inner_right, y + scale.px(label_height_dip)};
    out.edit = {inner_left, out.label.bottom + scale.px(4), inner_right,
                out.label.bottom + scale.px(4 + edit_height_dip)};
    out.code[0] = {inner_left, y, inner_right, y + scale.px(code_line_dip)};
    out.code[1] = {inner_left, out.code[0].bottom, inner_right, out.code[0].bottom + scale.px(code_line_dip)};
    if (band) y = std::max(out.edit.bottom, out.code[1].bottom) + scale.px(heading_gap_dip);
    out.countdown = {inner_left, y, inner_right, y + scale.px(panel_line_dip)};
    if (countdown) y = out.countdown.bottom;
    y += scale.px(card_padding_dip);
    // Buttons: 取消 left, the primary action right (tab order = this order).
    out.cancel = {inner_left, y, inner_left + scale.px(cancel_width_dip), y + scale.px(button_height_dip)};
    out.primary = {inner_right - scale.px(primary_width_dip), y, inner_right, y + scale.px(button_height_dip)};
    out.card = {left, top, right, out.cancel.bottom + scale.px(card_padding_dip)};
    out.height = out.card.bottom + scale.px(bottom_dip);
    return out;
}

namespace {
std::map<UINT, HFONT>& code_fonts() {
    static std::map<UINT, HFONT> fonts;
    return fonts;
}
}  // namespace

HFONT pairing_message_font(const Scale scale) { return ui::font(scale, 14, FW_NORMAL); }

HFONT pairing_code_font(const Scale scale) {
    auto& fonts = code_fonts();
    if (const auto found = fonts.find(scale.dpi); found != fonts.end()) return found->second;
    const HFONT font = CreateFontW(-scale.px(code_font_dip), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                   DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                   FIXED_PITCH | FF_MODERN, L"Consolas");
    fonts.emplace(scale.dpi, font);
    return font;
}

void release_connect_fonts() {
    for (const auto& [dpi, font] : code_fonts())
        if (font) DeleteObject(font);
    code_fonts().clear();
}

std::array<std::wstring, 2> comparison_lines(const rwn::core::PairingConsent::Binding& binding) {
    const auto code = rwn::host::format_pairing_comparison(binding);
    const auto half = rwn::host::pairing_comparison_text_bytes / 2U;
    return {wide_ascii(std::string_view(code).substr(0, half)), wide_ascii(std::string_view(code).substr(half + 1U))};
}

int pairing_seconds_left(const Clock::time_point shown_at, const Clock::time_point now) {
    if (now < shown_at) return static_cast<int>(pairing_window.count());
    const auto left = pairing_window - std::chrono::duration_cast<std::chrono::seconds>(now - shown_at);
    return static_cast<int>(std::max<std::chrono::seconds::rep>(0, left.count()));
}

ConnectRows connect_rows(const std::vector<DeviceEntry>& entries, const std::set<std::string>& failed) {
    ConnectRows out;
    // A name that is missing or was not valid UTF-8 (merge_device_lists left
    // it empty) reads as an unnamed device, never as a blank row.
    const auto shown_name = [](const std::wstring& name) {
        return name.empty() ? std::wstring(ui::text(Str::unnamed_device)) : name;
    };
    for (std::size_t i = 0; i < entries.size(); ++i) {
        const auto& entry = entries[i];
        DeviceRow row;
        if (entry.paired) {
            const bool mac = entry.kind == DeviceEntry::Kind::mac;
            row.name = mac ? std::wstring(ui::text(Str::device_mac)) : shown_name(entry.name);
            row.detail = kind_text(mac, entry.address);
            row.address = entry.address ? wide_ascii(*entry.address) : std::wstring();
            row.state = failed.contains(entry.key) ? DeviceRow::State::error
                        : mac                       ? DeviceRow::State::paired
                        : entry.online              ? DeviceRow::State::online
                                                    : DeviceRow::State::offline;
            row.action = std::wstring(ui::text(Str::connect));
            // Final fix wave I3, M9: every paired row has ⋯ (the Mac: 診斷;
            // Windows: 重新配對, 移除).
            row.more = true;
            out.mine.push_back(std::move(row));
            out.mine_entry.push_back(i);
        } else {
            row.name = shown_name(entry.name);  // a discovered name: a hint in the list only
            row.detail = kind_text(false, entry.address);
            row.address = entry.address ? wide_ascii(*entry.address) : std::wstring();
            row.state = DeviceRow::State::nearby;
            row.action = std::wstring(ui::text(Str::pair));
            out.nearby.push_back(std::move(row));
            out.nearby_entry.push_back(i);
        }
    }
    return out;
}

std::vector<RowCommand> row_menu_items(const DeviceEntry::Kind kind) {
    if (kind == DeviceEntry::Kind::mac) return {RowCommand::diagnostics};
    return {RowCommand::repair, RowCommand::remove};
}

Str row_command_label(const RowCommand command) {
    switch (command) {
    case RowCommand::diagnostics: return Str::diagnostics;
    case RowCommand::repair: return Str::row_repair;
    case RowCommand::remove: return Str::remove_action;
    }
    return Str::diagnostics;
}

// ---- programs ---------------------------------------------------------------------

std::optional<std::filesystem::path> installed_launcher() {
    const auto self = own_executable();
    if (self.empty()) return std::nullopt;
    const auto runtime = self.parent_path();
    const auto install = runtime.parent_path();
    if (_wcsicmp(runtime.filename().c_str(), L"runtime") != 0 || _wcsicmp(install.filename().c_str(), L"LanPilot") != 0)
        return std::nullopt;
    const auto launcher = install / L"LanPilot.exe";
    for (auto path = launcher; !path.empty(); path = path.parent_path()) {
        const auto attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (path == launcher && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0))
            return std::nullopt;
        if (path.parent_path() == path) break;
    }
    return launcher;
}

std::wstring mac_command(const std::filesystem::path& launcher, const std::wstring& data_root, const bool diagnostics) {
    auto command = quote(launcher.wstring()) + L" --connection tls";
    if (!data_root.empty()) command += L" --data-root " + quote(data_root);
    if (diagnostics) command += L" --diagnostics";  // M9: the form only, no connect
    return command;
}

std::wstring windows_connect_command(const std::filesystem::path& self, const std::string& pairing_id) {
    return quote(self.wstring()) + L" --connect-host " + wide_ascii(pairing_id) + L" interactive";
}

bool mac_profile_present(const std::wstring& data_root) {
    const auto root = data_root.empty() ? default_data_root().wstring() : data_root;
    if (root.empty()) return false;
    const auto profile = std::filesystem::path(root) / L"connections" / L"default.json";
    const auto attributes = GetFileAttributesW(profile.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::vector<Ipv4> resolve_ipv4(const std::wstring_view name) {
    std::vector<Ipv4> out;
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return out;
    ADDRINFOW hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    ADDRINFOW* found{};
    const std::wstring query(name);
    if (GetAddrInfoW(query.c_str(), nullptr, &hints, &found) == 0) {
        for (auto* at = found; at && out.size() < 16; at = at->ai_next) {
            if (at->ai_family != AF_INET || !at->ai_addr || at->ai_addrlen < sizeof(sockaddr_in)) continue;
            const auto* address = reinterpret_cast<const sockaddr_in*>(at->ai_addr);
            Ipv4 bytes{};
            std::memcpy(bytes.data(), &address->sin_addr, 4);
            out.push_back(bytes);
        }
        FreeAddrInfoW(found);
    }
    WSACleanup();
    return out;
}

// ---- the tab ----------------------------------------------------------------------

struct ConnectTab::State {
    Options options;
    std::vector<DeviceEntry> entries;
    ConnectRows rows;
    std::set<std::string> failed;
    bool hosts_error{};
    std::vector<HWND> row_buttons, more_buttons;  // more_buttons[i] is nullptr without one
    HWND add{};
    HWND label{}, edit{}, cancel{}, pair{}, match{}, close{}, remove{};
    // The panel's text (owner-drawn STATICs: their window text is what is drawn).
    HWND heading{}, message_text{}, code[2]{}, countdown{};
    // Where the panel was opened from: a row (its key) or, unset, the add button.
    std::optional<std::string> origin;
    Panel panel{Panel::closed};
    std::wstring message;
    bool message_error{};  // a refusal or failure (drawn as an error), not a prompt
    // Final fix wave I3: 重新配對 of this paired Windows device: its record is
    // replaced only after the new pairing succeeds (a new pairing id appears
    // that was not there before); `paired_before` is the ids at the start.
    std::optional<std::string> repair;
    std::set<std::string> paired_before;
    // Follow-up: the re-paired record's host device id ("" while unknown); only
    // a new pairing of that same device replaces the record.
    std::string repair_device;
    // 移除's confirmation: this device (its record and pairing).
    std::optional<std::string> removing;
    std::wstring removing_name;
    // The last verified address of each paired record (its most recent
    // stored one), for 重新配對's address field.
    std::map<std::string, std::string> verified;
    std::shared_ptr<rwn::core::PairingConsent> model;
    Clock::time_point shown_at{};
    int seconds_left{static_cast<int>(pairing_window.count())};
    std::wstring last_command;

    struct Session {
        std::thread worker;
        std::atomic_bool cancelled{false};
        std::atomic_bool finished{false};
        unsigned id{};
    };
    std::unique_ptr<Session> session;
    std::vector<std::unique_ptr<Session>> retiring;
    unsigned next_session{1};

    struct Watch {
        HANDLE process{};
        std::string key;
        bool connect{};  // a connect (its failure marks the row); else diagnostics
    };
    std::vector<Watch> watches;
    std::optional<rwn::platform::windows::DnsSdDiscovery> discovery;
    // Paired hosts discovery did not see (a VPN route): checked off the UI
    // thread, at most once per 15 s each (not in a probe).
    std::unique_ptr<ReachabilityMonitor> reachability;
    int refresh_ticks{};

    // The last layout, for scroll-into-view.
    Scale scale{};
    int scroll{};
    ConnectLayout list;
    PairingPanelLayout panel_layout;

    void changed() const {
        if (options.changed) options.changed();
    }

    [[nodiscard]] HWND button(const int id, const std::wstring& name) const {
        return CreateWindowExW(0, L"BUTTON", name.c_str(), WS_CHILD | WS_TABSTOP | BS_OWNERDRAW | BS_NOTIFY, 0, 0,
                               1, 1, options.viewport, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                               GetModuleHandleW(nullptr), nullptr);
    }

    // Creation order is the tab order: per row its ⋯ then its action (left
    // to right), rows top to bottom, then "＋ 用位址新增".
    void rebuild_buttons() {
        const HWND focused = GetFocus();
        std::optional<std::pair<std::size_t, bool>> focus;  // (row, is_more)
        for (std::size_t i = 0; i < row_buttons.size(); ++i) {
            if (row_buttons[i] == focused) focus = std::pair{i, false};
            if (more_buttons[i] && more_buttons[i] == focused) focus = std::pair{i, true};
        }
        const bool add_focused = add && add == focused;
        std::optional<std::string> focus_key;
        if (focus) focus_key = row_key(focus->first);
        for (const auto handle : row_buttons) DestroyWindow(handle);
        for (const auto handle : more_buttons)
            if (handle) DestroyWindow(handle);
        if (add) DestroyWindow(add);
        row_buttons.clear();
        more_buttons.clear();
        const auto make_row = [&](const DeviceRow& row) {
            const auto index = row_buttons.size();
            more_buttons.push_back(row.more ? button(more_first_id + static_cast<int>(index),
                                                     row_control_name(ui::text(Str::row_more_name), row))
                                            : nullptr);
            row_buttons.push_back(button(row_first_id + static_cast<int>(index), row_control_name(row.action, row)));
        };
        for (const auto& row : rows.mine) make_row(row);
        for (const auto& row : rows.nearby) make_row(row);
        add = button(add_id, std::wstring(ui::text(Str::add_by_address)));
        // Focus stays on the same device's control.
        if (focus_key)
            for (std::size_t i = 0; i < row_buttons.size(); ++i)
                if (row_key(i) == *focus_key) SetFocus(focus->second && more_buttons[i] ? more_buttons[i] : row_buttons[i]);
        if (add_focused) SetFocus(add);
    }

    [[nodiscard]] std::optional<std::size_t> entry_of(const std::size_t row) const {
        if (row < rows.mine_entry.size()) return rows.mine_entry[row];
        const auto nearby = row - rows.mine_entry.size();
        if (nearby < rows.nearby_entry.size()) return rows.nearby_entry[nearby];
        return std::nullopt;
    }
    [[nodiscard]] std::string row_key(const std::size_t row) const {
        const auto entry = entry_of(row);
        return entry ? entries[*entry].key : std::string();
    }
    [[nodiscard]] const DeviceRow& row_at(const std::size_t row) const {
        return row < rows.mine.size() ? rows.mine[row] : rows.nearby[row - rows.mine.size()];
    }

    static void set_text(const HWND control, const std::wstring& text) {
        if (!control || window_text(control) == text) return;
        SetWindowTextW(control, text.c_str());
        InvalidateRect(control, nullptr, FALSE);
    }

    void name_rows() const {
        for (std::size_t i = 0; i < row_buttons.size(); ++i) {
            const auto& row = row_at(i);
            set_text(row_buttons[i], row_control_name(row.action, row));
            if (more_buttons[i]) set_text(more_buttons[i], row_control_name(ui::text(Str::row_more_name), row));
        }
    }

    // The panel's STATICs say what the panel shows (I1).
    void sync_texts() const {
        set_text(heading, panel == Panel::remove ? removing_name : std::wstring(ui::text(Str::pairing_title)));
        set_text(message_text, message);
        const bool comparing = (panel == Panel::compare || panel == Panel::waiting) && model;
        const auto lines = comparing ? comparison_lines(model->binding()) : std::array<std::wstring, 2>{};
        for (std::size_t i = 0; i < lines.size(); ++i) set_text(code[i], lines[i]);
        set_text(countdown, comparing ? ui::format(Str::pairing_countdown, std::to_wstring(seconds_left)) : L"");
    }

    // After a mode change: the address field, 取消 (never 相符，配對), 關閉,
    // or, once closed, the control the panel was opened from.
    void focus_mode() const {
        HWND target{};
        switch (panel) {
        case Panel::address: target = edit; break;
        case Panel::connecting:
        case Panel::compare:
        case Panel::waiting:
        case Panel::remove: target = cancel; break;  // I3: never 移除 by default
        case Panel::failed: target = close; break;
        case Panel::closed:
            target = add;
            if (origin)
                for (std::size_t i = 0; i < row_buttons.size(); ++i)
                    if (row_key(i) == *origin) target = row_buttons[i];
            break;
        }
        if (target && (GetWindowLongPtrW(target, GWL_STYLE) & WS_VISIBLE) != 0) SetFocus(target);
    }

    [[nodiscard]] bool shown() const {
        return options.visible ? options.visible() : IsWindowVisible(options.viewport) != FALSE;
    }

    void restate() {
        auto next = connect_rows(entries, failed);
        const bool same_shape = next.mine.size() == rows.mine.size() && next.nearby.size() == rows.nearby.size() &&
                                next.mine_entry == rows.mine_entry && next.nearby_entry == rows.nearby_entry &&
                                std::ranges::equal(next.mine, rows.mine, [](const DeviceRow& a, const DeviceRow& b) {
                                    return a.name == b.name && a.action == b.action && a.more == b.more;
                                }) &&
                                std::ranges::equal(next.nearby, rows.nearby, [](const DeviceRow& a, const DeviceRow& b) {
                                    return a.name == b.name && a.action == b.action && a.more == b.more;
                                });
        rows = std::move(next);
        if (!same_shape)
            rebuild_buttons();
        else
            name_rows();  // the status (in each name) may have changed
        changed();
    }

    void set_panel(const Panel next, std::wstring text, const std::optional<bool> error = std::nullopt) {
        const bool moved = next != panel;
        panel = next;
        message = std::move(text);
        // Address refusals and failures read as errors unless said otherwise.
        message_error = error.value_or(next == Panel::address || next == Panel::failed);
        // I3: a re-pair or a removal ends with its panel.
        if (next == Panel::closed || next == Panel::failed) repair.reset();
        if (next != Panel::remove) removing.reset();
        sync_texts();
        changed();  // lays out: this mode's controls show
        if (moved) focus_mode();
    }

    void retire_session() {
        if (!session) return;
        session->cancelled = true;
        retiring.push_back(std::move(session));
    }
    void join_finished() {
        std::erase_if(retiring, [](const std::unique_ptr<Session>& old) {
            if (!old->finished) return false;
            if (old->worker.joinable()) old->worker.join();
            return true;
        });
    }

    // One pairing: `address` is checked already; a name is resolved and
    // checked on the worker before anything connects.
    void start_session(const std::optional<Ipv4> address, const std::wstring& name, const std::wstring& shown) {
        retire_session();
        model.reset();
        session = std::make_unique<Session>();
        session->id = next_session++;
        set_panel(Panel::connecting, ui::format(Str::pairing_connecting, shown));
        auto engine = options.engine;
        auto resolver = options.resolver;
        session->worker = std::thread([viewport = options.viewport, id = session->id, engine, resolver, address,
                                       name, session = session.get()] {
            int result = 1;
            try {
                Ipv4 target{};
                if (address) {
                    target = *address;
                } else {
                    const auto chosen = choose_pairing_address(name, resolver);
                    if (chosen.outcome != PairAddress::Outcome::accepted) {
                        // R3.3: refused before anything connects.
                        PostMessageW(viewport, refused_message, id, static_cast<LPARAM>(chosen.outcome));
                        session->finished = true;
                        return;
                    }
                    target = chosen.ipv4;
                }
                PairingEvents events;
                events.progress = [](std::string_view) {};  // the panel shows its own (translated) states
                events.show_comparison = [viewport, id](std::shared_ptr<rwn::core::PairingConsent> consent) {
                    auto* owned = new std::shared_ptr<rwn::core::PairingConsent>(std::move(consent));
                    if (!PostMessageW(viewport, comparison_message, id, reinterpret_cast<LPARAM>(owned))) {
                        (*owned)->cancel(Clock::now());
                        delete owned;
                    }
                };
                result = engine(target, events, session->cancelled);
            } catch (...) {
                result = 1;
            }
            PostMessageW(viewport, done_message, id, static_cast<LPARAM>(result));
            session->finished = true;
        });
    }

    void watch(HANDLE process, std::string key, const bool connect) {
        if (process) watches.push_back({process, std::move(key), connect});
    }
};

ConnectTab::ConnectTab(Options options) : state_(std::make_unique<State>()) {
    auto& s = *state_;
    s.options = std::move(options);
    if (!s.options.engine)
        s.options.engine = [](const Ipv4 address, const PairingEvents& events, const std::atomic_bool& cancelled) {
            return run_pairing_enrollment(address, PairingTarget::unattended_host, events, cancelled);
        };
    if (!s.options.resolver) s.options.resolver = resolve_ipv4;
    if (!s.options.local_identity && !s.options.probe)
        s.options.local_identity = [] {
            LocalIdentity self;
            try {
                self.ipv4 = cached_this_computer_ipv4();
            } catch (const std::exception&) {
                // Unknown: discovery's own entry may show; nothing else changes.
            }
            return self;
        };
    if (!s.options.launcher && !s.options.probe) s.options.launcher = installed_launcher();
    if (!s.options.forget_host && !s.options.probe)
        s.options.forget_host = [](const std::string& id) { return rwn::viewer::forget_paired_host(id); };
    // The panel's controls (hidden until a mode shows them), in visual order.
    const auto instance = GetModuleHandleW(nullptr);
    const auto text_control = [&](const int id) {
        return CreateWindowExW(0, L"STATIC", L"", WS_CHILD | SS_OWNERDRAW, 0, 0, 1, 1, s.options.viewport,
                               reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance, nullptr);
    };
    s.heading = text_control(heading_id);
    s.message_text = text_control(message_id);
    s.label = CreateWindowExW(0, L"STATIC", std::wstring(ui::text(Str::address_label)).c_str(),
                              WS_CHILD | SS_LEFT | SS_NOPREFIX, 0, 0, 1, 1, s.options.viewport,
                              reinterpret_cast<HMENU>(static_cast<INT_PTR>(label_id)), instance, nullptr);
    // The label above names the edit for assistive technology.
    s.edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL, 0, 0, 1, 1,
                             s.options.viewport, reinterpret_cast<HMENU>(static_cast<INT_PTR>(edit_id)), instance,
                             nullptr);
    if (s.edit) SendMessageW(s.edit, EM_LIMITTEXT, 253, 0);
    if (s.edit) {
        SetWindowLongPtrW(s.edit, GWLP_USERDATA, GetWindowLongPtrW(s.edit, GWLP_WNDPROC));
        SetWindowLongPtrW(s.edit, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(&address_edit_proc));
    }
    s.code[0] = text_control(code_first_id);
    s.code[1] = text_control(code_first_id + 1);
    s.countdown = text_control(countdown_id);
    s.cancel = s.button(cancel_id, std::wstring(ui::text(Str::pairing_cancel)));
    s.pair = s.button(pair_id, std::wstring(ui::text(Str::pair)));
    s.match = s.button(match_id, std::wstring(ui::text(Str::pairing_match)));
    s.close = s.button(close_id, std::wstring(ui::text(Str::pairing_close)));
    s.remove = s.button(remove_id, std::wstring(ui::text(Str::remove_action)));
    s.sync_texts();
    s.rebuild_buttons();
    if (!s.options.probe) {
        try {
            s.discovery.emplace();
            s.discovery->start();
        } catch (const std::exception&) {
            s.discovery.reset();
        }
        s.reachability = std::make_unique<ReachabilityMonitor>();
        SetTimer(s.options.viewport, timer_id, 1000, nullptr);
    }
}

ConnectTab::~ConnectTab() {
    auto& s = *state_;
    if (s.model) s.model->cancel(Clock::now());
    s.retire_session();
    for (auto& old : s.retiring)
        if (old->worker.joinable()) old->worker.join();
    for (auto& watch : s.watches) CloseHandle(watch.process);
    s.reachability.reset();  // stops and joins its probes (each within 50 ms)
    if (s.discovery) s.discovery->stop();
    if (s.options.viewport && IsWindow(s.options.viewport)) KillTimer(s.options.viewport, timer_id);
}

void ConnectTab::set_entries(std::vector<DeviceEntry> entries) {
    auto& s = *state_;
    if (entries == s.entries) return;
    s.entries = std::move(entries);
    s.restate();
}

void ConnectTab::refresh() {
    auto& s = *state_;
    if (s.options.probe && !s.options.hosts) return;
    // M3: a pairing being promoted holds hosts.json; this turn is skipped
    // (the UI never waits on it, nor saves over it). M4: so is one another
    // process is changing (the named mutex).
    const rwn::viewer::HostsFileLock busy(rwn::viewer::HostsFileLock::Mode::try_only);
    if (!busy.owns_lock()) return;
    std::vector<rwn::viewer::PairedHost> paired;
    try {
        paired = s.options.hosts ? s.options.hosts() : rwn::viewer::open_host_directory().hosts();
        s.hosts_error = false;
        s.verified.clear();
        for (const auto& host : paired)
            if (!host.addresses.empty()) s.verified.emplace(host.pairing_id, host.addresses.front());
    } catch (const std::exception&) {
        s.hosts_error = true;  // shown in 我的裝置; nothing is guessed
    }
    std::vector<rwn::viewer::DiscoveredHost> discovered;
    if (s.discovery) discovered = s.discovery->hosts();
    // This computer'"'"'s own host service is never listed nor probed.
    const auto self = s.options.local_identity ? s.options.local_identity() : LocalIdentity{};
    // mDNS never crosses Tailscale or another VPN: a paired host discovery
    // did not see is online when its stored address answers a TCP connect
    // (started here, run off this thread; the answer shows on a later turn).
    std::set<std::string> reachable;
    if (s.reachability) {
        s.reachability->want(reachability_targets(paired, discovered, self));
        reachable = s.reachability->reachable();
    }
    set_entries(merge_device_lists(paired, mac_profile_present(s.options.data_root), discovered, reachable, self));
}

const std::vector<DeviceEntry>& ConnectTab::entries() const { return state_->entries; }
const ConnectRows& ConnectTab::rows() const { return state_->rows; }

int ConnectTab::layout(const Scale scale, const int width, const int scroll, const bool visible) {
    auto& s = *state_;
    s.scale = scale;
    s.scroll = scroll;
    s.list = layout_connect_tab(s.rows.mine, s.rows.nearby, scale, width);
    // M1: the message box is as tall as the message wraps to, and the card
    // holds only what this mode shows.
    {
        const auto probe = layout_pairing_panel(scale, width);
        const int lines = s.message.empty() ? 0
                                            : ui::wrapped_lines(pairing_message_font(scale), s.message,
                                                                static_cast<int>(probe.message.right - probe.message.left));
        const bool comparing = s.panel == Panel::compare || s.panel == Panel::waiting;
        s.panel_layout = layout_pairing_panel(scale, width, lines, comparing || s.panel == Panel::address, comparing);
    }
    const int room = scale.px(focus_room_dip);
    const auto place = [&](const HWND handle, const RECT content, const bool show, const int grow) {
        if (!handle) return;
        const auto at = grown(shifted(content, 0, -scroll), grow);
        SetWindowPos(handle, nullptr, at.left, at.top, at.right - at.left, at.bottom - at.top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        const bool shown = IsWindowVisible(handle) != FALSE;
        if (show != shown || (GetWindowLongPtrW(handle, GWL_STYLE) & WS_VISIBLE) != (show ? WS_VISIBLE : 0))
            ShowWindow(handle, show ? SW_SHOWNA : SW_HIDE);
    };
    const bool list_shown = visible && s.panel == Panel::closed;
    for (std::size_t i = 0; i < s.row_buttons.size(); ++i) {
        const bool mine = i < s.rows.mine.size();
        const auto& card = mine ? s.list.my_card : s.list.nearby_card;
        const auto& layout = mine ? s.list.mine : s.list.nearby;
        const auto index = mine ? i : i - s.rows.mine.size();
        if (index >= layout.rows.size()) continue;
        place(s.row_buttons[i], shifted(layout.rows[index].action, card.left, card.top), list_shown, room);
        if (s.more_buttons[i])
            place(s.more_buttons[i], shifted(layout.rows[index].more, card.left, card.top), list_shown, room);
    }
    place(s.add, s.list.add, list_shown, room);
    const auto& p = s.panel_layout;
    const bool panel = visible && s.panel != Panel::closed;
    const bool comparing = panel && (s.panel == Panel::compare || s.panel == Panel::waiting);
    place(s.heading, p.heading, panel, 0);
    place(s.message_text, p.message, panel, 0);
    place(s.label, p.label, panel && s.panel == Panel::address, 0);
    place(s.edit, p.edit, panel && s.panel == Panel::address, 0);
    place(s.code[0], p.code[0], comparing, 0);
    place(s.code[1], p.code[1], comparing, 0);
    place(s.countdown, p.countdown, comparing, 0);
    place(s.cancel, p.cancel, panel && s.panel != Panel::failed, room);
    place(s.remove, p.primary, panel && s.panel == Panel::remove, room);
    place(s.pair, p.primary, panel && s.panel == Panel::address, room);
    place(s.match, p.primary, panel && s.panel == Panel::compare, room);
    place(s.close, p.primary, panel && s.panel == Panel::failed, room);
    const auto font = pairing_message_font(scale);
    for (const auto handle : {s.label, s.edit})
        if (handle && reinterpret_cast<HFONT>(SendMessageW(handle, WM_GETFONT, 0, 0)) != font)
            SendMessageW(handle, WM_SETFONT, reinterpret_cast<WPARAM>(font), FALSE);
    return s.panel == Panel::closed ? s.list.height : p.height;
}

void ConnectTab::paint(const HDC dc, const Scale scale, const ui::Theme& theme, const int width, const int scroll) const {
    const auto& s = *state_;
    const auto heading_font = ui::font(scale, 16, FW_SEMIBOLD);
    if (s.panel != Panel::closed) {
        const auto& p = s.panel_layout;  // M1: as laid out, with the message's own height
        const auto at = [&](const RECT& r) { return shifted(r, 0, -scroll); };
        // The card; its text is drawn by the panel's STATICs (draw_item).
        ui::draw_card(dc, at(p.card), theme, scale);
        return;
    }
    const auto l = layout_connect_tab(s.rows.mine, s.rows.nearby, scale, width);
    const auto section = [&](const RECT heading, const RECT card, const LayoutResult& layout,
                             const std::vector<DeviceRow>& rows, const Str title, const std::optional<Str> empty) {
        ui::draw_text(dc, shifted(heading, 0, -scroll), ui::text(title), heading_font, theme.text);
        const auto box = shifted(card, 0, -scroll);
        ui::draw_card(dc, box, theme, scale);
        if (rows.empty()) {
            RECT inner = box;
            InflateRect(&inner, -scale.px(card_padding_dip), 0);
            if (empty) ui::draw_text(dc, inner, ui::text(*empty), ui::font(scale, 14, FW_NORMAL), theme.muted);
            return;
        }
        draw_device_rows(dc, rows, layout, {box.left, box.top}, scale, theme);
    };
    section(l.my_heading, l.my_card, l.mine, s.rows.mine, Str::section_my_devices,
            s.hosts_error ? Str::hosts_unreadable : Str::devices_empty);
    section(l.nearby_heading, l.nearby_card, l.nearby, s.rows.nearby, Str::section_nearby, Str::nearby_empty);
}

bool ConnectTab::draw_item(const DRAWITEMSTRUCT& item, const Scale scale, const ui::Theme& theme) const {
    const auto& s = *state_;
    const auto id = static_cast<int>(item.CtlID);
    if (item.CtlType == ODT_STATIC) {
        if (id < heading_id || id > countdown_id) return false;
        fill(item.hDC, item.rcItem, theme.surface);
        const auto shown = window_text(item.hwndItem);
        if (id == heading_id) {
            ui::draw_text(item.hDC, item.rcItem, shown, ui::font(scale, 16, FW_SEMIBOLD), theme.text);
        } else if (id == message_id) {
            // Refusals and failures read as errors (text role, not colour alone);
            // a prompt (重新配對, 移除's question) reads as text.
            draw_wrapped(item.hDC, item.rcItem, shown, pairing_message_font(scale),
                         s.message_error ? theme.error_text : theme.text);
        } else if (id == countdown_id) {
            ui::draw_text(item.hDC, item.rcItem, shown, ui::font(scale, ui::FontRole::caption), theme.muted);
        } else {
            ui::draw_text(item.hDC, item.rcItem, shown, pairing_code_font(scale), theme.text);
        }
        return true;
    }
    std::wstring_view label;
    auto kind = ui::ButtonKind::secondary;
    COLORREF behind = theme.surface;
    if (id >= row_first_id && id < row_first_id + static_cast<int>(s.row_buttons.size())) {
        const auto i = static_cast<std::size_t>(id - row_first_id);
        label = i < s.rows.mine.size() ? s.rows.mine[i].action : s.rows.nearby[i - s.rows.mine.size()].action;
    } else if (id >= more_first_id && id < more_first_id + static_cast<int>(s.more_buttons.size())) {
        label = ui::text(Str::row_more);
    } else if (id == add_id) {
        label = ui::text(Str::add_by_address);
        behind = theme.background;
    } else if (id == cancel_id) {
        label = ui::text(Str::pairing_cancel);
    } else if (id == pair_id) {
        label = ui::text(Str::pair);
        kind = ui::ButtonKind::primary;
    } else if (id == match_id) {
        label = ui::text(Str::pairing_match);
        kind = ui::ButtonKind::primary;
    } else if (id == close_id) {
        label = ui::text(Str::pairing_close);
    } else if (id == remove_id) {
        label = ui::text(Str::remove_action);
        kind = ui::ButtonKind::danger;
    } else {
        return false;
    }
    fill(item.hDC, item.rcItem, behind);
    RECT visual = item.rcItem;
    InflateRect(&visual, -scale.px(focus_room_dip), -scale.px(focus_room_dip));
    const ui::ButtonState state{.hot = false,
                                .pressed = (item.itemState & ODS_SELECTED) != 0,
                                .disabled = (item.itemState & ODS_DISABLED) != 0,
                                .focused = (item.itemState & ODS_FOCUS) != 0 && (item.itemState & ODS_NOFOCUSRECT) == 0};
    ui::draw_button(item.hDC, visual, label, kind, state, theme, scale);
    return true;
}

std::optional<RECT> ConnectTab::content_rect_of(const HWND child) const {
    const auto& s = *state_;
    if (!child) return std::nullopt;
    if (child == s.add) return s.list.add;
    const auto& p = s.panel_layout;
    if (child == s.edit) return p.edit;
    if (child == s.cancel) return p.cancel;
    if (child == s.pair || child == s.match || child == s.close || child == s.remove) return p.primary;
    for (std::size_t i = 0; i < s.row_buttons.size(); ++i) {
        if (child != s.row_buttons[i] && child != s.more_buttons[i]) continue;
        const bool mine = i < s.rows.mine.size();
        const auto& card = mine ? s.list.my_card : s.list.nearby_card;
        const auto& layout = mine ? s.list.mine : s.list.nearby;
        const auto index = mine ? i : i - s.rows.mine.size();
        if (index >= layout.rows.size()) return std::nullopt;
        // The whole row, so its name and status come into view with it.
        return shifted(layout.rows[index].row, card.left, card.top);
    }
    return std::nullopt;
}

bool ConnectTab::handle(const UINT message, const WPARAM wparam, const LPARAM lparam, LRESULT* result) {
    auto& s = *state_;
    if (result) *result = 0;
    if (message == WM_COMMAND) {
        const int id = LOWORD(wparam);
        const auto code = HIWORD(wparam);
        const auto from = reinterpret_cast<HWND>(lparam);
        // Only a click on the control itself (mouse or Space) acts; the
        // dialog manager's Enter (IDOK) never reaches an action here.
        if (code != BN_CLICKED || !from) return false;
        if (id == add_id && from == s.add) open_address_entry();
        else if (id == pair_id && from == s.pair) submit_address();
        else if (id == match_id && from == s.match) approve();
        else if (id == cancel_id && from == s.cancel) cancel_pairing();
        else if (id == close_id && from == s.close) close_panel();
        else if (id == remove_id && from == s.remove) confirm_remove();
        else if (id >= row_first_id && id < row_first_id + static_cast<int>(s.row_buttons.size()) &&
                 from == s.row_buttons[static_cast<std::size_t>(id - row_first_id)])
            activate_row(static_cast<std::size_t>(id - row_first_id));
        else if (id >= more_first_id && id < more_first_id + static_cast<int>(s.more_buttons.size()) &&
                 from == s.more_buttons[static_cast<std::size_t>(id - more_first_id)])
            show_more(static_cast<std::size_t>(id - more_first_id));
        else
            return false;
        return true;
    }
    if (message == submit_message) {
        // M5: Enter in the address field (address_edit_proc); never an approval.
        if (reinterpret_cast<HWND>(lparam) == s.edit && s.edit && s.panel == Panel::address) submit_address();
        return true;
    }
    if (message == comparison_message) {
        std::unique_ptr<std::shared_ptr<rwn::core::PairingConsent>> owned(
            reinterpret_cast<std::shared_ptr<rwn::core::PairingConsent>*>(lparam));
        if (!owned || !*owned) return true;
        // A comparison of a pairing this panel no longer shows is declined.
        if (!s.session || s.session->id != static_cast<unsigned>(wparam) || s.panel != Panel::connecting) {
            (*owned)->cancel(Clock::now());
            return true;
        }
        s.model = *owned;
        s.shown_at = Clock::now();
        s.seconds_left = pairing_seconds_left(s.shown_at, s.shown_at);
        s.set_panel(Panel::compare, std::wstring(ui::text(Str::pairing_compare)));
        return true;
    }
    if (message == done_message) {
        if (!s.session || s.session->id != static_cast<unsigned>(wparam)) return true;
        s.retire_session();
        s.model.reset();
        if (static_cast<int>(lparam) == 0) {
            const auto replaced = s.repair;
            const auto before = s.paired_before;
            s.set_panel(Panel::closed, {});
            refresh();
            // I3: 重新配對 succeeded: a new pairing id is listed that was not
            // there before; only now does the old record (and its pairing) go.
            // Follow-up: only when that new pairing is the same device (the
            // same, known host device id); any other new pairing (another
            // device, or one whose id is unknown) leaves both records.
            const auto device = s.repair_device;
            if (replaced && s.options.forget_host && !device.empty() &&
                std::ranges::any_of(s.entries, [&](const DeviceEntry& entry) {
                    return entry.paired && entry.kind == DeviceEntry::Kind::windows && entry.key != *replaced &&
                           !before.contains(entry.key) && entry.device_id == device;
                })) {
                try {
                    static_cast<void>(s.options.forget_host(*replaced));
                } catch (const std::exception&) {
                }
                refresh();
            }
        } else {
            s.set_panel(Panel::failed, std::wstring(ui::text(Str::pairing_failed)));
        }
        return true;
    }
    if (message == refused_message) {
        if (!s.session || s.session->id != static_cast<unsigned>(wparam)) return true;
        s.retire_session();
        s.set_panel(Panel::address,
                    std::wstring(ui::text(refusal_text(static_cast<PairAddress::Outcome>(lparam)))));
        return true;
    }
    if (message == WM_TIMER && wparam == timer_id) {
        tick(Clock::now());
        poll_processes();
        // M3: hosts.json and discovery only while the window shows.
        if (++s.refresh_ticks >= 2) {
            s.refresh_ticks = 0;
            if (s.shown()) refresh();
        }
        return true;
    }
    return false;
}

void ConnectTab::open_address_entry() {
    auto& s = *state_;
    if (s.panel != Panel::closed && s.panel != Panel::failed) return;
    s.repair.reset();
    if (s.edit) SetWindowTextW(s.edit, L"");
    s.origin.reset();  // closing returns the focus to "＋ 用位址新增"
    s.set_panel(Panel::address, {});  // the focus goes to the address field
}

void ConnectTab::submit_address() {
    auto& s = *state_;
    if (s.panel != Panel::address || !s.edit) return;
    std::wstring typed(static_cast<std::size_t>(GetWindowTextLengthW(s.edit)) + 1U, L'\0');
    typed.resize(static_cast<std::size_t>(GetWindowTextW(s.edit, typed.data(), static_cast<int>(typed.size()))));
    auto trimmed = std::wstring_view(typed);
    while (!trimmed.empty() && iswspace(trimmed.front())) trimmed.remove_prefix(1);
    while (!trimmed.empty() && iswspace(trimmed.back())) trimmed.remove_suffix(1);
    if (looks_like_ipv4(trimmed)) {
        // A literal is checked here, without any lookup or connection.
        const auto chosen = choose_pairing_address(trimmed, {});
        if (chosen.outcome != PairAddress::Outcome::accepted) {
            s.set_panel(Panel::address, std::wstring(ui::text(refusal_text(chosen.outcome))));
            return;
        }
        s.start_session(chosen.ipv4, {}, std::wstring(trimmed));
        return;
    }
    // A name (MagicDNS): resolved and checked on the worker first.
    s.start_session(std::nullopt, std::wstring(trimmed), std::wstring(trimmed));
}

void ConnectTab::approve() {
    auto& s = *state_;
    if (s.panel != Panel::compare || !s.model) return;
    // R3.4: the same local decision the pairing window made; nothing else approves.
    if (s.model->local_decision(s.model->binding(), true, Clock::now()))
        s.set_panel(Panel::waiting, std::wstring(ui::text(Str::pairing_waiting_peer)));
}

void ConnectTab::cancel_pairing() {
    auto& s = *state_;
    if (s.model) {
        const auto now = Clock::now();
        static_cast<void>(s.model->local_decision(s.model->binding(), false, now));
        s.model->cancel(now);
    }
    s.model.reset();
    s.retire_session();
    s.set_panel(Panel::closed, {});
}

void ConnectTab::close_panel() {
    auto& s = *state_;
    if (s.panel == Panel::compare || s.panel == Panel::waiting || s.panel == Panel::connecting) {
        cancel_pairing();
        return;
    }
    s.set_panel(Panel::closed, {});
}

void ConnectTab::tick(const Clock::time_point now) {
    auto& s = *state_;
    s.join_finished();
    if ((s.panel != Panel::compare && s.panel != Panel::waiting) || !s.model) return;
    const int left = pairing_seconds_left(s.shown_at, now);
    if (left != s.seconds_left) {
        s.seconds_left = left;
        s.sync_texts();
        s.changed();
    }
    if (left > 0) return;
    // The 120 s window is over: declined, as if 取消 was chosen.
    static_cast<void>(s.model->local_decision(s.model->binding(), false, now));
    s.model->cancel(now);
    s.model.reset();
    s.retire_session();
    s.set_panel(Panel::failed, std::wstring(ui::text(Str::pairing_failed)));
}

void ConnectTab::activate_row(const std::size_t row) {
    auto& s = *state_;
    const auto index = s.entry_of(row);
    if (!index || s.panel != Panel::closed) return;
    const auto entry = s.entries[*index];
    if (!entry.paired) {
        // 配對 a nearby device: its discovered address, checked like a typed
        // one; the discovered name never reaches the panel (R3.2).
        if (!entry.address) return;
        const auto typed = wide_ascii(*entry.address);
        s.origin = entry.key;  // closing returns the focus to this row
        const auto chosen = choose_pairing_address(typed, {});
        if (s.edit) SetWindowTextW(s.edit, typed.c_str());
        if (chosen.outcome != PairAddress::Outcome::accepted) {
            s.set_panel(Panel::address, std::wstring(ui::text(refusal_text(chosen.outcome))));
            return;
        }
        s.start_session(chosen.ipv4, {}, typed);
        return;
    }
    if (std::ranges::any_of(s.watches, [&](const State::Watch& w) { return w.connect && w.key == entry.key; }))
        return;  // already connecting
    s.failed.erase(entry.key);
    HANDLE process{};
    if (entry.kind == DeviceEntry::Kind::mac) {
        // R3.5: today's Mac connect, unchanged (LanPilot.exe --connection tls).
        if (s.options.launcher) {
            s.last_command = mac_command(*s.options.launcher, s.options.data_root, false);
            process = spawn(s.last_command, s.options.launcher->parent_path());
        }
    } else {
        const auto self = own_executable();
        s.last_command = windows_connect_command(self, entry.key);
        // A probe never starts a desktop connect.
        if (!s.options.probe) process = spawn(s.last_command, self.parent_path());
    }
    if (process)
        s.watch(process, entry.key, true);
    else if (!s.options.probe || entry.kind == DeviceEntry::Kind::mac)
        s.failed.insert(entry.key);
    s.restate();
}

void ConnectTab::show_more(const std::size_t row) {
    auto& s = *state_;
    if (row >= s.more_buttons.size() || !s.more_buttons[row] || s.options.probe) return;
    const auto index = s.entry_of(row);
    if (!index) return;
    const auto menu = CreatePopupMenu();
    if (!menu) return;
    // I3: no default item: Enter in the menu chooses only the highlighted one.
    for (const auto command : row_menu_items(s.entries[*index].kind))
        AppendMenuW(menu, MF_STRING, static_cast<UINT>(command), std::wstring(ui::text(row_command_label(command))).c_str());
    RECT at{};
    GetWindowRect(s.more_buttons[row], &at);
    const auto choice = TrackPopupMenuEx(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN | TPM_NONOTIFY, at.left,
                                         at.bottom, s.options.viewport, nullptr);
    DestroyMenu(menu);
    if (choice > 0) row_command(row, static_cast<RowCommand>(choice));
}

void ConnectTab::row_command(const std::size_t row, const RowCommand command) {
    auto& s = *state_;
    const auto index = s.entry_of(row);
    if (!index || s.panel != Panel::closed) return;
    const auto entry = s.entries[*index];
    const auto items = row_menu_items(entry.kind);
    if (!entry.paired || std::ranges::find(items, command) == items.end()) return;
    const auto name = s.row_at(row).name;
    switch (command) {
    case RowCommand::diagnostics:
        run_diagnostics();
        return;
    case RowCommand::repair: {
        // The pairing panel, its field holding the last verified address
        // (else where the device is now); the existing enrollment pairs it.
        const auto found = s.verified.find(entry.key);
        const auto address = found != s.verified.end() ? found->second : entry.address.value_or(std::string());
        if (s.edit) SetWindowTextW(s.edit, wide_ascii(address).c_str());
        s.origin = entry.key;
        s.paired_before.clear();
        for (const auto& other : s.entries)
            if (other.paired && other.kind == DeviceEntry::Kind::windows) s.paired_before.insert(other.key);
        s.set_panel(Panel::address, ui::format(Str::repair_message, name), false);
        s.repair = entry.key;  // after set_panel: the panel is the re-pair's
        s.repair_device = entry.device_id;
        return;
    }
    case RowCommand::remove:
        s.origin = entry.key;
        s.removing_name = name;
        s.set_panel(Panel::remove, ui::format(Str::row_remove_confirm, name), false);
        s.removing = entry.key;
        s.sync_texts();  // the heading names the device
        return;
    }
}

void ConnectTab::confirm_remove() {
    auto& s = *state_;
    if (s.panel != Panel::remove || !s.removing) return;
    const auto key = *s.removing;
    auto result = rwn::viewer::ForgetHostResult::incomplete;
    try {
        if (s.options.forget_host) result = s.options.forget_host(key);
    } catch (const std::exception&) {
        result = rwn::viewer::ForgetHostResult::incomplete;
    }
    if (result == rwn::viewer::ForgetHostResult::incomplete) {
        // Nothing was removed: it says so, and 取消 stays the way out.
        const auto name = s.removing_name;
        s.set_panel(Panel::remove, ui::format(Str::row_remove_failed, name), true);
        s.removing = key;
        s.focus_mode();  // on 取消, never 移除
        return;
    }
    s.failed.erase(key);
    s.set_panel(Panel::closed, {});  // the focus goes to "＋ 用位址新增" (the row is gone)
    refresh();
}

void ConnectTab::run_diagnostics() {
    auto& s = *state_;
    if (!s.options.launcher) return;
    // The existing PowerShell form and its Diagnostics (Start-LanPilotTls.ps1).
    s.last_command = mac_command(*s.options.launcher, s.options.data_root, true);
    s.watch(spawn(s.last_command, s.options.launcher->parent_path()), std::string(mac_device_key), false);
}

void ConnectTab::poll_processes() {
    auto& s = *state_;
    bool marked = false;
    std::erase_if(s.watches, [&](const State::Watch& watch) {
        if (WaitForSingleObject(watch.process, 0) != WAIT_OBJECT_0) return false;
        DWORD code = 1;
        if (!GetExitCodeProcess(watch.process, &code)) code = 1;
        CloseHandle(watch.process);
        if (watch.connect && code != 0) {
            s.failed.insert(watch.key);
            marked = true;
        }
        return true;
    });
    if (marked) s.restate();
}

ConnectTab::Panel ConnectTab::panel() const { return state_->panel; }
std::wstring ConnectTab::panel_message() const { return state_->message; }

std::vector<std::wstring> ConnectTab::panel_texts() const {
    // The panel's shown controls, as assistive technology reads them.
    const auto& s = *state_;
    std::vector<std::wstring> out;
    if (s.panel == Panel::closed) return out;
    for (const auto handle : {s.heading, s.message_text, s.label, s.edit, s.code[0], s.code[1], s.countdown, s.cancel,
                              s.pair, s.match, s.close, s.remove})
        if (handle && (GetWindowLongPtrW(handle, GWL_STYLE) & WS_VISIBLE) != 0) out.push_back(window_text(handle));
    return out;
}

HWND ConnectTab::control(const int id) const {
    const auto& s = *state_;
    switch (id) {
    case add_id: return s.add;
    case label_id: return s.label;
    case edit_id: return s.edit;
    case cancel_id: return s.cancel;
    case pair_id: return s.pair;
    case match_id: return s.match;
    case close_id: return s.close;
    case remove_id: return s.remove;
    case heading_id: return s.heading;
    case message_id: return s.message_text;
    case code_first_id: return s.code[0];
    case code_first_id + 1: return s.code[1];
    case countdown_id: return s.countdown;
    default: return nullptr;
    }
}

std::shared_ptr<rwn::core::PairingConsent> ConnectTab::pairing_model() const { return state_->model; }
bool ConnectTab::failed(const std::string& key) const { return state_->failed.contains(key); }
bool ConnectTab::busy() const { return !state_->watches.empty(); }
const std::wstring& ConnectTab::last_command() const { return state_->last_command; }
std::vector<HWND> ConnectTab::row_buttons() const { return state_->row_buttons; }
std::vector<HWND> ConnectTab::more_buttons() const { return state_->more_buttons; }
HWND ConnectTab::add_button() const { return state_->add; }

}  // namespace rwn::app
