// The "這台電腦" tab: 允許遠端控制, this computer's name, device code and
// addresses, 信任的裝置 and 分享系統聲音. See app_host_tab.hpp for the trust
// boundary. Every visible string comes from viewer/ui/strings.hpp.
#include "app_host_tab.hpp"

#include "rwn/host/trust_registry.hpp"
#include "rwn/platform/windows/detached_thread.hpp"
#include "rwn/transport/pairing_selector.hpp"

#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>

#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <cwctype>
#include <deque>
#include <mutex>
#include <stdexcept>
#include <utility>

namespace rwn::app {

namespace {

namespace ui = rwn::ui;
using ui::Scale;
using ui::Str;

// Content grid (DIP), as the connect tab's.
constexpr int margin_dip = 24;
constexpr int section_top_dip = 8;
constexpr int heading_height_dip = 24;
constexpr int heading_gap_dip = 8;
constexpr int section_gap_dip = 24;
constexpr int card_padding_dip = 16;
constexpr int bottom_dip = 24;
constexpr int focus_room_dip = 4;
constexpr int empty_card_dip = 64;
// Switches and lines.
constexpr int toggle_width_dip = 44;
constexpr int toggle_height_dip = 24;
constexpr int text_line_dip = 20;  // one wrapped line of 14 DIP text
constexpr int audio_detail_lines = 2;
constexpr int status_line_dip = 20;
constexpr int dot_dip = 8;
constexpr int info_line_dip = 24;
constexpr int info_label_dip = 112;
constexpr int button_height_dip = 32;
constexpr int retry_width_dip = 112;
constexpr int more_width_dip = 48;
constexpr int name_line_dip = 24;
// The ⋯ panel.
constexpr int label_height_dip = 20;
constexpr int edit_height_dip = 32;
constexpr int save_width_dip = 96;
constexpr int close_width_dip = 112;
constexpr int remove_width_dip = 160;
// Re-reads while the tab shows (ms).
constexpr UINT refresh_ms = 3000;

[[nodiscard]] RECT shifted(RECT rect, const int x, const int y) {
    OffsetRect(&rect, x, y);
    return rect;
}
[[nodiscard]] RECT grown(RECT rect, const int by) {
    InflateRect(&rect, by, by);
    return rect;
}
[[nodiscard]] RECT joined(const RECT a, const RECT b) {
    RECT out{};
    UnionRect(&out, &a, &b);
    return out;
}

void fill(const HDC dc, const RECT& rect, const COLORREF color) {
    SetDCBrushColor(dc, color);
    FillRect(dc, &rect, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
}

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

[[nodiscard]] std::wstring window_text(const HWND control) {
    if (!control) return {};
    std::wstring out(static_cast<std::size_t>(GetWindowTextLengthW(control)) + 1U, L'\0');
    out.resize(static_cast<std::size_t>(GetWindowTextW(control, out.data(), static_cast<int>(out.size()))));
    return out;
}

void set_text(const HWND control, const std::wstring& text) {
    if (!control || window_text(control) == text) return;
    SetWindowTextW(control, text.c_str());
    InvalidateRect(control, nullptr, FALSE);
}

[[nodiscard]] bool shown(const HWND control) {
    return control && (GetWindowLongPtrW(control, GWL_STYLE) & WS_VISIBLE) != 0;
}

[[nodiscard]] std::optional<std::wstring> wide_of(const std::string_view utf8) {
    if (utf8.empty()) return std::wstring();
    const int size =
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (size <= 0) return std::nullopt;
    std::wstring out(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), out.data(), size);
    return out;
}

[[nodiscard]] std::optional<std::string> utf8_of(const std::wstring_view wide) {
    if (wide.empty()) return std::string();
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()),
                                         nullptr, 0, nullptr, nullptr);
    if (size <= 0) return std::nullopt;
    std::string out(static_cast<std::size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()), out.data(), size,
                        nullptr, nullptr);
    return out;
}

// A device's name as shown (the service keeps valid UTF-8; anything else
// reads as an unnamed device, never as a blank).
[[nodiscard]] std::wstring device_name(const rwn::host::TrustedDevice& device) {
    const auto wide = wide_of(device.name);
    return wide && !wide->empty() ? *wide : std::wstring(ui::text(Str::unnamed_device));
}

[[nodiscard]] std::wstring address_text(const LocalAddress& address) {
    return is_tailscale_address(address.ip) ? ui::format(Str::detail_tailscale, address.ip) : address.ip;
}

[[nodiscard]] std::filesystem::path own_executable() {
    std::wstring path(32768, L'\0');
    const auto size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (size == 0 || size >= path.size()) return {};
    path.resize(size);
    return path;
}

const Str field_label[host_device_switches]{Str::always_accept, Str::keyboard_mouse, Str::sound, Str::clipboard};
const std::string_view field_name[host_device_switches]{"always_accept", "allow_input", "allow_audio", "allow_clipboard"};

[[nodiscard]] bool field_value(const rwn::host::TrustedDevice& device, const std::size_t field) {
    return field == 0 ? device.always_accept : field == 1 ? device.allow_input
           : field == 2 ? device.allow_audio : device.allow_clipboard;
}

// A switch's accessible name: what it sets, for which device, and its state
// ("一律接受 Laptop，開啟").
[[nodiscard]] std::wstring switch_name(const Str label, const std::wstring& device, const bool on) {
    std::wstring out(ui::text(label));
    if (!device.empty()) out += L" " + device;
    return out + std::wstring(ui::text(Str::status_separator)) +
           std::wstring(ui::text(on ? Str::toggle_on : Str::toggle_off));
}

}  // namespace

// ---- pure layout ------------------------------------------------------------

HostTabLayout layout_host_tab(const HostTabShape& shape, const Scale scale, const int width) {
    HostTabLayout out;
    const int room = scale.px(focus_room_dip);
    const int left = scale.px(margin_dip);
    const int right = std::max(left + 1, width - scale.px(margin_dip));
    const int inner_left = left + scale.px(card_padding_dip);
    const int inner_right = std::max(inner_left + 1, right - scale.px(card_padding_dip));
    const int toggle_w = scale.px(toggle_width_dip);
    const int toggle_h = scale.px(toggle_height_dip);
    // 允許遠端控制 and its switch.
    int y = scale.px(section_top_dip) + room;
    out.hosting_toggle = {right - room - toggle_w, y, right - room, y + toggle_h};
    out.hosting_title = {left, y, std::max(left + 1, static_cast<int>(out.hosting_toggle.left) - room - scale.px(8)),
                         y + scale.px(heading_height_dip)};
    y = std::max(static_cast<int>(out.hosting_toggle.bottom) + room, static_cast<int>(out.hosting_title.bottom)) +
        scale.px(heading_gap_dip);
    // The status card: state, explanation, notice, retry, then this computer.
    const int card_top = y;
    y += scale.px(card_padding_dip);
    out.status_label = {inner_left + scale.px(dot_dip + 8), y, inner_right, y + scale.px(status_line_dip)};
    const int dot_top = y + (scale.px(status_line_dip) - scale.px(dot_dip)) / 2;
    out.status_dot = {inner_left, dot_top, inner_left + scale.px(dot_dip), dot_top + scale.px(dot_dip)};
    y = out.status_label.bottom + scale.px(4);
    out.message = {inner_left, y, inner_right, y + scale.px(text_line_dip * std::max(1, shape.message_lines))};
    y = out.message.bottom;
    if (shape.notice) {
        y += scale.px(8);
        out.notice = {inner_left, y, inner_right, y + scale.px(text_line_dip * std::max(1, shape.notice_lines))};
        y = out.notice.bottom;
    }
    if (shape.retry) {
        y += scale.px(8) + room;
        out.retry = {inner_left + room, y, std::min(inner_right - room, inner_left + room + scale.px(retry_width_dip)),
                     y + scale.px(button_height_dip)};
        y = out.retry.bottom + room;
    }
    y += scale.px(card_padding_dip);
    const int value_left = std::min(inner_right - 1, inner_left + scale.px(info_label_dip + 8));
    const auto info_line = [&](RECT& label, RECT& value) {
        label = {inner_left, y, value_left - scale.px(8), y + scale.px(info_line_dip)};
        value = {value_left, y, inner_right, y + scale.px(info_line_dip)};
        y = value.bottom;
    };
    info_line(out.name_label, out.name_value);
    if (shape.code) info_line(out.code_label, out.code_value);
    out.addresses_label = {inner_left, y, value_left - scale.px(8), y + scale.px(info_line_dip)};
    for (std::size_t i = 0; i < std::max<std::size_t>(1, std::min(shape.addresses, maximum_shown_addresses)); ++i) {
        out.addresses.push_back({value_left, y, inner_right, y + scale.px(info_line_dip)});
        y += scale.px(info_line_dip);
    }
    out.status_card = {left, card_top, right, y + scale.px(card_padding_dip)};
    // 信任的裝置: per device its name and ⋯, then 一律接受, 鍵鼠, 聲音, 剪貼簿.
    y = out.status_card.bottom + scale.px(section_gap_dip);
    out.trusted_heading = {left, y, right, y + scale.px(heading_height_dip)};
    y = out.trusted_heading.bottom + scale.px(heading_gap_dip);
    const int list_top = y;
    for (std::size_t i = 0; i < shape.devices; ++i) {
        HostDeviceLayout d;
        const int top = y;
        y += scale.px(8) + room;
        d.more = {inner_right - room - scale.px(more_width_dip), y, inner_right - room, y + scale.px(button_height_dip)};
        const int name_top = y + (scale.px(button_height_dip) - scale.px(name_line_dip)) / 2;
        d.name = {inner_left, name_top, std::max(inner_left + 1, static_cast<int>(d.more.left) - room - scale.px(8)),
                  name_top + scale.px(name_line_dip)};
        y = d.more.bottom + room;
        for (std::size_t k = 0; k < host_device_switches; ++k) {
            d.toggle[k] = {inner_right - room - toggle_w, y + room, inner_right - room, y + room + toggle_h};
            d.label[k] = {inner_left, y + room,
                          std::max(inner_left + 1, static_cast<int>(d.toggle[k].left) - room - scale.px(8)),
                          y + room + toggle_h};
            y = d.toggle[k].bottom + room;
        }
        y += scale.px(8);
        d.block = {left, top, right, y};
        out.devices.push_back(d);
    }
    out.trusted_card = {left, list_top, right, shape.devices == 0 ? list_top + scale.px(empty_card_dip) : y};
    y = out.trusted_card.bottom;
    // 分享系統聲音.
    if (shape.audio) {
        y += scale.px(section_gap_dip);
        const int top = y;
        const int title_h = scale.px(name_line_dip);
        const int detail_h = scale.px(text_line_dip * audio_detail_lines);
        const int height = scale.px(card_padding_dip) * 2 + title_h + scale.px(2) + detail_h;
        const int toggle_top = top + (height - toggle_h) / 2;
        out.audio_toggle = {inner_right - room - toggle_w, toggle_top, inner_right - room, toggle_top + toggle_h};
        const int text_right = std::max(inner_left + 1, static_cast<int>(out.audio_toggle.left) - room - scale.px(8));
        const int title_top = top + scale.px(card_padding_dip);
        out.audio_title = {inner_left, title_top, text_right, title_top + title_h};
        out.audio_detail = {inner_left, out.audio_title.bottom + scale.px(2), text_right,
                            out.audio_title.bottom + scale.px(2) + detail_h};
        out.audio_card = {left, top, right, top + height};
        y = out.audio_card.bottom;
    }
    out.height = y + scale.px(bottom_dip);
    return out;
}

int host_text_width(const Scale scale, const int width) {
    const int left = scale.px(margin_dip);
    const int right = std::max(left + 1, width - scale.px(margin_dip));
    const int inner_left = left + scale.px(card_padding_dip);
    return std::max(1, right - scale.px(card_padding_dip) - inner_left);
}

HostPanelLayout layout_host_panel(const Scale scale, const int width, const int message_lines) {
    HostPanelLayout out;
    const int room = scale.px(focus_room_dip);
    const int left = scale.px(margin_dip);
    const int right = std::max(left + 1, width - scale.px(margin_dip));
    const int inner_left = left + scale.px(card_padding_dip);
    const int inner_right = std::max(inner_left + 1, right - scale.px(card_padding_dip));
    const int top = scale.px(section_top_dip);
    int y = top + scale.px(card_padding_dip);
    out.heading = {inner_left, y, inner_right, y + scale.px(heading_height_dip)};
    y = out.heading.bottom + scale.px(heading_gap_dip);
    out.message = {inner_left, y, inner_right, y + scale.px(text_line_dip * std::max(1, message_lines))};
    y = out.message.bottom + scale.px(heading_gap_dip);
    out.label = {inner_left, y, inner_right, y + scale.px(label_height_dip)};
    y = out.label.bottom + scale.px(8);
    // The field, then 儲存 on its right.
    out.save = {inner_right - room - scale.px(save_width_dip), y, inner_right - room, y + scale.px(edit_height_dip)};
    out.edit = {inner_left, y, std::max(inner_left + 1, static_cast<int>(out.save.left) - room - scale.px(8)),
                y + scale.px(edit_height_dip)};
    y = out.edit.bottom + scale.px(card_padding_dip) + room;
    // 關閉 / 取消 left, 移除這台裝置 / 移除 right (tab order = this order).
    out.close = {inner_left + room, y, inner_left + room + scale.px(close_width_dip), y + scale.px(button_height_dip)};
    out.remove = {inner_right - room - scale.px(remove_width_dip), y, inner_right - room,
                  y + scale.px(button_height_dip)};
    out.card = {left, top, right, out.close.bottom + room + scale.px(card_padding_dip)};
    out.height = out.card.bottom + scale.px(bottom_dip);
    return out;
}

// ---- the elevated install -------------------------------------------------------

std::optional<std::filesystem::path> installed_agent() {
    // Ruling 1 (Task 6): the installed per-user runtime beside this program
    // (%LOCALAPPDATA%\Programs\LanPilot\runtime), never a link on the way.
    const auto self = own_executable();
    if (self.empty()) return std::nullopt;
    const auto install = install_root_of(self);
    if (!install) return std::nullopt;
    const auto agent = *install / L"runtime" / host_agent_file;
    const auto attributes = GetFileAttributesW(agent.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        !unlinked_path(agent))
        return std::nullopt;
    return agent;
}

InstallResult launch_service_install(const HWND owner, const std::atomic_bool& cancelled,
                                     const std::wstring& data_root) {
    const auto agent = installed_agent();
    if (!agent) return InstallResult::unavailable;
    const auto root = data_root.empty() ? default_data_root() : std::filesystem::path(data_root);
    // The shared helper pins the agent, checks it against the runtime
    // inventory and elevates it once (setup's host option uses the same).
    return run_verified_agent(agent->parent_path().parent_path(), root, L"--install-service", owner, cancelled);
}

std::wstring this_computer_name() {
    DWORD size = 0;
    GetComputerNameExW(ComputerNameDnsHostname, nullptr, &size);
    if (size == 0 || size > 1024) return {};
    std::wstring out(size, L'\0');
    if (!GetComputerNameExW(ComputerNameDnsHostname, out.data(), &size)) return {};
    out.resize(size);
    return out;
}

// ---- the worker ------------------------------------------------------------------

namespace {

// What follows a change once the fresh list is back.
enum class Follow { none, rename, remove };

struct Job {
    enum class Kind { refresh, change, install } kind{Kind::refresh};
    std::function<bool(HostAdminClient&)> change;
    Follow follow{Follow::none};
    std::string device;  // the pairing id the change was about
};

struct Result {
    Job::Kind kind{Job::Kind::refresh};
    bool accepted{};
    InstallResult install{InstallResult::failed};
    Follow follow{Follow::none};
    std::string device;
    std::optional<HostState> state;
    std::wstring computer_name;
    std::vector<LocalAddress> addresses;
};

// One thread asks the service (the pipe waits up to 5 s for a missing
// server); shared with it, so a request in flight may outlive the tab.
struct Worker {
    HostAdminTransport transport;
    ServiceInstaller install;
    std::function<std::vector<LocalAddress>()> addresses;
    std::function<std::wstring()> computer_name;
    HWND viewport{};
    std::mutex mutex;
    std::condition_variable wake;
    std::deque<Job> jobs;
    std::deque<Result> results;
    bool stop{};
    std::atomic_bool cancelled{false};
    std::atomic_bool running{false};
    bool ended{};  // run() is over

    void run() {
        take_jobs();
        const std::lock_guard lock(mutex);
        ended = true;
        wake.notify_all();
    }

private:
    void take_jobs() {
        for (;;) {
            Job job;
            {
                std::unique_lock lock(mutex);
                wake.wait(lock, [&] { return stop || !jobs.empty(); });
                if (stop) return;
                job = std::move(jobs.front());
                jobs.pop_front();
                running = true;
            }
            Result result;
            result.kind = job.kind;
            result.follow = job.follow;
            result.device = job.device;
            HostAdminClient client(transport);
            try {
                if (job.kind == Job::Kind::change && job.change) result.accepted = job.change(client);
            } catch (...) {
                result.accepted = false;
            }
            if (job.kind == Job::Kind::install) {
                try {
                    result.install =
                        install ? install(GetAncestor(viewport, GA_ROOT), cancelled) : InstallResult::unavailable;
                } catch (...) {
                    result.install = InstallResult::failed;
                }
            }
            // R4.3: every request ends with the state as the service has it now.
            try {
                result.state = client.list();
            } catch (...) {
                result.state.reset();
            }
            try {
                if (computer_name) result.computer_name = computer_name();
                if (addresses) result.addresses = addresses();
            } catch (...) {
            }
            {
                const std::lock_guard lock(mutex);
                results.push_back(std::move(result));
                running = false;
            }
            PostMessageW(viewport, HostTab::result_message, 0, 0);
        }
    }
};

}  // namespace

// ---- the tab ----------------------------------------------------------------------

struct HostTab::State {
    Options options;
    std::shared_ptr<Worker> worker;
    int pending{};          // requests whose answers are not handled yet
    int changes_pending{};  // of them, changes and installs
    int installs_pending{};  // of them, elevated installs (final fix wave M7)

    bool answered{};    // a first answer arrived
    bool unreadable{};  // the last answer could not be used
    std::optional<HostState> state;
    std::wstring computer_name;
    std::vector<LocalAddress> addresses;
    std::wstring notice;

    Panel panel{Panel::closed};
    std::string panel_device;  // pairing id of the device the panel is about
    std::wstring panel_message;

    // Controls, in creation (= tab) order.
    HWND hosting{}, retry{}, message{}, notice_text{}, name{}, code{};
    std::array<HWND, maximum_shown_addresses> address{};
    struct DeviceControls {
        std::string id;
        HWND more{};
        std::array<HWND, host_device_switches> toggle{};
    };
    std::vector<DeviceControls> devices;
    HWND audio{};
    HWND audio_update{};  // M6: 請更新主機服務 in place of the switch
    HWND heading{}, panel_text{}, label{}, edit{}, save{}, close{}, remove{}, cancel{}, confirm{};
    HWND pending_focus{};

    // The last layout, for scroll-into-view.
    Scale scale{};
    HostTabLayout list;
    HostPanelLayout panel_layout;

    void changed() const {
        if (options.changed) options.changed();
    }

    [[nodiscard]] HWND button(const int id) const {
        return CreateWindowExW(0, L"BUTTON", L"", WS_CHILD | WS_TABSTOP | BS_OWNERDRAW | BS_NOTIFY, 0, 0, 1, 1,
                               options.viewport, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                               GetModuleHandleW(nullptr), nullptr);
    }
    // Owner-drawn text: its window text is what is drawn (and read).
    [[nodiscard]] HWND text_control(const int id) const {
        return CreateWindowExW(0, L"STATIC", L"", WS_CHILD | SS_OWNERDRAW, 0, 0, 1, 1, options.viewport,
                               reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr), nullptr);
    }

    [[nodiscard]] View view() const {
        if (unreadable) return View::unreadable;
        if (!answered || !state) return View::checking;
        if (!state->service_installed) return View::missing;
        if (state->refused) return View::refused;
        if (!state->service_running) return View::stopped;
        return state->hosting ? View::on : View::off;
    }
    // The service answers: only then are trust edits offered (G4).
    [[nodiscard]] bool running() const { return state && state->service_running && !unreadable; }

    [[nodiscard]] const rwn::host::TrustedDevice* device(const std::string& id) const {
        if (!running()) return nullptr;
        for (const auto& found : state->devices)
            if (rwn::transport::pairing_id(found.tag) == id) return &found;
        return nullptr;
    }
    [[nodiscard]] std::optional<std::size_t> index_of(const std::string& id) const {
        for (std::size_t i = 0; i < devices.size(); ++i)
            if (devices[i].id == id) return i;
        return std::nullopt;
    }

    [[nodiscard]] static Str state_label(const View view) {
        switch (view) {
        case View::checking: return Str::host_state_checking;
        case View::missing: return Str::host_state_missing;
        case View::stopped: return Str::host_state_stopped;
        case View::unreadable: return Str::host_state_unreadable;
        case View::refused: return Str::host_state_refused;
        case View::off: return Str::host_state_off;
        case View::on: return Str::host_state_on;
        }
        return Str::host_state_checking;
    }
    [[nodiscard]] static Str state_message(const View view) {
        switch (view) {
        case View::checking: return Str::host_checking;
        case View::missing: return Str::host_missing;
        case View::stopped: return Str::host_stopped;
        case View::unreadable: return Str::host_unreadable;
        case View::refused: return Str::host_refused;
        case View::off: return Str::host_off;
        case View::on: return Str::host_on;
        }
        return Str::host_checking;
    }

    [[nodiscard]] std::vector<std::wstring> address_lines() const {
        std::vector<LocalAddress> sorted = addresses;
        // LAN first, then Tailscale (each in the adapters' order).
        std::ranges::stable_partition(sorted, [](const LocalAddress& a) { return !is_tailscale_address(a.ip); });
        std::vector<std::wstring> out;
        for (const auto& entry : sorted) {
            if (out.size() == maximum_shown_addresses) break;
            out.push_back(address_text(entry));
        }
        return out;
    }

    [[nodiscard]] HostTabShape shape(const Scale at_scale, const int width) const {
        const auto v = view();
        // M1: the explanation and the notice take the lines they wrap to.
        const auto body = ui::font(at_scale, 14, FW_NORMAL);
        const int text_width = host_text_width(at_scale, width);
        return {.retry = v == View::missing || v == View::stopped || v == View::unreadable,
                .notice = !notice.empty(),
                // M6: an older service without `code` says 請更新主機服務 there.
                .code = running() && (!state->device_code.empty() || !state->code_supported),
                .addresses = address_lines().size(),
                .devices = running() ? state->devices.size() : 0,
                .audio = running(),
                .message_lines = ui::wrapped_lines(body, ui::text(state_message(v)), text_width),
                .notice_lines = notice.empty() ? 1 : ui::wrapped_lines(body, notice, text_width)};
    }

    [[nodiscard]] int panel_lines(const Scale at_scale, const int width) const {
        return ui::wrapped_lines(ui::font(at_scale, 14, FW_NORMAL), panel_message, host_text_width(at_scale, width));
    }

    // Every control says what it shows (G5: a switch's state is in its name).
    void sync_texts() const {
        const auto v = view();
        const std::wstring separator(ui::text(Str::status_separator));
        set_text(hosting, std::wstring(ui::text(Str::allow_remote)) + separator + std::wstring(ui::text(state_label(v))));
        if (hosting) EnableWindow(hosting, v == View::missing || v == View::stopped || v == View::off || v == View::on);
        set_text(retry, std::wstring(ui::text(Str::host_retry)));
        set_text(message, std::wstring(ui::text(state_message(v))));
        set_text(notice_text, notice);
        set_text(name, std::wstring(ui::text(Str::info_name)) + L" " + computer_name);
        std::wstring code_value;
        if (running()) code_value.assign(state->device_code.begin(), state->device_code.end());
        if (running() && !state->code_supported) code_value = ui::text(Str::host_update_service);
        set_text(code, std::wstring(ui::text(Str::info_code)) + L" " + code_value);
        const auto lines = address_lines();
        for (std::size_t i = 0; i < address.size(); ++i) {
            const std::wstring value =
                i < lines.size() ? lines[i] : (i == 0 ? std::wstring(ui::text(Str::addresses_none)) : std::wstring());
            set_text(address[i], value.empty() ? std::wstring() : std::wstring(ui::text(Str::info_addresses)) + L" " + value);
        }
        for (const auto& controls : devices) {
            const auto* found = device(controls.id);
            if (!found) continue;
            const auto shown_name = device_name(*found);
            set_text(controls.more, std::wstring(ui::text(Str::row_more_name)) + L" " + shown_name);
            for (std::size_t k = 0; k < host_device_switches; ++k)
                set_text(controls.toggle[k],
                         switch_name(field_label[k], shown_name, field_value(*found, k)) +
                             // M3: its own choice, and that it does not apply now.
                             (k == 2 && !state->audio ? std::wstring(ui::text(Str::sound_off_qualifier))
                              : k == 3 && !found->allow_input ? std::wstring(ui::text(Str::clipboard_off_qualifier))
                                                              : std::wstring()));
            // A device's 聲音 applies only while 分享系統聲音 is on.
            EnableWindow(controls.toggle[2], state->audio);
            // Its 剪貼簿 only while it may use the keyboard and mouse.
            EnableWindow(controls.toggle[3], found->allow_input);
        }
        set_text(audio, switch_name(Str::share_system_audio, L"", running() && state->audio));
        set_text(audio_update, std::wstring(ui::text(Str::host_update_service)));
        const auto* panel_for = panel == Panel::closed ? nullptr : device(panel_device);
        set_text(heading, panel_for ? device_name(*panel_for) : std::wstring());
        set_text(panel_text, panel_message);
        set_text(label, std::wstring(ui::text(Str::rename_label)));
        set_text(save, std::wstring(ui::text(Str::rename_save)));
        set_text(close, std::wstring(ui::text(Str::pairing_close)));
        set_text(remove, std::wstring(ui::text(Str::remove_device)));
        set_text(cancel, std::wstring(ui::text(Str::pairing_cancel)));
        set_text(confirm, std::wstring(ui::text(Str::remove_action)));
    }

    // The device controls follow the service's list: the same devices keep
    // their controls (and the focus); otherwise they are made again in the
    // list's order, between this computer's lines and 分享系統聲音, so the
    // tab order stays the visual order.
    void rebuild_devices() {
        std::vector<std::string> ids;
        if (running())
            for (const auto& found : state->devices) ids.push_back(rwn::transport::pairing_id(found.tag));
        if (std::ranges::equal(ids, devices, {}, {}, &DeviceControls::id)) return;
        const HWND focused = GetFocus();
        std::optional<std::pair<std::string, int>> focus;  // (device, slot: 0 ⋯, then the switches)
        std::size_t focus_index{};
        for (std::size_t i = 0; i < devices.size(); ++i) {
            const bool here = devices[i].more == focused || std::ranges::find(devices[i].toggle, focused) != devices[i].toggle.end();
            if (!here) continue;
            int slot = 0;
            for (std::size_t k = 0; k < host_device_switches; ++k)
                if (devices[i].toggle[k] == focused) slot = static_cast<int>(k) + 1;
            focus = std::pair{devices[i].id, slot};
            focus_index = i;
        }
        for (const auto& controls : devices) {
            DestroyWindow(controls.more);
            for (const auto handle : controls.toggle) DestroyWindow(handle);
        }
        devices.clear();
        HWND after = address.back();
        const auto chain = [&](const HWND handle) {
            if (!handle) return;
            SetWindowPos(handle, after, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            after = handle;
        };
        for (std::size_t i = 0; i < ids.size(); ++i) {
            DeviceControls controls;
            controls.id = ids[i];
            const int base = device_first_id + device_stride * static_cast<int>(i);
            controls.more = button(base);
            chain(controls.more);
            for (std::size_t k = 0; k < host_device_switches; ++k) {
                controls.toggle[k] = button(base + 1 + static_cast<int>(k));
                chain(controls.toggle[k]);
            }
            devices.push_back(std::move(controls));
        }
        if (!focus) return;
        // The same device's control; a removed device's neighbour.
        if (const auto at = index_of(focus->first))
            pending_focus = focus->second == 0 ? devices[*at].more
                                               : devices[*at].toggle[static_cast<std::size_t>(focus->second - 1)];
        else if (!devices.empty())
            pending_focus = devices[std::min(focus_index, devices.size() - 1)].more;
        else
            pending_focus = hosting;
    }

    void focus_now(const HWND target) const {
        if (target && shown(target) && IsWindowEnabled(target)) SetFocus(target);
    }

    // After the state changed: controls, texts, layout, then the focus.
    void restate() {
        if (panel != Panel::closed && !device(panel_device)) {
            // The device is gone (removed elsewhere): nothing left to edit.
            panel = Panel::closed;
            panel_message.clear();
            pending_focus = hosting;
        }
        rebuild_devices();
        sync_texts();
        changed();
        if (pending_focus) {
            focus_now(pending_focus);
            pending_focus = nullptr;
        }
    }

    void set_panel(const Panel next, std::wstring text) {
        const bool moved = next != panel;
        panel = next;
        panel_message = std::move(text);
        sync_texts();
        changed();
        if (!moved) return;
        switch (panel) {
        case Panel::edit: focus_now(edit); break;
        case Panel::confirm: focus_now(cancel); break;  // never 移除
        case Panel::closed:
            if (const auto at = index_of(panel_device))
                focus_now(devices[*at].more);
            else
                focus_now(hosting);
            break;
        }
    }

    void enqueue(Job job) {
        if (!worker) return;
        ++pending;
        if (job.kind != Job::Kind::refresh) ++changes_pending;
        if (job.kind == Job::Kind::install) ++installs_pending;
        {
            const std::lock_guard lock(worker->mutex);
            worker->jobs.push_back(std::move(job));
        }
        worker->wake.notify_one();
    }

    // One management command; the tab changes only from the list after it.
    void change(std::function<bool(HostAdminClient&)> command, const Follow follow = Follow::none,
                std::string device_id = {}) {
        if (changes_pending > 0) return;  // one change at a time
        enqueue({.kind = Job::Kind::change, .change = std::move(command), .follow = follow, .device = std::move(device_id)});
    }

    void take(Result result) {
        --pending;
        if (result.kind != Job::Kind::refresh) --changes_pending;
        if (result.kind == Job::Kind::install) --installs_pending;
        answered = true;
        unreadable = !result.state;
        state = std::move(result.state);  // nothing of an unusable answer is kept
        computer_name = std::move(result.computer_name);
        addresses = std::move(result.addresses);
        if (result.kind == Job::Kind::install) {
            switch (result.install) {
            case InstallResult::installed: notice.clear(); break;
            case InstallResult::declined: notice = ui::text(Str::install_declined); break;
            case InstallResult::failed: notice = ui::text(Str::install_failed); break;
            case InstallResult::unavailable: notice = ui::text(Str::install_unavailable); break;
            }
        } else if (result.kind == Job::Kind::change && result.follow == Follow::rename && panel == Panel::edit) {
            if (!result.accepted) {
                panel_message = ui::text(Str::change_refused);
                restate();
                return;
            }
            panel = Panel::closed;
            panel_message.clear();
            notice.clear();
            restate();
            if (const auto at = index_of(result.device)) focus_now(devices[*at].more);
            return;
        } else if (result.kind == Job::Kind::change && result.follow == Follow::remove) {
            const auto old = index_of(result.device);
            panel = Panel::closed;
            panel_message.clear();
            notice = result.accepted ? std::wstring() : std::wstring(ui::text(Str::change_refused));
            restate();
            // The device's ⋯ (still there), its neighbour, or the switch above.
            if (const auto at = index_of(result.device))
                focus_now(devices[*at].more);
            else if (!devices.empty())
                focus_now(devices[std::min(old.value_or(0), devices.size() - 1)].more);
            else
                focus_now(hosting);
            return;
        } else if (result.kind == Job::Kind::change) {
            notice = result.accepted ? std::wstring() : std::wstring(ui::text(Str::change_refused));
        }
        restate();
    }

    [[nodiscard]] bool active() const {
        return options.active ? options.active() : IsWindowVisible(options.viewport) != FALSE;
    }
};

HostTab::HostTab(Options options) : state_(std::make_unique<State>()) {
    auto& s = *state_;
    s.options = std::move(options);
    // A probe without a transport sees a missing service and never reaches
    // the SCM or the pipe; without an installer it installs nothing.
    HostAdminTransport transport;
    if (s.options.transport)
        transport = *s.options.transport;
    else if (s.options.probe)
        transport = {.status = [] { return ServiceStatus::missing; },
                     .send = [](std::string_view) -> std::string { throw std::runtime_error("probe"); }};
    else
        transport = system_host_admin_transport();
    ServiceInstaller install = s.options.install;
    if (!install && !s.options.probe)
        install = [root = s.options.data_root](const HWND owner, const std::atomic_bool& cancelled) {
            return launch_service_install(owner, cancelled, root);
        };
    if (!install) install = [](HWND, const std::atomic_bool&) { return InstallResult::unavailable; };
    std::function<std::vector<LocalAddress>()> addresses = s.options.addresses;
    if (!addresses) {
        if (s.options.probe) addresses = [] { return std::vector<LocalAddress>{}; };
        else addresses = local_ipv4_addresses;
    }
    std::function<std::wstring()> computer_name = s.options.computer_name;
    if (!computer_name) computer_name = this_computer_name;

    // The controls (hidden until the tab shows), in visual order.
    s.hosting = s.button(hosting_id);
    s.retry = s.button(retry_id);
    s.message = s.text_control(message_id);
    s.notice_text = s.text_control(notice_id);
    s.name = s.text_control(name_id);
    s.code = s.text_control(code_id);
    for (std::size_t i = 0; i < s.address.size(); ++i)
        s.address[i] = s.text_control(address_first_id + static_cast<int>(i));
    s.audio = s.button(audio_id);
    s.audio_update = s.text_control(audio_update_id);
    s.heading = s.text_control(panel_heading_id);
    s.panel_text = s.text_control(panel_message_id);
    const auto instance = GetModuleHandleW(nullptr);
    // The label just before the field names it for assistive technology.
    s.label = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | SS_LEFT | SS_NOPREFIX, 0, 0, 1, 1, s.options.viewport,
                              reinterpret_cast<HMENU>(static_cast<INT_PTR>(panel_label_id)), instance, nullptr);
    s.edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL, 0, 0, 1, 1,
                             s.options.viewport, reinterpret_cast<HMENU>(static_cast<INT_PTR>(edit_id)), instance,
                             nullptr);
    if (s.edit) SendMessageW(s.edit, EM_LIMITTEXT, 256, 0);  // the 64-byte rule is checked on 儲存
    s.save = s.button(save_id);
    s.close = s.button(close_id);
    s.remove = s.button(remove_id);
    s.cancel = s.button(cancel_id);
    s.confirm = s.button(confirm_id);
    s.sync_texts();

    s.worker = std::make_shared<Worker>();
    s.worker->transport = std::move(transport);
    s.worker->install = std::move(install);
    s.worker->addresses = std::move(addresses);
    s.worker->computer_name = std::move(computer_name);
    s.worker->viewport = s.options.viewport;
    platform::windows::start_detached([worker = s.worker] { worker->run(); });
    if (!s.options.probe && s.options.viewport) SetTimer(s.options.viewport, timer_id, refresh_ms, nullptr);
}

HostTab::~HostTab() {
    auto& s = *state_;
    if (s.options.viewport && IsWindow(s.options.viewport)) KillTimer(s.options.viewport, timer_id);
    if (!s.worker) return;
    {
        const std::lock_guard lock(s.worker->mutex);
        s.worker->stop = true;
        s.worker->jobs.clear();
    }
    s.worker->cancelled = true;
    s.worker->wake.notify_all();
    // A request in flight finishes on its own (the worker is shared with it).
    std::unique_lock lock(s.worker->mutex);
    s.worker->wake.wait(lock, [&] { return s.worker->ended || s.worker->running; });
}

void HostTab::refresh() {
    auto& s = *state_;
    if (s.pending > 0) return;  // an answer with the fresh state is coming already
    s.enqueue({});
}

bool HostTab::busy() const { return state_->pending > 0; }
bool HostTab::installing() const { return state_->installs_pending > 0; }
HostTab::View HostTab::view() const { return state_->view(); }
const std::optional<HostState>& HostTab::state() const { return state_->state; }

int HostTab::layout(const Scale scale, const int width, const int scroll, const bool visible) {
    auto& s = *state_;
    s.scale = scale;
    const auto shape = s.shape(scale, width);
    s.list = layout_host_tab(shape, scale, width);
    s.panel_layout = layout_host_panel(scale, width, s.panel_lines(scale, width));
    const int room = scale.px(focus_room_dip);
    const auto place = [&](const HWND handle, const RECT content, const bool show, const int grow) {
        if (!handle) return;
        const auto at = grown(shifted(content, 0, -scroll), grow);
        SetWindowPos(handle, nullptr, at.left, at.top, at.right - at.left, at.bottom - at.top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        if (shown(handle) != show) ShowWindow(handle, show ? SW_SHOWNA : SW_HIDE);
    };
    const RECT nowhere{0, 0, 1, 1};
    const auto& l = s.list;
    const bool main = visible && s.panel == Panel::closed;
    place(s.hosting, l.hosting_toggle, main, room);
    place(s.retry, shape.retry ? l.retry : nowhere, main && shape.retry, room);
    place(s.message, l.message, main, 0);
    place(s.notice_text, shape.notice ? l.notice : nowhere, main && shape.notice, 0);
    place(s.name, joined(l.name_label, l.name_value), main, 0);
    place(s.code, shape.code ? joined(l.code_label, l.code_value) : nowhere, main && shape.code, 0);
    for (std::size_t i = 0; i < s.address.size(); ++i) {
        const bool line = i < l.addresses.size();
        const RECT rect = line ? RECT{l.addresses_label.left, l.addresses[i].top, l.addresses[i].right,
                                      l.addresses[i].bottom}
                               : nowhere;
        place(s.address[i], rect, main && line, 0);
    }
    for (std::size_t i = 0; i < s.devices.size(); ++i) {
        const bool row = i < l.devices.size();
        place(s.devices[i].more, row ? l.devices[i].more : nowhere, main && row, room);
        for (std::size_t k = 0; k < host_device_switches; ++k)
            place(s.devices[i].toggle[k], row ? l.devices[i].toggle[k] : nowhere, main && row, room);
    }
    // M6: an older service without `audio`: no switch, 請更新主機服務 instead.
    const bool audio_switch = shape.audio && s.state && s.state->audio_supported;
    const bool audio_update = shape.audio && !audio_switch;
    place(s.audio, audio_switch ? l.audio_toggle : nowhere, main && audio_switch, room);
    place(s.audio_update, audio_update ? l.audio_detail : nowhere, main && audio_update, 0);
    const auto& p = s.panel_layout;
    const bool editing = visible && s.panel == Panel::edit;
    const bool confirming = visible && s.panel == Panel::confirm;
    place(s.heading, p.heading, editing || confirming, 0);
    place(s.panel_text, p.message, (editing || confirming) && !s.panel_message.empty(), 0);
    place(s.label, p.label, editing, 0);
    place(s.edit, p.edit, editing, 0);
    place(s.save, p.save, editing, room);
    place(s.close, p.close, editing, room);
    place(s.remove, p.remove, editing, room);
    place(s.cancel, p.close, confirming, room);
    place(s.confirm, p.remove, confirming, room);
    const auto font = ui::font(scale, 14, FW_NORMAL);
    for (const auto handle : {s.label, s.edit})
        if (handle && reinterpret_cast<HFONT>(SendMessageW(handle, WM_GETFONT, 0, 0)) != font)
            SendMessageW(handle, WM_SETFONT, reinterpret_cast<WPARAM>(font), FALSE);
    return s.panel == Panel::closed ? l.height : p.height;
}

void HostTab::paint(const HDC dc, const Scale scale, const ui::Theme& theme, const int width, const int scroll) const {
    const auto& s = *state_;
    const auto at = [&](const RECT& r) { return shifted(r, 0, -scroll); };
    if (s.panel != Panel::closed) {
        // The card; its text is drawn by the panel's STATICs (draw_item).
        ui::draw_card(dc, at(layout_host_panel(scale, width, s.panel_lines(scale, width)).card), theme, scale);
        return;
    }
    const auto shape = s.shape(scale, width);
    const auto l = layout_host_tab(shape, scale, width);
    const auto heading_font = ui::font(scale, 16, FW_SEMIBOLD);
    const auto body_font = ui::font(scale, 14, FW_NORMAL);
    ui::draw_text(dc, at(l.hosting_title), ui::text(Str::allow_remote), heading_font, theme.text);
    ui::draw_card(dc, at(l.status_card), theme, scale);
    // The state: a dot and, always, its label (never colour alone).
    const auto v = s.view();
    const COLORREF color = v == View::on           ? theme.online_text
                           : v == View::unreadable ? theme.error_text
                           : v == View::checking   ? theme.muted
                                                   : theme.offline_text;
    ui::draw_status_dot(dc, at(l.status_dot), color);
    ui::draw_text(dc, at(l.status_label), ui::text(State::state_label(v)), ui::font(scale, ui::FontRole::caption), color);
    ui::draw_text(dc, at(l.trusted_heading), ui::text(Str::trusted_devices), heading_font, theme.text);
    ui::draw_card(dc, at(l.trusted_card), theme, scale);
    if (l.devices.empty()) {
        RECT inner = at(l.trusted_card);
        InflateRect(&inner, -scale.px(card_padding_dip), -scale.px(8));
        draw_wrapped(dc, inner, ui::text(s.running() ? Str::trusted_empty : Str::trusted_unavailable), body_font,
                     theme.muted);
    }
    const auto name_font = row_name_font(scale);
    for (std::size_t i = 0; s.running() && i < l.devices.size() && i < s.state->devices.size(); ++i) {
        const auto& d = l.devices[i];
        if (i > 0) {
            const RECT divider{d.block.left + scale.px(card_padding_dip), d.block.top,
                               d.block.right - scale.px(card_padding_dip), d.block.top + std::max(1, scale.px(1))};
            fill(dc, at(divider), theme.border);
        }
        const auto name = device_name(s.state->devices[i]);
        ui::draw_text(dc, at(d.name), ellipsize(dc, name_font, name, d.name.right - d.name.left), name_font, theme.text);
        for (std::size_t k = 0; k < host_device_switches; ++k)
            ui::draw_text(dc, at(d.label[k]), ui::text(field_label[k]), body_font,
                          (k == 2 && !s.state->audio) || (k == 3 && !s.state->devices[i].allow_input) ? theme.muted
                                                                                                       : theme.text);
    }
    if (shape.audio) {
        ui::draw_card(dc, at(l.audio_card), theme, scale);
        ui::draw_text(dc, at(l.audio_title), ui::text(Str::share_system_audio), name_font, theme.text);
        if (s.state->audio_supported)  // M6: else the 請更新主機服務 text control
            draw_wrapped(dc, at(l.audio_detail), ui::text(s.state->audio ? Str::audio_on_detail : Str::audio_off_detail),
                         ui::font(scale, ui::FontRole::caption), theme.muted);
    }
}

bool HostTab::draw_item(const DRAWITEMSTRUCT& item, const Scale scale, const ui::Theme& theme) const {
    const auto& s = *state_;
    const auto id = static_cast<int>(item.CtlID);
    const auto body_font = ui::font(scale, 14, FW_NORMAL);
    if (item.CtlType == ODT_STATIC) {
        const bool address_line =
            id >= address_first_id && id < address_first_id + static_cast<int>(maximum_shown_addresses);
        const bool ours = id == message_id || id == notice_id || id == name_id || id == code_id || address_line ||
                          id == panel_heading_id || id == panel_message_id || id == audio_update_id;
        if (!ours) return false;
        fill(item.hDC, item.rcItem, theme.surface);
        const auto shown_text = window_text(item.hwndItem);
        const int width = item.rcItem.right - item.rcItem.left;
        if (id == audio_update_id) {
            draw_wrapped(item.hDC, item.rcItem, shown_text, ui::font(scale, ui::FontRole::caption), theme.text);
        } else if (id == panel_heading_id) {
            const auto font = ui::font(scale, 16, FW_SEMIBOLD);
            ui::draw_text(item.hDC, item.rcItem, ellipsize(item.hDC, font, shown_text, width), font, theme.text);
        } else if (id == message_id) {
            draw_wrapped(item.hDC, item.rcItem, shown_text, body_font,
                         s.view() == View::unreadable ? theme.error_text : theme.text);
        } else if (id == notice_id || id == panel_message_id) {
            const bool working = shown_text == ui::text(Str::install_running) || shown_text == ui::text(Str::remove_confirm);
            draw_wrapped(item.hDC, item.rcItem, shown_text, body_font, working ? theme.text : theme.error_text);
        } else {
            // "名稱 DESKTOP-PC": the label (the first address line only), then the value.
            const Str label = id == name_id ? Str::info_name : id == code_id ? Str::info_code : Str::info_addresses;
            const std::wstring prefix = std::wstring(ui::text(label)) + L" ";
            const auto value = shown_text.starts_with(prefix) ? shown_text.substr(prefix.size()) : shown_text;
            const int split = std::min(static_cast<int>(item.rcItem.right),
                                       static_cast<int>(item.rcItem.left) + scale.px(info_label_dip + 8));
            if (id <= address_first_id)
                ui::draw_text(item.hDC, {item.rcItem.left, item.rcItem.top, split - scale.px(8), item.rcItem.bottom},
                              ui::text(label), body_font, theme.muted);
            ui::draw_text(item.hDC, {split, item.rcItem.top, item.rcItem.right, item.rcItem.bottom}, value, body_font,
                          theme.text);
        }
        return true;
    }
    if (item.CtlType != ODT_BUTTON) return false;
    RECT visual = item.rcItem;
    InflateRect(&visual, -scale.px(focus_room_dip), -scale.px(focus_room_dip));
    const bool focused = (item.itemState & ODS_FOCUS) != 0 && (item.itemState & ODS_NOFOCUSRECT) == 0;
    const bool disabled = (item.itemState & ODS_DISABLED) != 0;
    const bool device_control = id >= device_first_id && id < device_first_id + device_stride * static_cast<int>(s.devices.size());
    // The switches.
    std::optional<bool> on;
    COLORREF behind = theme.surface;
    if (id == hosting_id) {
        on = s.view() == View::on;
        behind = theme.background;
    } else if (id == audio_id) {
        on = s.running() && s.state->audio;
    } else if (device_control && (id - device_first_id) % device_stride != 0) {
        const auto* found = s.device(s.devices[static_cast<std::size_t>((id - device_first_id) / device_stride)].id);
        on = found && field_value(*found, static_cast<std::size_t>((id - device_first_id) % device_stride - 1));
    }
    if (on) {
        fill(item.hDC, item.rcItem, behind);
        ui::draw_toggle(item.hDC, visual, *on, focused, disabled, theme, scale);
        return true;
    }
    std::wstring_view label;
    auto kind = ui::ButtonKind::secondary;
    if (id == retry_id) {
        label = ui::text(Str::host_retry);
    } else if (device_control) {
        label = ui::text(Str::row_more);
    } else if (id == save_id) {
        label = ui::text(Str::rename_save);
        kind = ui::ButtonKind::primary;
    } else if (id == close_id) {
        label = ui::text(Str::pairing_close);
    } else if (id == remove_id) {
        label = ui::text(Str::remove_device);
    } else if (id == cancel_id) {
        label = ui::text(Str::pairing_cancel);
    } else if (id == confirm_id) {
        label = ui::text(Str::remove_action);
        kind = ui::ButtonKind::danger;
    } else {
        return false;
    }
    fill(item.hDC, item.rcItem, behind);
    const ui::ButtonState state{
        .hot = false, .pressed = (item.itemState & ODS_SELECTED) != 0, .disabled = disabled, .focused = focused};
    ui::draw_button(item.hDC, visual, label, kind, state, theme, scale);
    return true;
}

std::optional<RECT> HostTab::content_rect_of(const HWND child) const {
    const auto& s = *state_;
    if (!child) return std::nullopt;
    const int room = s.scale.px(focus_room_dip);
    const auto& l = s.list;
    const auto& p = s.panel_layout;
    if (child == s.hosting) return joined(l.hosting_title, grown(l.hosting_toggle, room));
    if (child == s.retry) return grown(l.retry, room);
    if (child == s.audio) return l.audio_card;
    if (child == s.edit || child == s.save) return joined(p.label, grown(p.save, room));
    if (child == s.close || child == s.cancel) return grown(p.close, room);
    if (child == s.remove || child == s.confirm) return grown(p.remove, room);
    for (std::size_t i = 0; i < s.devices.size() && i < l.devices.size(); ++i) {
        const auto& d = l.devices[i];
        if (child == s.devices[i].more) return joined(d.name, grown(d.more, room));
        for (std::size_t k = 0; k < host_device_switches; ++k)
            if (child == s.devices[i].toggle[k]) return joined(d.label[k], grown(d.toggle[k], room));
    }
    return std::nullopt;
}

bool HostTab::handle(const UINT message, const WPARAM wparam, const LPARAM lparam, LRESULT* result) {
    auto& s = *state_;
    if (result) *result = 0;
    if (message == WM_COMMAND) {
        const int id = LOWORD(wparam);
        const auto from = reinterpret_cast<HWND>(lparam);
        // Only a click on the control itself (mouse or Space) acts; Enter
        // (the dialog manager's IDOK) never reaches an action here.
        if (HIWORD(wparam) != BN_CLICKED || !from) return false;
        if (id == hosting_id && from == s.hosting) toggle_hosting();
        else if (id == retry_id && from == s.retry) retry();
        else if (id == audio_id && from == s.audio) toggle_audio();
        else if (id == save_id && from == s.save) save_name();
        else if (id == close_id && from == s.close) close_panel();
        else if (id == remove_id && from == s.remove) ask_remove();
        else if (id == cancel_id && from == s.cancel) close_panel();
        else if (id == confirm_id && from == s.confirm) confirm_remove();
        else if (id >= device_first_id && id < device_first_id + device_stride * static_cast<int>(s.devices.size())) {
            const auto index = static_cast<std::size_t>((id - device_first_id) / device_stride);
            const auto slot = (id - device_first_id) % device_stride;
            const auto& controls = s.devices[index];
            if (slot == 0 && from == controls.more)
                open_device(index);
            else if (slot > 0 && from == controls.toggle[static_cast<std::size_t>(slot - 1)])
                toggle_device(index, static_cast<Field>(slot - 1));
            else
                return false;
        } else {
            return false;
        }
        return true;
    }
    if (message == result_message) {
        if (!s.worker) return true;
        std::deque<Result> ready;
        {
            const std::lock_guard lock(s.worker->mutex);
            ready.swap(s.worker->results);
        }
        for (auto& answer : ready) s.take(std::move(answer));
        return true;
    }
    if (message == WM_TIMER && wparam == timer_id) {
        // Re-read only while the tab shows, never over a pending request or an open panel.
        if (s.active() && s.panel == Panel::closed) refresh();
        return true;
    }
    return false;
}

void HostTab::toggle_hosting() {
    auto& s = *state_;
    const auto v = s.view();
    if (s.changes_pending > 0) return;
    if (v == View::missing || v == View::stopped) {
        // R4.4: the elevated install of the installed agent, once at a time.
        // Stopped or disabled (Task 4 M4): the same install repairs the
        // service (re-registers it automatic) and starts it.
        s.notice = ui::text(Str::install_running);
        s.enqueue({.kind = Job::Kind::install, .change = {}, .follow = Follow::none, .device = {}});
        s.restate();
        return;
    }
    if (v != View::off && v != View::on) return;
    const bool next = v == View::off;
    s.change([next](HostAdminClient& client) { return client.hosting(next); });
}

void HostTab::retry() {
    auto& s = *state_;
    if (s.changes_pending > 0) return;
    if (!s.notice.empty()) {
        s.notice.clear();
        s.restate();
    }
    refresh();
}

void HostTab::toggle_audio() {
    auto& s = *state_;
    if (s.state && !s.state->audio_supported) return;  // M6
    if (!s.running()) return;
    const bool next = !s.state->audio;
    s.change([next](HostAdminClient& client) { return client.audio(next); });
}

void HostTab::toggle_device(const std::size_t index, const Field field) {
    auto& s = *state_;
    if (index >= s.devices.size()) return;
    const auto* found = s.device(s.devices[index].id);
    if (!found || (field == Field::allow_audio && !s.state->audio) ||
        (field == Field::allow_clipboard && !found->allow_input))
        return;
    const auto slot = static_cast<std::size_t>(field);
    const bool next = !field_value(*found, slot);
    s.change([id = s.devices[index].id, name = field_name[slot], next](HostAdminClient& client) {
        return client.set(id, name, next);
    });
}

void HostTab::open_device(const std::size_t index) {
    auto& s = *state_;
    if (index >= s.devices.size() || s.panel != Panel::closed) return;
    const auto* found = s.device(s.devices[index].id);
    if (!found) return;
    s.panel_device = s.devices[index].id;
    if (s.edit) SetWindowTextW(s.edit, wide_of(found->name).value_or(std::wstring()).c_str());
    s.set_panel(Panel::edit, {});
}

void HostTab::save_name() {
    auto& s = *state_;
    if (s.panel != Panel::edit || !s.edit || s.changes_pending > 0) return;
    auto typed = window_text(s.edit);
    while (!typed.empty() && iswspace(typed.front())) typed.erase(typed.begin());
    while (!typed.empty() && iswspace(typed.back())) typed.pop_back();
    const auto name = utf8_of(typed);
    if (!name || !rwn::host::valid_device_name(*name)) {
        // Refused here: nothing is sent.
        s.set_panel(Panel::edit, std::wstring(ui::text(Str::name_invalid)));
        return;
    }
    if (!s.panel_message.empty()) s.set_panel(Panel::edit, {});
    s.change([id = s.panel_device, value = *name](HostAdminClient& client) { return client.rename(id, value); },
             Follow::rename, s.panel_device);
}

void HostTab::ask_remove() {
    auto& s = *state_;
    if (s.panel != Panel::edit || s.changes_pending > 0) return;
    // R4.2: nothing is sent until 移除 in the confirmation.
    s.set_panel(Panel::confirm, std::wstring(ui::text(Str::remove_confirm)));
}

void HostTab::confirm_remove() {
    auto& s = *state_;
    if (s.panel != Panel::confirm) return;
    s.change([id = s.panel_device](HostAdminClient& client) { return client.remove(id); }, Follow::remove,
             s.panel_device);
}

void HostTab::close_panel() {
    auto& s = *state_;
    if (s.panel == Panel::closed || s.changes_pending > 0) return;
    s.set_panel(Panel::closed, {});
}

HostTab::Panel HostTab::panel() const { return state_->panel; }
std::wstring HostTab::status_message() const { return std::wstring(ui::text(State::state_message(state_->view()))); }
std::wstring HostTab::notice() const { return state_->notice; }
std::wstring HostTab::panel_message() const { return state_->panel_message; }

HWND HostTab::control(const int id) const {
    const auto& s = *state_;
    if (id >= address_first_id && id < address_first_id + static_cast<int>(maximum_shown_addresses))
        return s.address[static_cast<std::size_t>(id - address_first_id)];
    switch (id) {
    case hosting_id: return s.hosting;
    case retry_id: return s.retry;
    case message_id: return s.message;
    case notice_id: return s.notice_text;
    case name_id: return s.name;
    case code_id: return s.code;
    case audio_id: return s.audio;
    case audio_update_id: return s.audio_update;
    case panel_heading_id: return s.heading;
    case panel_message_id: return s.panel_text;
    case panel_label_id: return s.label;
    case edit_id: return s.edit;
    case save_id: return s.save;
    case close_id: return s.close;
    case remove_id: return s.remove;
    case cancel_id: return s.cancel;
    case confirm_id: return s.confirm;
    default: return nullptr;
    }
}

std::size_t HostTab::device_count() const { return state_->devices.size(); }

std::array<HWND, 1 + host_device_switches> HostTab::device_controls(const std::size_t device) const {
    const auto& s = *state_;
    if (device >= s.devices.size()) return {};
    const auto& controls = s.devices[device];
    return {controls.more, controls.toggle[0], controls.toggle[1], controls.toggle[2], controls.toggle[3]};
}

std::vector<HWND> HostTab::controls() const {
    const auto& s = *state_;
    std::vector<HWND> out{s.hosting, s.retry, s.message, s.notice_text, s.name, s.code};
    out.insert(out.end(), s.address.begin(), s.address.end());
    for (const auto& controls : s.devices) {
        out.push_back(controls.more);
        out.insert(out.end(), controls.toggle.begin(), controls.toggle.end());
    }
    for (const auto handle :
         {s.audio, s.audio_update, s.heading, s.panel_text, s.label, s.edit, s.save, s.close, s.remove, s.cancel,
          s.confirm})
        out.push_back(handle);
    return out;
}

}  // namespace rwn::app
