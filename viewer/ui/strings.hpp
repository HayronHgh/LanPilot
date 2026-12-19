// Every user-visible string of the unified LanPilot UI, in zh-TW and en.
// "{0}" marks the single runtime slot (a device name); see rwn::ui::format.
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace rwn::ui {

enum class Str : std::uint16_t {
    tab_connect,
    tab_this,
    section_my_devices,
    section_nearby,
    add_by_address,
    connect,
    pair,
    allow_remote,
    trusted_devices,
    always_accept,
    keyboard_mouse,
    sound,
    share_system_audio,
    consent_title,
    consent_deny,
    consent_accept,
    consent_always,
    controlled_bar,
    controlled_disconnect,
    pairing_match,
    pairing_cancel,
    tray_quit,
    app_title,
    tray_open,
    status_online,
    status_offline,
    status_error,
    status_nearby,
    devices_empty,
    launch_bootstrap_missing,
    launch_check_failed,
    launch_runtime_missing,
    // Task 3: the 連到其他電腦 tab.
    tab_selected,
    device_mac,
    status_paired,
    nearby_empty,
    hosts_unreadable,
    detail_tailscale,
    row_more,
    row_more_name,
    diagnostics,
    pairing_title,
    address_label,
    pairing_connecting,
    pairing_compare,
    pairing_countdown,
    pairing_waiting_peer,
    pairing_failed,
    pairing_refused,
    pairing_not_found,
    pairing_malformed,
    pairing_close,
    unnamed_device,
    status_separator,
    // Task 4: the 這台電腦 tab.
    host_state_checking,
    host_state_missing,
    host_state_stopped,
    host_state_unreadable,
    host_state_off,
    host_state_on,
    host_checking,
    host_missing,
    host_stopped,
    host_unreadable,
    host_off,
    host_on,
    host_retry,
    install_running,
    install_declined,
    install_failed,
    install_unavailable,
    change_refused,
    info_name,
    info_code,
    info_addresses,
    addresses_none,
    trusted_empty,
    trusted_unavailable,
    audio_on_detail,
    audio_off_detail,
    toggle_on,
    toggle_off,
    rename_label,
    rename_save,
    remove_device,
    remove_confirm,
    remove_action,
    name_invalid,
    host_state_refused,
    host_refused,
    sound_off_qualifier,
    // Task 5: the consent prompt and the controlled bar.
    consent_mode_input,
    consent_mode_view,
    pairing_request_title,
    consent_countdown,
    controlled_elapsed,
    count_
};

struct StringEntry {
    Str key;
    std::wstring_view zh_tw;
    std::wstring_view en;
};

inline constexpr std::size_t string_count = static_cast<std::size_t>(Str::count_);

// Order must follow enum Str; verified at compile time below.
inline constexpr std::array<StringEntry, string_count> string_table{{
    {Str::tab_connect, L"連到其他電腦", L"Connect to other computers"},
    {Str::tab_this, L"這台電腦", L"This computer"},
    {Str::section_my_devices, L"我的裝置", L"My devices"},
    {Str::section_nearby, L"附近的裝置", L"Nearby devices"},
    {Str::add_by_address, L"＋ 用位址新增（LAN 或 Tailscale）", L"+ Add by address (LAN or Tailscale)"},
    {Str::connect, L"連線", L"Connect"},
    {Str::pair, L"配對", L"Pair"},
    {Str::allow_remote, L"允許遠端控制", L"Allow remote control"},
    {Str::trusted_devices, L"信任的裝置", L"Trusted devices"},
    {Str::always_accept, L"一律接受", L"Always accept"},
    {Str::keyboard_mouse, L"鍵鼠", L"Keyboard and mouse"},
    {Str::sound, L"聲音", L"Sound"},
    {Str::share_system_audio, L"分享系統聲音", L"Share system sound"},
    {Str::consent_title, L"{0} 想要控制這台電腦", L"{0} wants to control this computer"},
    {Str::consent_deny, L"拒絕", L"Deny"},
    {Str::consent_accept, L"接受", L"Accept"},
    {Str::consent_always, L"以後這台一律接受", L"Always accept this device"},
    {Str::controlled_bar, L"正在被 {0} 控制", L"Being controlled by {0}"},
    {Str::controlled_disconnect, L"中斷", L"Disconnect"},
    {Str::pairing_match, L"相符，配對", L"Match, pair"},
    {Str::pairing_cancel, L"取消", L"Cancel"},
    {Str::tray_quit, L"結束 LanPilot", L"Quit LanPilot"},
    {Str::app_title, L"LanPilot", L"LanPilot"},
    {Str::tray_open, L"開啟 LanPilot", L"Open LanPilot"},
    {Str::status_online, L"線上", L"Online"},
    {Str::status_offline, L"離線", L"Offline"},
    {Str::status_error, L"錯誤", L"Error"},
    {Str::status_nearby, L"附近", L"Nearby"},
    {Str::devices_empty, L"還沒有裝置", L"No devices yet"},
    // LanPilot.exe's message boxes when the app cannot open (product_launcher.cpp).
    {Str::launch_bootstrap_missing, L"LanPilot 無法啟動：安裝的啟動程式遺失或無法使用。你儲存的連線與身分沒有被更動。",
     L"LanPilot could not start. Its installed bootstrap is missing or unavailable. Your saved connection and identity were not replaced."},
    {Str::launch_check_failed, L"LanPilot 無法啟動：安裝檢查未通過（未完成的更新無法復原，或程式檔案已被更改）。請重新執行 LanPilot 安裝程式。你儲存的連線與身分沒有被更動。",
     L"LanPilot could not start. Its installation check failed: an unfinished update could not be recovered, or program files were changed. Run the LanPilot installer again. Your saved connection and identity were not replaced."},
    {Str::launch_runtime_missing, L"LanPilot 無法啟動：安裝尚未完成。請重新執行 LanPilot 安裝程式。你儲存的連線與身分沒有被更動。",
     L"LanPilot could not start. Its installation is not complete. Run the LanPilot installer again. Your saved connection and identity were not replaced."},
    // The 連到其他電腦 tab (app_connect_tab.cpp). tab_selected is the selected
    // tab's accessible name.
    {Str::tab_selected, L"{0}（已選取）", L"{0} (selected)"},
    {Str::device_mac, L"Mac", L"Mac"},
    {Str::status_paired, L"已配對", L"Paired"},
    {Str::nearby_empty, L"附近沒有找到其他 LanPilot 電腦", L"No other LanPilot computers found nearby"},
    {Str::hosts_unreadable, L"無法讀取已配對的裝置清單", L"The list of paired devices could not be read"},
    {Str::detail_tailscale, L"{0}（Tailscale）", L"{0} (Tailscale)"},
    // The "⋯" (more) button shows U+2026: Segoe UI has no U+22EF glyph.
    {Str::row_more, L"\u2026", L"\u2026"},
    {Str::row_more_name, L"更多動作", L"More actions"},
    {Str::diagnostics, L"診斷", L"Diagnostics"},
    {Str::pairing_title, L"配對新的電腦", L"Pair a new computer"},
    {Str::address_label, L"IPv4 位址或 Tailscale 名稱", L"IPv4 address or Tailscale name"},
    {Str::pairing_connecting, L"正在連線到 {0}…", L"Connecting to {0}…"},
    {Str::pairing_compare, L"比對兩台電腦上顯示的配對碼。每一組都相符，才選「相符，配對」。",
     L"Compare the pairing code shown on both computers. Choose Match, pair only if every group matches."},
    {Str::pairing_countdown, L"剩餘 {0} 秒", L"{0} s left"},
    {Str::pairing_waiting_peer, L"正在等待另一台電腦確認…", L"Waiting for the other computer to confirm…"},
    {Str::pairing_failed, L"配對沒有完成。現有的設定沒有變更。", L"Pairing did not finish. Existing settings were not changed."},
    {Str::pairing_refused, L"這個位址不在區域網路或 Tailscale 範圍內，沒有連線。",
     L"This address is not on the local network or Tailscale. Nothing was connected."},
    {Str::pairing_not_found, L"找不到這個名稱，沒有連線。", L"This name was not found. Nothing was connected."},
    {Str::pairing_malformed, L"請輸入 IPv4 位址（例如 192.168.1.20）或 Tailscale 名稱。",
     L"Enter an IPv4 address (such as 192.168.1.20) or a Tailscale name."},
    {Str::pairing_close, L"關閉", L"Close"},
    // A device whose name is missing or not valid UTF-8; never a blank row.
    {Str::unnamed_device, L"未命名的裝置", L"Unnamed device"},
    // Between a row button's device and its status ("連線 Office-PC，離線").
    {Str::status_separator, L"，", L", "},
    // The 這台電腦 tab (app_host_tab.cpp). host_state_* is the status label
    // beside the dot (and in the 允許遠端控制 switch's accessible name);
    // host_* is the explanation under it, with the next action.
    {Str::host_state_checking, L"讀取中", L"Checking"},
    {Str::host_state_missing, L"未安裝", L"Not installed"},
    {Str::host_state_stopped, L"沒有回應", L"Not responding"},
    {Str::host_state_unreadable, L"無法讀取", L"Unreadable"},
    {Str::host_state_off, L"已關閉", L"Off"},
    {Str::host_state_on, L"已開啟", L"On"},
    {Str::host_checking, L"正在讀取這台電腦的主機設定…", L"Reading this computer's host settings…"},
    {Str::host_missing, L"這台電腦沒有安裝 LanPilot 主機服務，其他電腦無法控制它。開啟「允許遠端控制」來安裝（需要系統管理員同意），或選「重試」再檢查一次。",
     L"The LanPilot host service is not installed, so other computers cannot control this computer. Turn on Allow remote control to install it (needs administrator approval), or choose Retry to check again."},
    {Str::host_stopped, L"LanPilot 主機服務沒有回應，它可能已停止或還在啟動。選「重試」再檢查一次。",
     L"The LanPilot host service is not responding. It may be stopped or still starting. Choose Retry to check again."},
    {Str::host_unreadable, L"無法讀取這台電腦的主機設定，沒有做任何變更。選「重試」再讀一次。",
     L"This computer's host settings could not be read. Nothing was changed. Choose Retry to read them again."},
    {Str::host_off, L"其他電腦現在無法控制這台電腦。開啟「允許遠端控制」，讓信任的裝置可以連線。",
     L"Other computers cannot control this computer now. Turn on Allow remote control to let trusted devices connect."},
    {Str::host_on, L"信任的裝置可以要求控制這台電腦；除非設為「一律接受」，每次都會先問你。",
     L"Trusted devices can ask to control this computer. You are asked each time unless a device is set to Always accept."},
    {Str::host_retry, L"重試", L"Retry"},
    {Str::install_running, L"正在安裝 LanPilot 主機服務，請在系統管理員提示中確認…",
     L"Installing the LanPilot host service. Confirm in the administrator prompt…"},
    {Str::install_declined, L"沒有安裝：系統管理員提示被拒絕了。遠端控制仍然關閉。",
     L"Not installed: the administrator prompt was declined. Remote control stays off."},
    {Str::install_failed, L"LanPilot 主機服務沒有安裝成功。遠端控制仍然關閉。",
     L"The LanPilot host service was not installed. Remote control stays off."},
    {Str::install_unavailable, L"找不到已安裝的 LanPilot 主機程式，沒有安裝。請重新執行 LanPilot 安裝程式。",
     L"The installed LanPilot host program was not found, so nothing was installed. Run the LanPilot installer again."},
    {Str::change_refused, L"這項變更沒有儲存。畫面顯示的是這台電腦目前的設定。",
     L"The change was not saved. The settings shown are this computer's current settings."},
    {Str::info_name, L"名稱", L"Name"},
    {Str::info_code, L"裝置碼", L"Device code"},
    {Str::info_addresses, L"位址", L"Addresses"},
    {Str::addresses_none, L"沒有區域網路或 Tailscale 位址", L"No LAN or Tailscale address"},
    {Str::trusted_empty, L"還沒有信任的裝置", L"No trusted devices yet"},
    {Str::trusted_unavailable, L"主機服務可以使用時，才能管理信任的裝置",
     L"Trusted devices can be managed once the host service is available"},
    {Str::audio_on_detail, L"已允許「聲音」的裝置會收到這台電腦的聲音", L"Devices allowed Sound hear this computer"},
    // I1: a session already running keeps its grant until it ends.
    {Str::audio_off_detail, L"從下一次連線開始，所有裝置都不會收到這台電腦的聲音",
     L"Starting with the next connection, no device hears this computer."},
    // In accessible names only: a switch's state ("一律接受 Laptop，開啟").
    {Str::toggle_on, L"開啟", L"on"},
    {Str::toggle_off, L"關閉", L"off"},
    {Str::rename_label, L"新的名稱", L"New name"},
    {Str::rename_save, L"儲存", L"Save"},
    {Str::remove_device, L"移除這台裝置", L"Remove this device"},
    {Str::remove_confirm, L"移除後對方需要重新配對", L"After removal, that device needs to pair again"},
    {Str::remove_action, L"移除", L"Remove"},
    {Str::name_invalid, L"名稱需要 1 到 64 個位元組，且不能有控制字元。沒有變更。",
     L"A name needs 1 to 64 bytes and no control characters. Nothing was changed."},
    // Fix round 1 (M2): the service answers only the console's signed-in user.
    {Str::host_state_refused, L"不能變更", L"Not allowed"},
    {Str::host_refused, L"只有在這台電腦前登入的使用者可以變更主機設定",
     L"Only the person signed in at this computer can change host settings"},
    // M3: after a device's 聲音 name while 分享系統聲音 is off (accessible name only).
    {Str::sound_off_qualifier, L"（系統聲音已關閉）", L" (system sound off)"},
    // The consent prompt and the controlled bar (host_tray.cpp). The prompt's
    // title is consent_title (or pairing_request_title), with the mode under
    // it; consent_deny / consent_accept / consent_always are its buttons and
    // checkbox, pairing_cancel / pairing_match a pairing's. controlled_elapsed
    // names the bar's timer for assistive technology.
    {Str::consent_mode_input, L"可以使用鍵盤和滑鼠", L"Can use the keyboard and mouse"},
    {Str::consent_mode_view, L"只看畫面，不能操作", L"View only, no control"},
    {Str::pairing_request_title, L"{0} 想要和這台電腦配對", L"{0} wants to pair with this computer"},
    {Str::consent_countdown, L"{0} 秒後自動拒絕", L"Declines in {0} s"},
    {Str::controlled_elapsed, L"已控制 {0}", L"Controlled for {0}"},
}};

// A missing translation (empty text) or a table out of enum order fails to compile.
constexpr bool string_table_complete() {
    for (std::size_t i = 0; i < string_table.size(); ++i) {
        const auto& entry = string_table[i];
        if (static_cast<std::size_t>(entry.key) != i) return false;
        if (entry.zh_tw.empty() || entry.en.empty()) return false;
    }
    return true;
}
static_assert(string_table_complete(),
    "strings.hpp: every Str needs a zh-TW and an en text, in enum order");

enum class Language : std::uint8_t { zh_tw, en };

// True for Traditional Chinese LANGIDs (zh-TW, zh-HK, zh-MO, zh-Hant).
constexpr bool is_traditional_chinese(std::uint16_t langid) {
    return langid == 0x0404 || langid == 0x0C04 || langid == 0x1404 || langid == 0x7C04;
}

Language current_language();                    // forced override, else GetUserDefaultUILanguage()
void force_language(std::uint16_t langid);      // tests: pretend the UI language is `langid`
void clear_forced_language();
std::wstring_view text(Str key);
std::wstring_view text(Str key, Language language);
std::wstring format(Str key, std::wstring_view arg);

}  // namespace rwn::ui
