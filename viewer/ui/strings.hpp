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
