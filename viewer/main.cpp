#include "rwn/desktop/desktop.hpp"
#include "rwn/desktop/pixel_batch.hpp"
#include "rwn/desktop/snapshot_upload.hpp"
#include "rwn/desktop/visual_trace.hpp"
#include "rwn/desktop/session_reconnect.hpp"
#include "rwn/core/content_hash.hpp"
#include "rwn/platform/windows/debug_log.hpp"
#include "rwn/platform/windows/desktop_runtime.hpp"
#include "d3d11_renderer.hpp"
#include "tls_preview.hpp"
#include "connection_startup.hpp"
#include "app_window.hpp"
#include "preview_host_cleanup.hpp"
#include "pairing_client.hpp"
#include "ui/ui_kit.hpp"
#include "rwn/platform/windows/enrollment_status.hpp"
#include "rwn/platform/windows/enrollment_identity.hpp"
#include "rwn/platform/windows/enrollment_journal.hpp"
#include "rwn/platform/windows/enrollment_key.hpp"
#include "rwn/platform/enrollment_tcp.hpp"
#include "rwn/transport/pairing_selector.hpp"
#include "host_directory.hpp"
#include "session_loop.hpp"
#include "session_notice.hpp"
#include "video_epoch_gate.hpp"
#include "picture_hold.hpp"

#include <Windows.h>
#include <shellapi.h>
#include <windowsx.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstdio>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <deque>
#include <iomanip>
#include <limits>
#include <map>
#include <mutex>
#include <memory>
#include <sstream>
#include <iostream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

constexpr UINT status_changed_message = WM_APP + 2U;
constexpr UINT cursor_changed_message = WM_APP + 3U;
constexpr UINT reconnect_requested_message = WM_APP + 4U;
constexpr UINT session_ended_message = WM_APP + 5U;
constexpr UINT session_failed_message = WM_APP + 6U;
constexpr UINT network_silent_message = WM_APP + 7U;
constexpr int session_ended_exit = 76;
constexpr int session_failed_exit = 77;
using rwn::viewer::reconnect_session_exit;
using rwn::viewer::ViewerPictureLost;
using rwn::viewer::ViewerSessionEnded;
constexpr UINT text_clipboard_menu = 0x1fb0U;
constexpr UINT secure_attention_menu = 0x1fc0U;
constexpr UINT_PTR keyboard_state_timer = 0x4b53U;
// Control messages waiting for the connection: input stops being taken at
// the first number, what the session itself needs (acknowledgements,
// requests) at the second.
constexpr std::size_t maximum_waiting_input = 256;
constexpr std::size_t maximum_waiting_control = 512;
// Nothing sent was acknowledged for this long: the user is told that the
// network stands still. The session itself waits longer
// (transport::connection_stall_limit).
constexpr std::chrono::milliseconds network_silent_after{3'000};
constexpr std::size_t snapshot_gpu_upload_batch_bytes = 1024U * 1024U;
// A FULL_SNAPSHOT upload is abandoned (and a new one requested) after this
// long with no chunk arriving. The host gives up on one 64 KiB chunk write
// after 2 s, so a longer gap means the transfer stopped.
constexpr std::uint64_t snapshot_stall_budget_us = 5'000'000U;

std::wstring utf8_to_utf16(const std::string_view value) {
    if (value.empty()) return {};
    const auto size = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0);
    if (size <= 0) return L"Remote preview reported an unreadable error";
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    static_cast<void>(MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), result.data(), size));
    return result;
}

bool safe_remote_token(const std::wstring_view value, const bool absolute_path) {
    if (value.empty() || (absolute_path && value.front() != L'/')) return false;
    return std::ranges::all_of(value, [absolute_path](const wchar_t character) {
        if ((character >= L'a' && character <= L'z') ||
            (character >= L'A' && character <= L'Z') ||
            (character >= L'0' && character <= L'9')) {
            return true;
        }
        const std::wstring_view allowed = absolute_path ? L"/_-." : L"@._:-";
        return allowed.find(character) != std::wstring_view::npos;
    });
}

// A Chinese Windows display language: the messages that the spec words in
// Chinese are shown in Chinese, otherwise in English.
bool chinese_ui() noexcept {
    return PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_CHINESE;
}

// This program's log, in the app's data folder (the ⋯ menu's 開啟記錄 opens
// it). Checks and probes never write one.
void start_viewer_log(const std::filesystem::path& data_root = {}) {
    const auto root = data_root.empty() ? rwn::app::default_data_root() : data_root;
    if (!root.empty()) static_cast<void>(rwn::platform::windows::start_debug_log(root / L"logs", L"viewer"));
}
using rwn::platform::windows::debug_log;

// What the Viewer shows when a Windows host ends the session on purpose.
// Only reasons that do not reconnect reach here.
std::wstring session_end_text(const std::uint8_t reason, const bool refused) {
    using rwn::ui::Str;
    const auto key = [&] {
        switch (reason) {
            // The person at the host pressed Disconnect (final review C1).
            case rwn::desktop::visual_session_end_host_disconnect: return Str::session_ended_host;
            case rwn::desktop::visual_session_end_idle: return Str::session_ended_idle;
            // Before the session began the host has another device's; a
            // running one ends so when this computer connected once more.
            case rwn::desktop::visual_session_end_busy:
                return refused ? Str::session_ended_busy : Str::session_ended_replaced;
            case rwn::desktop::visual_session_end_rejected: return Str::session_ended_rejected;
            case rwn::desktop::visual_session_end_revoked: return Str::session_ended_revoked;
            default: return Str::session_ended_other;
        }
    }();
    return std::wstring(rwn::ui::text(key));
}

// An error whose text is already the user's, in their language.
class ViewerExplained final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// What the Viewer shows when it cannot go on: what happened in the user's
// language, then exactly what failed (as the log has it).
std::wstring session_failure_text(const std::exception& error) {
    using rwn::ui::Str;
    const auto detail = utf8_to_utf16(error.what());
    if (dynamic_cast<const ViewerExplained*>(&error)) return detail;
    using Interrupted = rwn::transport::TlsTransportInterrupted;
    const auto* const interrupted = dynamic_cast<const Interrupted*>(&error);
    const auto key = interrupted && interrupted->reason() == Interrupted::Reason::not_secured ? Str::session_not_secured
                   : interrupted                                                              ? Str::session_unreachable
                   : dynamic_cast<const ViewerPictureLost*>(&error)                           ? Str::session_picture_failed
                                                                                              : Str::session_failed;
    return std::wstring(rwn::ui::text(key)) + L"\n\n" + rwn::ui::format(Str::session_failed_detail, detail);
}

std::uint32_t parse_u32(
    const std::wstring_view value, const std::uint32_t minimum,
    const std::uint32_t maximum, const char* field) {
    std::size_t consumed{};
    unsigned long parsed{};
    try {
        parsed = std::stoul(std::wstring(value), &consumed, 10);
    } catch (const std::exception&) {
        throw std::invalid_argument(std::string("invalid ") + field);
    }
    if (consumed != value.size() || parsed < minimum || parsed > maximum) {
        throw std::invalid_argument(std::string("invalid ") + field);
    }
    return static_cast<std::uint32_t>(parsed);
}

struct ViewerLaunchOptions {
    bool tls{};
    bool native_status{};
    bool windows_lan{};
    bool launcher_managed_errors{};
    rwn::platform::windows::SchannelFallbackClientOptions tls_options;
    rwn::transport::TransportEndpoint tls_endpoint;
    std::wstring host;
    std::filesystem::path identity;
    std::wstring remote_agent;
    std::uint32_t maximum_width{1280};
    std::uint32_t maximum_height{720};
    std::uint32_t frames_per_second{5};
    std::uint32_t bitrate_kbps{20'000};
    std::wstring vt_mode{L"baseline"};
    bool visual_protocol{};
    bool dirty_analysis{};
    bool visual_trace{};
    bool interactive{};
    bool text_clipboard{};
    bool extreme_present{};
    bool lan_quality{};
    bool raw_rect_experimental{};
    bool h264_only_explicit{};
    bool snapshot_only_explicit{};
    bool exact_only{};
    bool verify_exact_pixels{};
    std::uint32_t probe_seconds{};
    rwn::viewer::D3D11ScaleMode scale_mode{
        rwn::viewer::D3D11ScaleMode::fit};
    std::filesystem::path visual_trace_path;
    // --connect-host: a paired Windows host reached by any of its candidate
    // addresses. tls_endpoint is then its paired label and desktop port;
    // the routes and the journal directory are read at each connect.
    struct PairedHostRoute {
        std::string pairing_id;
    };
    std::optional<PairedHostRoute> paired_host;
};

ViewerLaunchOptions windows_lan_options(const bool interactive) {
    auto connection = rwn::platform::windows::saved_windows_lan_connection();
    ViewerLaunchOptions options;
    options.tls = options.native_status = options.windows_lan = true;
    options.exact_only = options.visual_protocol = options.raw_rect_experimental = true;
    options.lan_quality = true;
    options.interactive = interactive;
    options.tls_endpoint = std::move(connection.endpoint);
    options.tls_options = std::move(connection.options);
    return options;
}

// --connect-host <pairing-id>: that pairing's journal gives the pins, root,
// client identity and label; the directory and DNS-SD give only routes.
ViewerLaunchOptions paired_host_options(const std::wstring_view pairing_id, const bool interactive) {
    namespace win = rwn::platform::windows;
    if (pairing_id.size() != 24 || !std::ranges::all_of(pairing_id, [](const wchar_t c) {
            return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f');
        }))
        throw std::invalid_argument("invalid pairing id");
    const std::string id(pairing_id.begin(), pairing_id.end());
    const auto directory = rwn::viewer::open_host_directory();
    const auto* host = directory.find(id);
    if (!host) throw std::runtime_error("This Windows host is not paired. Pair with it first.");
    const auto journal = rwn::viewer::host_journal_directory(directory, id);
    win::WindowsLanConnection connection;
    {
        // A second window to this computer may be connecting right now.
        auto file = win::enrollment_journal_when_free(journal, win::EnrollmentScope::user, {});
        auto ids = win::enrollment_identity_store();
        auto verifier = win::enrollment_pairing_verifier();
        connection = win::saved_windows_lan_connection(*file, *ids, *verifier);
    }
    // The journal must be this record's pairing at this record's label;
    // anything else is not this host (fail closed, re-pair).
    const auto tag = rwn::transport::pairing_tag(connection.options.exclusive_root_der);
    if (rwn::transport::pairing_id(tag) != id || connection.endpoint.host != host->label_ipv4)
        throw std::runtime_error("The saved pairing for this Windows host is damaged. Pair with it again.");
    ViewerLaunchOptions options;
    options.tls = options.native_status = options.windows_lan = true;
    options.exact_only = options.visual_protocol = options.raw_rect_experimental = true;
    options.lan_quality = true;
    options.interactive = interactive;
    options.tls_endpoint = std::move(connection.endpoint);
    options.tls_options = std::move(connection.options);
    options.tls_options.expected_server_name.assign(host->label_ipv4.begin(), host->label_ipv4.end());
    // The record imported from the old slot is a v1 Windows LAN host, which
    // does not read a selector.
    if (host->selector) options.tls_options.pairing_tag = tag;
    options.tls_options.connect_timeout = rwn::viewer::route_connect_timeout;
    options.paired_host = ViewerLaunchOptions::PairedHostRoute{id};
    return options;
}

ViewerLaunchOptions parse_launch_options(
    const int argc, wchar_t** argv) {
    if (argc >= 2 && std::wstring_view(argv[1]) == L"--connect-host") {
        if ((argc != 3 && argc != 4) ||
            (argc == 4 && std::wstring_view(argv[3]) != L"view-only" && std::wstring_view(argv[3]) != L"interactive"))
            throw std::invalid_argument("usage: --connect-host <pairing-id> [view-only|interactive]");
        return paired_host_options(argv[2], argc == 4 && std::wstring_view(argv[3]) == L"interactive");
    }
    if (argc >= 2 && std::wstring_view(argv[1]) == L"--connect-windows") {
        if ((argc != 3 && argc != 5) ||
            (std::wstring_view(argv[2]) != L"view-only" && std::wstring_view(argv[2]) != L"interactive") ||
            (argc == 5 && std::wstring_view(argv[3]) != L"--probe-seconds"))
            throw std::invalid_argument("Windows Viewer requires a saved connection and a control mode");
        auto options = windows_lan_options(std::wstring_view(argv[2]) == L"interactive");
        if (argc == 5) options.probe_seconds = parse_u32(argv[4], 1, 60, "probe seconds");
        return options;
    }
    if (argc < 4) {
        throw std::invalid_argument("viewer requires host, key and agent");
    }
    ViewerLaunchOptions options;
    if (std::wstring_view(argv[1]) == L"--tls") {
        if(argc<10 || argc>18 || (argc-10)%2)throw std::invalid_argument("TLS viewer arguments invalid");
        using Connection = rwn::viewer::TlsPreviewConnection;
        options.tls = true;
        options.tls_endpoint = {Connection::ascii(argv[2]),
            static_cast<std::uint16_t>(parse_u32(argv[3],1,65535,"TLS port")),rwn::transport::NetworkPath::lan};
        options.tls_options.client_certificate_sha1 =
            rwn::platform::windows::parse_schannel_sha1_thumbprint(Connection::ascii(argv[4]));
        options.tls_options.allowed_server_certificate_sha256 = {
            rwn::platform::windows::parse_schannel_sha256_fingerprint(Connection::ascii(argv[5]))};
        options.tls_options.exclusive_root_der = Connection::read_der(argv[6]);
        options.tls_options.exclusive_crl_der = Connection::read_der(argv[7]);
        const std::wstring_view control = argv[8], mode = argv[9];
        if ((control != L"view-only" && control != L"interactive") ||
            (mode != L"h264-only" && mode != L"exact-only"))
            throw std::invalid_argument("invalid TLS viewer mode");
        options.interactive = control == L"interactive";
        options.exact_only = mode == L"exact-only";
        options.raw_rect_experimental = options.exact_only;
        options.h264_only_explicit = !options.exact_only;
        options.visual_protocol = options.lan_quality = true;
        options.maximum_width=1920; options.maximum_height=1080; options.frames_per_second=60;
        for(int i=10;i<argc;i+=2){
            if(std::wstring_view(argv[i])==L"--native-status" && std::wstring_view(argv[i+1])==L"required" && !options.native_status)
                options.native_status=true;
            else if(std::wstring_view(argv[i])==L"--probe-seconds" && !options.probe_seconds)
                options.probe_seconds=parse_u32(argv[i+1],1,60,"probe seconds");
            else if(std::wstring_view(argv[i])==L"--clipboard" && std::wstring_view(argv[i+1])==L"text" && !options.text_clipboard)
                options.text_clipboard=true;
            else if(std::wstring_view(argv[i])==L"--startup-ui" && std::wstring_view(argv[i+1])==L"launcher" && !options.launcher_managed_errors)
                options.launcher_managed_errors=true;
            else throw std::invalid_argument("invalid TLS viewer option");
        }
        if(options.text_clipboard && !options.interactive)throw std::invalid_argument("clipboard requires interactive permission");
        return options;
    }
    options.host = argv[1];
    options.identity = std::filesystem::path(argv[2]);
    options.remote_agent = argv[3];
    if (argc == 4 || (argc >= 7 && argv[4][0] != L'-')) {
        if (argc != 4 && argc != 7 && argc != 8 && argc != 9 && argc != 10) {
            throw std::invalid_argument("invalid legacy viewer arguments");
        }
        options.maximum_width = argc >= 7
            ? parse_u32(argv[4], 320, rwn::desktop::maximum_preview_width,
                        "preview width")
            : 1280U;
        options.maximum_height = argc >= 7
            ? parse_u32(argv[5], 180, rwn::desktop::maximum_preview_height,
                        "preview height")
            : 720U;
        options.frames_per_second = argc >= 7
            ? parse_u32(argv[6], 1, 120, "preview frame rate") : 5U;
        options.vt_mode = argc >= 8 ? argv[7] : L"baseline";
        options.dirty_analysis = argc == 9 &&
            std::wstring_view(argv[8]) == L"visual-analyze";
        options.visual_trace = argc == 10 &&
            std::wstring_view(argv[8]) == L"visual-trace";
        options.visual_protocol = (argc == 9 &&
            (std::wstring_view(argv[8]) == L"visual" ||
             options.dirty_analysis)) || options.visual_trace;
        if (argc == 9 && !options.visual_protocol &&
            std::wstring_view(argv[8]) != L"legacy") {
            throw std::invalid_argument("invalid visual protocol mode");
        }
        if (argc == 10 && !options.visual_trace) {
            throw std::invalid_argument("invalid visual protocol mode");
        }
        if (options.visual_trace) options.visual_trace_path = argv[9];
        return options;
    }

    bool profile_seen{};
    bool control_seen{};
    bool present_seen{};
    bool trace_seen{};
    bool scale_seen{};
    bool hybrid_seen{};
    bool visual_mode_seen{};
    bool evidence_seen{};
    bool encoder_seen{};
    for (int index = 4; index < argc;) {
        const std::wstring_view flag(argv[index++]);
        if (index >= argc) {
            throw std::invalid_argument("viewer option requires a value");
        }
        const std::wstring_view value(argv[index++]);
        if (flag == L"--encoder" && !std::exchange(encoder_seen, true)) {
            if (value != L"baseline" && value != L"low-latency")
                throw std::invalid_argument("invalid named encoder mode");
            options.vt_mode = value;
        } else if (flag == L"--probe-seconds" && options.probe_seconds == 0) {
            options.probe_seconds = parse_u32(argv[index - 1], 1, 60, "probe seconds");
        } else if (flag == L"--profile" && !std::exchange(profile_seen, true)) {
            if (value != L"lan-quality") {
                throw std::invalid_argument("unknown viewer profile");
            }
            options.lan_quality = true;
            options.maximum_width = 1920;
            options.maximum_height = 1080;
            options.frames_per_second = 60;
            options.bitrate_kbps = 20'000;
            options.visual_protocol = true;
            options.scale_mode = rwn::viewer::D3D11ScaleMode::one_to_one;
        } else if (flag == L"--control" &&
                   !std::exchange(control_seen, true)) {
            if (value == L"view") {
                options.interactive = false;
            } else if (value == L"interactive") {
                options.interactive = true;
            } else {
                throw std::invalid_argument("invalid viewer control mode");
            }
        } else if (flag == L"--present" &&
                   !std::exchange(present_seen, true)) {
            if (value == L"balanced") {
                options.extreme_present = false;
            } else if (value == L"extreme") {
                options.extreme_present = true;
            } else {
                throw std::invalid_argument("invalid viewer present mode");
            }
        } else if (flag == L"--trace" &&
                   !std::exchange(trace_seen, true)) {
            options.visual_trace = true;
            options.dirty_analysis = true;
            options.visual_trace_path = value;
        } else if (flag == L"--scale" &&
                   !std::exchange(scale_seen, true)) {
            if (value == L"1:1") {
                options.scale_mode = rwn::viewer::D3D11ScaleMode::one_to_one;
            } else if (value == L"fit") {
                options.scale_mode = rwn::viewer::D3D11ScaleMode::fit;
            } else {
                throw std::invalid_argument("invalid viewer scale mode");
            }
        } else if (flag == L"--hybrid" &&
                   !std::exchange(hybrid_seen, true)) {
            if (visual_mode_seen) {
                throw std::invalid_argument(
                    "--hybrid and --visual-mode are mutually exclusive");
            }
            if (value == L"h264") {
                options.raw_rect_experimental = false;
                options.h264_only_explicit = true;
            } else if (value == L"snapshot-only") {
                options.snapshot_only_explicit = true;
            } else if (value == L"raw-rect-experimental") {
                options.raw_rect_experimental = true;
            } else {
                throw std::invalid_argument("invalid hybrid mode");
            }
        } else if (flag == L"--visual-mode" &&
                   !std::exchange(visual_mode_seen, true)) {
            if (hybrid_seen) {
                throw std::invalid_argument(
                    "--hybrid and --visual-mode are mutually exclusive");
            }
            if (value != L"exact") {
                throw std::invalid_argument("invalid visual mode");
            }
            options.exact_only = true;
            options.raw_rect_experimental = true;
        } else if (flag == L"--evidence" &&
                   !std::exchange(evidence_seen, true)) {
            if (value != L"pixel-quality") {
                throw std::invalid_argument("invalid evidence mode");
            }
            options.verify_exact_pixels = true;
        } else {
            throw std::invalid_argument("unknown or duplicate viewer option");
        }
    }
    if (!profile_seen) {
        throw std::invalid_argument("named viewer mode requires --profile");
    }
    if (options.raw_rect_experimental && !options.interactive) {
        throw std::invalid_argument(
            "experimental RAW_RECT requires interactive control ACK channel");
    }
    if (options.snapshot_only_explicit && !options.interactive) {
        throw std::invalid_argument(
            "snapshot-only requires interactive control ACK channel");
    }
    if (options.exact_only && !options.interactive) {
        throw std::invalid_argument(
            "exact visual mode requires the framebuffer ACK channel");
    }
    if (options.verify_exact_pixels &&
        (!options.raw_rect_experimental || !options.visual_trace)) {
        throw std::invalid_argument(
            "pixel-quality evidence requires experimental RAW_RECT and trace");
    }
    return options;
}

double percentile_ms(std::vector<double> samples, const double quantile) {
    if (samples.empty()) return 0.0;
    std::ranges::sort(samples);
    const auto index = static_cast<std::size_t>(
        quantile * static_cast<double>(samples.size() - 1U));
    return samples[index];
}

double maximum_ms(const std::vector<double>& samples) {
    return samples.empty()
        ? 0.0
        : *std::ranges::max_element(samples);
}

std::uint64_t steady_timestamp_us() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

struct DisplayFrame {
    rwn::platform::windows::WindowsNv12Frame nv12;
    std::uint64_t decoded_ready_at_us{};
    std::uint64_t session_generation{};
    std::uint64_t representation_epoch{1};
    bool keyframe{};
    // The decoder received the IDR that opened this frame's epoch (the
    // render thread may skip the IDR frame itself).
    bool epoch_opened_by_idr{};
};

enum class SnapshotCommandKind {
    begin,
    chunk,
    commit,
    rect_transaction,
    cancel,
    // Progressive exact patches: restores and LZ4 blocks of one read batch,
    // then shown; a commit acknowledges the retained exact picture.
    progressive_batch,
    // Shows the parts applied so far, whole or not.
    progressive_show,
    progressive_commit,
};

// One step of a progressive batch: a restore from the retained exact
// picture, or a decoded block patched into it.
struct ProgressiveStep {
    std::uint32_t surface_width{};
    std::uint32_t surface_height{};
    bool restore{};
    // Objects: a move within the exact picture, or a coarse block shown.
    bool copy{};
    bool coarse{};
    rwn::desktop::VisualSurfaceCopy surface_copy{};
    std::vector<rwn::desktop::DirtyTileRect> rects;
    std::uint32_t x{};
    std::uint32_t y{};
    std::uint32_t width{};
    std::uint32_t height{};
    std::vector<std::byte> bgra;
};

struct SnapshotCommand {
    SnapshotCommandKind kind{SnapshotCommandKind::cancel};
    std::uint64_t session_generation{};
    std::uint64_t representation_epoch{};
    std::uint64_t frame_id{};
    std::uint64_t base_frame_id{};
    std::uint32_t width{};
    std::uint32_t height{};
    std::uint32_t chunk_offset{};
    rwn::core::Sha256Digest canonical_sha256{};
    std::vector<rwn::desktop::VisualRawRect> rectangles{};
    std::vector<std::byte> bytes{};
    std::vector<ProgressiveStep> progressive{};
    // progressive_batch: with its last step the picture is whole.
    bool whole{};
    // cancel: the last video picture before a STATE_RESET, if it was not
    // shown yet. The patches that follow build on it.
    std::shared_ptr<const DisplayFrame> last_video{};
    // cancel: the connection ended, no other picture follows.
    bool stream_over{};
};

std::wstring quote_windows_argument(const std::wstring_view value) {
    std::wstring result{L'"'};
    std::size_t backslashes{};
    for (const auto character : value) {
        if (character == L'\\') {
            ++backslashes;
            continue;
        }
        if (character == L'"') {
            result.append(backslashes * 2U + 1U, L'\\');
            result.push_back(L'"');
            backslashes = 0;
            continue;
        }
        result.append(backslashes, L'\\');
        backslashes = 0;
        result.push_back(character);
    }
    result.append(backslashes * 2U, L'\\');
    result.push_back(L'"');
    return result;
}

bool read_exact(const HANDLE pipe, const std::span<std::byte> destination) {
    std::size_t offset{};
    while (offset < destination.size()) {
        DWORD received{};
        const auto remaining = static_cast<DWORD>(std::min<std::size_t>(
            destination.size() - offset, MAXDWORD));
        if (!ReadFile(pipe, destination.data() + offset, remaining, &received, nullptr) ||
            received == 0) {
            return false;
        }
        offset += received;
    }
    return true;
}

void write_exact(const HANDLE file, const std::string_view value) {
    std::size_t offset{};
    while (offset < value.size()) {
        DWORD written{};
        const auto remaining = static_cast<DWORD>(std::min<std::size_t>(
            value.size() - offset, MAXDWORD));
        if (!WriteFile(
                file, value.data() + offset, remaining, &written, nullptr) ||
            written == 0) {
            throw std::runtime_error("write visual trace file failed");
        }
        offset += written;
    }
}

void write_exact(
    const HANDLE file, const std::span<const std::byte> value) {
    std::size_t offset{};
    while (offset < value.size()) {
        DWORD written{};
        const auto remaining = static_cast<DWORD>(std::min<std::size_t>(
            value.size() - offset, MAXDWORD));
        if (!WriteFile(
                file, value.data() + offset, remaining,
                &written, nullptr) || written == 0) {
            throw std::runtime_error("write reverse control stream failed");
        }
        offset += written;
    }
}

struct PendingControlMessage {
    rwn::desktop::ReverseControlType type{
        rwn::desktop::ReverseControlType::ping};
    std::vector<std::byte> payload;
    std::uint64_t occurred_at_us{};
    std::uint64_t order{};
    std::uint64_t input_epoch{};
    std::uint64_t trace_session_generation{};
    std::uint64_t trace_representation_epoch{};
    std::uint64_t trace_frame_id{};
    std::uint64_t input_correlation_id{};
    std::uint64_t input_sequence{};
    rwn::desktop::VisualInputTraceClass input_trace_class{
        rwn::desktop::VisualInputTraceClass::none};
};

HCURSOR create_hardware_cursor(
    const rwn::desktop::VisualCursorShape& shape) {
    BITMAPV5HEADER header{};
    header.bV5Size = sizeof(header);
    header.bV5Width = shape.width;
    header.bV5Height = -static_cast<LONG>(shape.height);
    header.bV5Planes = 1;
    header.bV5BitCount = 32;
    header.bV5Compression = BI_BITFIELDS;
    header.bV5RedMask = 0x00ff0000;
    header.bV5GreenMask = 0x0000ff00;
    header.bV5BlueMask = 0x000000ff;
    header.bV5AlphaMask = 0xff000000;
    void* pixels{};
    const auto screen = GetDC(nullptr);
    const auto color = CreateDIBSection(
        screen, reinterpret_cast<const BITMAPINFO*>(&header),
        DIB_RGB_COLORS, &pixels, nullptr, 0);
    ReleaseDC(nullptr, screen);
    if (color == nullptr || pixels == nullptr) {
        if (color != nullptr) DeleteObject(color);
        throw std::runtime_error("create Windows cursor bitmap failed");
    }
    std::copy(shape.bgra.begin(), shape.bgra.end(),
              reinterpret_cast<std::byte*>(pixels));
    const auto mask = CreateBitmap(
        shape.width, shape.height, 1, 1, nullptr);
    if (mask == nullptr) {
        DeleteObject(color);
        throw std::runtime_error("create Windows cursor mask failed");
    }
    ICONINFO info{
        .fIcon = FALSE,
        .xHotspot = shape.hotspot_x,
        .yHotspot = shape.hotspot_y,
        .hbmMask = mask,
        .hbmColor = color,
    };
    const auto cursor = CreateIconIndirect(&info);
    DeleteObject(mask);
    DeleteObject(color);
    if (cursor == nullptr) {
        throw std::runtime_error("create Windows hardware cursor failed");
    }
    return cursor;
}

struct ViewerState {
    static inline std::atomic_uintptr_t next_connection_instance{1};
    const std::uintptr_t connection_instance=next_connection_instance.fetch_add(1);
    bool allow_reconnect{};
    bool user_closed{};
    // Windows LAN host only; a Mac host never sends session_end.
    bool windows_host{};
    // A Windows host's H.264 offer, read with the admission (frame reader answers).
    std::optional<rwn::desktop::VisualCapabilityOffer> windows_visual_offer;
    // A Windows host chosen by selector: closing the window on purpose sends
    // session_close, so the host ends the session instead of keeping a grace.
    bool send_session_close{};
    // An interactive session with a Windows host chosen by selector (a
    // LanPilotHost): the menu offers Ctrl+Alt+Del. Never for a Mac host,
    // a v1 Windows LAN host or a view-only session.
    bool offer_secure_attention{};
    // A session_end reason that forbids reconnecting; 0 while none arrived.
    std::atomic<std::uint8_t> final_session_end{};
    // It was the host's first word: the session never started.
    std::atomic_bool session_refused{};
    // Why the session cannot go on, other than the network: an error no new
    // session may follow, or a picture this computer cannot show any more.
    std::atomic_bool retry_forbidden{};
    std::atomic_bool picture_lost{};
    std::mutex failure_mutex;
    std::string failure_text;
    std::atomic_bool connection_usable{true};
    std::atomic_bool resume_control_required{};
    bool consume_resume_button_up{};
    unsigned forwarded_pointer_buttons{};
    // Where the remote pointer was sent last.
    std::optional<std::pair<std::uint16_t, std::uint16_t>> forwarded_pointer_position;
    // A worker cannot go on (`stage` names it). The window's thread then ends
    // the session, and its caller decides what follows (run_sessions): after
    // a network failure, or one of this computer's own graphics (`picture`),
    // a new session in the same window; after anything else none. That also
    // holds when the network failure was reported first. A cancelled channel
    // is no failure of its own.
    void report_tls_failure(const char* stage,const std::exception& error,bool picture=false){
        using rwn::transport::TlsTransportInterrupted;
        connection_usable=false;
        const auto* interrupted=dynamic_cast<const TlsTransportInterrupted*>(&error);
        if(stopping && (interrupted || picture))return;
        tls_runtime_failed.store(true);
        if(interrupted && interrupted->reason()==TlsTransportInterrupted::Reason::cancelled)return;
        std::cerr<<("tls_runtime_error stage="+std::string(stage)+" reason="+error.what()+'\n');
        if(interrupted){
            if(allow_reconnect && window)PostMessageW(window,reconnect_requested_message,connection_instance,0);
            return;
        }
        {
            std::lock_guard lock(failure_mutex);
            // An error outranks a lost picture; of two alike the first counts.
            if(!retry_forbidden && !(picture && picture_lost)){
                failure_text=error.what();
                (picture?picture_lost:retry_forbidden).store(true);
            }
        }
        if(tls)tls->cancel();
        if(allow_reconnect && window)PostMessageW(window,session_failed_message,connection_instance,0);
    }
    // For the session's caller, once it ended: throws what the workers
    // reported unless it was the network.
    void throw_failure(){
        std::lock_guard lock(failure_mutex);
        if(retry_forbidden)throw std::runtime_error(failure_text);
        if(picture_lost)throw ViewerPictureLost(failure_text);
    }
    std::mutex mutex;
    std::condition_variable_any compositor_ready;
    std::condition_variable snapshot_room;
    std::shared_ptr<const DisplayFrame> frame;
    std::uint64_t frame_revision{};
    std::deque<SnapshotCommand> snapshot_commands;
    std::atomic_uint64_t rendered_revision{};
    std::atomic_uint64_t successful_present_receipts{};
    std::atomic_bool tls_runtime_failed{};
    void record_present_receipt(const rwn::viewer::D3D11RenderReceipt& receipt) {
        if (receipt.frame_id == 0 || receipt.framebuffer_committed_at_us == 0 ||
            receipt.present_submitted_at_us < receipt.framebuffer_committed_at_us)
            throw std::runtime_error("invalid compositor Present receipt");
        if(successful_present_receipts.fetch_add(1,std::memory_order_relaxed)==0 && connected_at_us!=0)
            debug_log("session: first picture shown after "+
                std::to_string((receipt.present_submitted_at_us-connected_at_us)/1000U)+" ms");
    }
    std::wstring status{L"Connecting to the paired computer..."};
    std::wstring title{L"Remote Workspace Viewer - View Only"};
    std::wstring remote_metrics;
    std::wstring snapshot_metrics;
    HWND window{};
    HANDLE ssh_process{};
    HANDLE output_read{};
    HANDLE error_read{};
    HANDLE input_write{};
    std::unique_ptr<rwn::viewer::TlsPreviewConnection> tls;
    std::jthread tls_heartbeat;
    bool read_visual(std::span<std::byte> bytes, bool message_start = false) {
        return tls ? tls->read(bytes, message_start) : read_exact(output_read,bytes);
    }
    // Whether more of the visual stream is already here (waits at most 1 ms
    // on TLS): a read batch ends when it is not.
    bool visual_pending() {
        if (tls) return tls->visual_pending();
        DWORD available{};
        return PeekNamedPipe(output_read, nullptr, 0, nullptr, &available, nullptr) && available != 0;
    }
    void write_control(std::span<const std::byte> bytes) {
        if (tls) tls->write(bytes); else write_exact(input_write,bytes);
    }
    std::unique_ptr<rwn::viewer::D3D11Nv12Renderer> renderer;
    bool visual_protocol{};
    bool visual_trace_enabled{};
    std::jthread frame_reader;
    std::jthread error_reader;
    std::jthread compositor;
    std::jthread control_writer;
    std::unique_ptr<rwn::platform::windows::WindowsClipboardBackend> clipboard_backend;
    std::unique_ptr<rwn::desktop::TextClipboardPump> clipboard;
    std::jthread clipboard_reader;
    bool clipboard_enabled{};
    std::optional<bool>* clipboard_choice{};  // The window's, over its reconnects.
    // The window's message over the picture (window thread only).
    rwn::viewer::SessionNotice* notice{};
    std::mutex control_mutex;
    std::condition_variable_any control_ready;
    std::condition_variable control_written;
    bool control_writer_done{};
    std::deque<PendingControlMessage> reliable_control;
    std::optional<PendingControlMessage> pointer_control;
    std::deque<PendingControlMessage> clipboard_control;  // Low priority, in order.
    // The latest visual_receipt (progressive patches): only the newest counts.
    std::optional<PendingControlMessage> receipt_control;
    std::atomic_uint64_t progressive_patches{};
    std::atomic_uint64_t progressive_restores{};
    std::atomic_uint64_t progressive_commits{};
    std::atomic_uint64_t progressive_copies{};
    std::atomic_uint64_t progressive_coarse{};
    // The host marks the message that makes a patched picture whole.
    std::atomic_bool whole_pictures{};
    // Patched pictures shown whole, or as far as they got after waiting too
    // long, and the longest wait: since the last line in the log.
    std::atomic_uint64_t pictures_whole{};
    std::atomic_uint64_t pictures_unfinished{};
    std::atomic_uint64_t picture_longest_wait_us{};
    // The host let this Viewer in.
    std::atomic_uint64_t connected_at_us{};
    std::uint64_t next_control_order{};
    std::uint64_t next_wire_sequence{};
    std::uint64_t next_reliable_input_sequence{};
    std::uint64_t next_pointer_input_sequence{};
    std::uint64_t input_epoch{1};
    bool interactive{};
    bool control_closing{};
    rwn::desktop::InputFocusReleaseGate input_focus;
    // Window thread only: keys this Viewer last observed as held. Sent
    // periodically so the Mac releases any key whose release was lost.
    rwn::desktop::KeyboardState held_keys;
    std::atomic_uint64_t rendered_frames{};
    std::atomic_uint64_t decoded_replacements{};
    std::atomic_bool one_to_one_scale{};
    std::atomic_uint32_t exact_surface_width{};
    std::atomic_uint32_t exact_surface_height{};
    std::vector<double> decoded_ready_to_present_ms;
    rwn::desktop::VisualCursorPosition remote_cursor{};
    bool windows_lan_pointer{};
    bool remote_cursor_received{};
    std::map<std::uint64_t, HCURSOR> cursor_cache;
    HCURSOR current_cursor{};
    std::uint64_t remote_cursor_messages{};
    std::vector<double> remote_cursor_age_ms;
    std::atomic_bool stopping{};
    std::unique_ptr<rwn::desktop::VisualTraceQueue> trace_queue;
    mutable std::mutex lifecycle_mutex;
    std::shared_ptr<rwn::desktop::VisualLifecycleTracker> lifecycle;
    std::uint64_t lifecycle_session_generation{};
    HANDLE trace_file{INVALID_HANDLE_VALUE};
    std::jthread trace_writer;
    std::jthread visual_watchdog;
    std::atomic_bool video_liveness_enabled{true};
    std::atomic_uint64_t trace_write_dropped{};
    std::atomic_bool trace_invalid{};
    rwn::desktop::CanonicalFramebufferState canonical_framebuffer;
    std::uint64_t snapshot_started_at_us{};
    // When the reader last took a FULL_SNAPSHOT chunk off the wire.
    std::atomic_uint64_t snapshot_progress_at_us{};
    std::atomic_uint64_t snapshot_commits{};
    std::atomic_uint64_t snapshot_cancels{};
    std::atomic_uint64_t snapshot_commit_to_ack_us{};
    std::atomic_uint64_t rect_commits{};
    std::atomic_uint64_t rect_cancels{};
    std::atomic_uint64_t rect_commit_to_ack_us{};
    bool verify_exact_pixels{};
    std::vector<std::byte> h264_quality_reference;
    std::uint64_t h264_quality_frame_id{};
    std::uint64_t h264_quality_mismatches{};
    std::uint64_t h264_quality_absolute_error{};
    std::uint64_t h264_quality_squared_error{};

    // The reader's only: with 256 commands waiting it waits for the
    // compositor, and the host, whose data then stays on the wire, for it.
    void enqueue_snapshot_command(SnapshotCommand command) {
        std::unique_lock lock(mutex);
        snapshot_room.wait(lock, [&] { return stopping || snapshot_commands.size() < 256U; });
        if (stopping) return;
        snapshot_commands.push_back(std::move(command));
        compositor_ready.notify_one();
    }

    void enqueue_heartbeat() {
        {
            // A message that already waits says as much; heartbeats must not
            // pile up while the network stands still.
            std::lock_guard lock(control_mutex);
            if (!reliable_control.empty()) return;
        }
        enqueue_control({
            .type = rwn::desktop::ReverseControlType::ping,
            .payload = {},
            .occurred_at_us = steady_timestamp_us(),
        }, false);
    }

    void enqueue_control(
        PendingControlMessage message, const bool pointer_latest) {
        const bool input = message.type == rwn::desktop::ReverseControlType::input_event ||
                           message.type == rwn::desktop::ReverseControlType::release_all_input ||
                           message.type == rwn::desktop::ReverseControlType::keyboard_state;
        if ((input && !interactive) || (!tls && (!interactive || input_write == nullptr)) || stopping) return;
        std::uint64_t queued_epoch{};
        std::uint32_t queued_depth{};
        std::uint64_t superseded_correlation{};
        std::uint64_t superseded_epoch{};
        std::uint64_t superseded_sequence{};
        rwn::desktop::VisualInputTraceClass superseded_class{
            rwn::desktop::VisualInputTraceClass::none};
        const auto correlation = message.input_correlation_id;
        const auto sequence = message.input_sequence;
        const auto input_class = message.input_trace_class;
        {
            std::lock_guard lock(control_mutex);
            message.order = ++next_control_order;
            message.input_epoch = input_epoch;
            if(message.type==rwn::desktop::ReverseControlType::text_clipboard){
                // Its pump holds few messages back at a time; of whole texts
                // waiting here only the latest matters.
                const auto text=[](const PendingControlMessage& value){
                    return value.payload.size()>5 &&
                        value.payload[5]==static_cast<std::byte>(rwn::desktop::TextClipboardKind::text);};
                if(!clipboard_control.empty() && text(message) && text(clipboard_control.back()))clipboard_control.pop_back();
                clipboard_control.push_back(std::move(message));
            } else if (message.type == rwn::desktop::ReverseControlType::visual_receipt) {
                receipt_control = std::move(message);
            } else if (pointer_latest) {
                if (pointer_control && pointer_control->input_correlation_id != 0U) {
                    superseded_correlation = pointer_control->input_correlation_id;
                    superseded_epoch = pointer_control->input_epoch;
                    superseded_sequence = pointer_control->input_sequence;
                    superseded_class = pointer_control->input_trace_class;
                }
                pointer_control = std::move(message);
            } else {
                // A reliable input edge observes the pointer position before
                // it. Freeze that pending move at the barrier; later motion
                // may coalesce only with motion after this edge.
                const bool pointer_barrier = pointer_control &&
                    (message.type == rwn::desktop::ReverseControlType::input_event ||
                     message.type == rwn::desktop::ReverseControlType::release_all_input);
                const auto required = pointer_barrier ? 2U : 1U;
                if (message.type == rwn::desktop::ReverseControlType::keyboard_state &&
                    !reliable_control.empty() &&
                    reliable_control.back().type == rwn::desktop::ReverseControlType::keyboard_state) {
                    // Only the latest of several in a row says anything.
                    reliable_control.pop_back();
                }
                if (reliable_control.size() + required > (input ? maximum_waiting_input : maximum_waiting_control)) {
                    if (message.type != rwn::desktop::ReverseControlType::
                            release_all_input) {
                        if (input) throw std::runtime_error("reliable input queue is full");
                        throw rwn::transport::TlsTransportInterrupted(
                            rwn::transport::TlsTransportInterrupted::Reason::timeout,
                            "the connection takes no more messages");
                    }
                    ++input_epoch;
                    if (input_epoch == 0) {
                        throw std::overflow_error("input epoch exhausted");
                    }
                    reliable_control.clear();
                    pointer_control.reset();
                    next_reliable_input_sequence = 0;
                    next_pointer_input_sequence = 0;
                    message.input_epoch = input_epoch;
                }
                if (pointer_barrier && pointer_control) {
                    reliable_control.push_back(std::move(*pointer_control));
                    pointer_control.reset();
                }
                reliable_control.push_back(std::move(message));
            }
            queued_epoch = input_epoch;
            queued_depth = static_cast<std::uint32_t>(
                reliable_control.size() + (pointer_control ? 1U : 0U));
        }
        if (const auto trace_lifecycle = current_lifecycle();
            correlation != 0U && trace_lifecycle) {
            trace_lifecycle->record(
                rwn::desktop::VisualLifecycleStage::input_enqueued, 0,
                steady_timestamp_us(), rwn::desktop::VisualTraceEvent{
                    .queue_depth = queued_depth,
                    .input_correlation_id = correlation,
                    .input_epoch = queued_epoch,
                    .input_sequence = sequence,
                    .input_trace_class = input_class,
                });
        }
        if (const auto trace_lifecycle = current_lifecycle();
            superseded_correlation != 0U && trace_lifecycle) {
            trace_lifecycle->record(
                rwn::desktop::VisualLifecycleStage::input_superseded, 0,
                steady_timestamp_us(), rwn::desktop::VisualTraceEvent{
                    .superseded_by = correlation,
                    .input_correlation_id = superseded_correlation,
                    .input_epoch = superseded_epoch,
                    .input_sequence = superseded_sequence,
                    .input_trace_class = superseded_class,
                });
        }
        control_ready.notify_one();
    }

    void enqueue_input(rwn::desktop::InputEvent event) {
        if(resume_control_required || !connection_usable)return;
        const auto pointer_latest =
            event.kind == rwn::desktop::InputKind::pointer_move;
        auto& last_sequence = pointer_latest ? next_pointer_input_sequence : next_reliable_input_sequence;
        event.sequence = last_sequence + 1U;
        event.occurred_at_us = steady_timestamp_us();
        const auto input_class = pointer_latest
            ? rwn::desktop::VisualInputTraceClass::pointer_latest
            : rwn::desktop::VisualInputTraceClass::reliable;
        if (const auto trace_lifecycle = current_lifecycle(); trace_lifecycle) {
            trace_lifecycle->record(
                rwn::desktop::VisualLifecycleStage::input_captured, 0,
                event.occurred_at_us, rwn::desktop::VisualTraceEvent{
                    .input_correlation_id = event.occurred_at_us,
                    .input_sequence = event.sequence,
                    .input_trace_class = input_class,
                });
        }
        enqueue_control({
            .type = rwn::desktop::ReverseControlType::input_event,
            .payload = rwn::desktop::encode_input_event(event),
            .occurred_at_us = event.occurred_at_us,
            .input_correlation_id = event.occurred_at_us,
            .input_sequence = event.sequence,
            .input_trace_class = input_class,
        }, pointer_latest);
        last_sequence = event.sequence;
        if (pointer_latest)
            forwarded_pointer_position.emplace(static_cast<std::uint16_t>(event.value_a),
                                               static_cast<std::uint16_t>(event.value_b));
    }

    void enqueue_release_all() {
        held_keys = {};
        const auto occurred_at_us = steady_timestamp_us();
        enqueue_control({
            .type = rwn::desktop::ReverseControlType::release_all_input,
            .payload = {},
            .occurred_at_us = occurred_at_us,
            .input_correlation_id = occurred_at_us,
            .input_trace_class =
                rwn::desktop::VisualInputTraceClass::release_all,
        }, false);
    }

    void enqueue_keyboard_state() {
        if (!interactive || resume_control_required || !connection_usable) return;
        enqueue_control({
            .type = rwn::desktop::ReverseControlType::keyboard_state,
            .payload = rwn::desktop::encode_keyboard_state(held_keys),
            .occurred_at_us = steady_timestamp_us(),
        }, false);
    }

    void focus_acquired() noexcept {
        if (interactive) input_focus.focus_acquired();
    }

    void release_input_for_focus_loss() {
        if (!interactive) return;
        const auto captured_buttons = std::exchange(forwarded_pointer_buttons, 0U);
        consume_resume_button_up = false;
        if (captured_buttons && GetCapture() == window) ReleaseCapture();
        if (input_focus.focus_lost()) enqueue_release_all();
    }

    void install_cursor_shape(
        const rwn::desktop::VisualCursorShape& shape) {
        if (!interactive) return;
        auto created = create_hardware_cursor(shape);
        std::lock_guard lock(mutex);
        if (const auto existing = cursor_cache.find(shape.shape_id);
            existing != cursor_cache.end()) {
            DestroyCursor(created);
            current_cursor = existing->second;
            return;
        }
        while (cursor_cache.size() >= 32U) {
            auto oldest = cursor_cache.begin();
            if (oldest->second == current_cursor &&
                std::next(oldest) != cursor_cache.end()) {
                ++oldest;
            }
            DestroyCursor(oldest->second);
            cursor_cache.erase(oldest);
        }
        cursor_cache.emplace(shape.shape_id, created);
        current_cursor = created;
    }

    HCURSOR interactive_cursor() {
        std::lock_guard lock(mutex);
        if (!remote_cursor.visible) return nullptr;
        if (windows_lan_pointer && remote_cursor_received && remote_cursor.shape_id == 0)
            return LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        return current_cursor;
    }

    void initialize_visual_trace(const std::filesystem::path& path) {
        rwn::desktop::validate_visual_trace_destination(path);
        trace_file = CreateFileW(
            path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (trace_file == INVALID_HANDLE_VALUE) {
            throw std::runtime_error("create visual trace file failed");
        }
        visual_trace_enabled = true;
        trace_queue = std::make_unique<rwn::desktop::VisualTraceQueue>();
        trace_writer = std::jthread([this](const std::stop_token stop) {
            std::uint64_t file_bytes{};
            try {
                while (!stop.stop_requested() || trace_queue->size() != 0) {
                    auto event = trace_queue->wait_pop(
                        std::chrono::milliseconds{100});
                    if (!event) continue;
                    auto line = rwn::desktop::render_visual_trace_json(*event);
                    line.push_back('\n');
                    if (line.size() >
                        rwn::desktop::maximum_visual_trace_file_bytes -
                            file_bytes) {
                        trace_invalid.store(true);
                        trace_write_dropped.fetch_add(1);
                        continue;
                    }
                    write_exact(trace_file, line);
                    file_bytes += line.size();
                }
            } catch (const std::exception& error) {
                trace_invalid.store(true);
                set_status(utf8_to_utf16(error.what()));
            }
        });
        visual_watchdog = std::jthread([this](const std::stop_token stop) {
            std::optional<rwn::desktop::VisualLivenessWatchdog> watchdog;
            while (!stop.stop_requested()) {
                if (!video_liveness_enabled.load(std::memory_order_acquire)) {
                    watchdog.reset();
                    std::this_thread::sleep_for(std::chrono::milliseconds{10});
                    continue;
                }
                if (!watchdog) {
                    watchdog.emplace(
                        rwn::desktop::VisualLifecycleDomain::windows);
                }
                std::shared_ptr<rwn::desktop::VisualLifecycleTracker> tracker;
                {
                    std::lock_guard lock(lifecycle_mutex);
                    tracker = lifecycle;
                }
                if (tracker) {
                    const auto now_us = steady_timestamp_us();
                    if (const auto event = watchdog->poll(
                            tracker->snapshot(), now_us)) {
                        tracker->record(
                            event->recovered
                                ? rwn::desktop::VisualLifecycleStage::
                                      visual_recovered
                                : rwn::desktop::VisualLifecycleStage::
                                      visual_stall,
                            event->frame_id, now_us,
                            rwn::desktop::VisualTraceEvent{
                                .related_stage = event->related_stage,
                                .stalled_us = event->stalled_us,
                            });
                    }
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{10});
            }
        });
    }

    std::shared_ptr<rwn::desktop::VisualLifecycleTracker> ensure_lifecycle(
        const std::uint64_t session_generation) {
        std::lock_guard lock(lifecycle_mutex);
        if (!visual_trace_enabled) return {};
        if (session_generation == 0) {
            throw std::invalid_argument("visual trace session is zero");
        }
        if (!lifecycle) {
            lifecycle_session_generation = session_generation;
            lifecycle =
                std::make_shared<rwn::desktop::VisualLifecycleTracker>(
                    rwn::desktop::VisualTraceHost::windows,
                    session_generation, trace_queue.get());
        } else if (session_generation != lifecycle_session_generation) {
            throw std::runtime_error(
                "visual trace session changed without state reset");
        }
        return lifecycle;
    }

    std::shared_ptr<rwn::desktop::VisualLifecycleTracker> current_lifecycle() {
        std::lock_guard lock(lifecycle_mutex);
        return lifecycle;
    }

    void enqueue_remote_trace(const std::string_view json) {
        if (!visual_trace_enabled) return;
        const auto event = rwn::desktop::decode_visual_trace_json(json);
        if (event.host != rwn::desktop::VisualTraceHost::mac) {
            throw std::invalid_argument("remote visual trace host is invalid");
        }
        if (!trace_queue->try_push(event)) trace_invalid.store(true);
    }

    void set_status(std::wstring value) {
        {
            std::lock_guard lock(mutex);
            status = std::move(value);
            title = std::wstring(L"Remote Workspace Viewer [") +
                (interactive ? (resume_control_required?L"CONTROL PAUSED - click to resume":L"CONTROL") : L"VIEW ONLY") + L"] - " + status;
        }
        if (window != nullptr) PostMessageW(window, status_changed_message, 0, 0);
    }

    void stop() {
        if (stopping.exchange(true)) return;
        if(clipboard)clipboard->set_enabled(false);
        if(clipboard_reader.joinable())clipboard_reader.request_stop();
        if (tls_heartbeat.joinable()) tls_heartbeat.request_stop();
        if (tls || (interactive && input_write != nullptr)) {
            {
                std::lock_guard lock(control_mutex);
                if (interactive) reliable_control.push_back({
                    .type = rwn::desktop::ReverseControlType::
                        release_all_input,
                    .payload = {},
                    .occurred_at_us = steady_timestamp_us(),
                    .order = ++next_control_order,
                    .input_epoch = input_epoch,
                });
                // Only a deliberate close (the window, or the local escape
                // that closes it) ends a Windows selector session for good;
                // stops for a drop, a reconnect or a host session_end do not.
                if (tls && send_session_close && user_closed) reliable_control.push_back({
                    .type = rwn::desktop::ReverseControlType::session_close,
                    .payload = {},
                    .occurred_at_us = steady_timestamp_us(),
                    .order = ++next_control_order,
                    .input_epoch = input_epoch,
                });
                control_closing = true;
            }
            control_ready.notify_all();
            if (control_writer.joinable()) {
                if (tls) {
                    // The releases and the goodbye leave at once on a
                    // connection that works; one that stands still must not
                    // hold the window.
                    std::unique_lock lock(control_mutex);
                    const bool written = control_written.wait_for(
                        lock, std::chrono::seconds{1}, [&] { return control_writer_done; });
                    lock.unlock();
                    if (!written) tls->cancel();
                }
                control_writer.join();
            }
        }
        if (tls) tls->cancel();
        if(clipboard_reader.joinable())clipboard_reader.join();
        if(clipboard){
            auto retiring=std::move(clipboard);
            std::atomic_bool retired{};
            std::thread retire([&]{retiring.reset();retired.store(true);});
            // Clipboard APIs may synchronously notify the owner window. Keep
            // servicing sent messages while joining; do not dispatch queued input.
            while(!retired.load()){
                MSG sent{};PeekMessageW(&sent,nullptr,0,0,PM_NOREMOVE);Sleep(1);
            }
            retire.join();
        }
        clipboard_backend.reset();
        if (tls_heartbeat.joinable()) tls_heartbeat.join();
        if (compositor.joinable()) compositor.request_stop();
        { std::lock_guard lock(mutex); } // The reader either sees `stopping` or waits by now.
        snapshot_room.notify_all();
        compositor_ready.notify_all();
        if (input_write != nullptr) {
            CloseHandle(input_write);
            input_write = nullptr;
        }
        if (ssh_process != nullptr) {
            if (WaitForSingleObject(ssh_process, 250) != WAIT_OBJECT_0) {
                static_cast<void>(TerminateProcess(ssh_process, 0));
                static_cast<void>(WaitForSingleObject(ssh_process, 2'000));
            }
        }
        if (output_read != nullptr) {
            CloseHandle(output_read);
            output_read = nullptr;
        }
        if (error_read != nullptr) {
            CloseHandle(error_read);
            error_read = nullptr;
        }
        if (frame_reader.joinable()) frame_reader.join();
        if (error_reader.joinable()) error_reader.join();
        if (compositor.joinable()) compositor.join();
        if (visual_watchdog.joinable()) {
            visual_watchdog.request_stop();
            visual_watchdog.join();
        }
        if (trace_queue) trace_queue->close();
        if (trace_writer.joinable()) {
            trace_writer.request_stop();
            trace_writer.join();
        }
        if (trace_file != INVALID_HANDLE_VALUE) {
            CloseHandle(trace_file);
            trace_file = INVALID_HANDLE_VALUE;
        }
        if (ssh_process != nullptr) {
            CloseHandle(ssh_process);
            ssh_process = nullptr;
        }
        for (const auto& [unused, cursor] : cursor_cache) {
            static_cast<void>(unused);
            DestroyCursor(cursor);
        }
        cursor_cache.clear();
        current_cursor = nullptr;
    }

    ~ViewerState() { stop(); }
};

using SnapshotIdentity = std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>;
SnapshotIdentity snapshot_identity(const SnapshotCommand& command) noexcept {
    return {command.session_generation, command.representation_epoch, command.frame_id};
}

void compositor_loop(ViewerState& state, const std::stop_token stop) {
    std::uint64_t handled_revision{};
    std::uint64_t last_frame_id{};
    // The snapshot the renderer is receiving, and the last one that expired.
    std::optional<SnapshotIdentity> active_snapshot;
    std::optional<SnapshotIdentity> expired_snapshot;
    // Parts of a patched picture that are applied and not shown yet. Made with
    // the first of them: by then the Viewer has answered the host's offer.
    std::optional<rwn::viewer::PictureHold> hold;
    std::uint64_t held_epoch{};
    std::uint64_t held_frame_id{};
    std::uint32_t held_width{}, held_height{};
    // Without a video picture the pointer goes by the size of the exact one on
    // the screen. That cannot wait for a commit: while a film runs in a session
    // without video none comes.
    const auto show_held = [&] {
        static_cast<void>(state.renderer->present_progress(state.window, held_frame_id));
        state.exact_surface_width.store(held_width, std::memory_order_release);
        state.exact_surface_height.store(held_height, std::memory_order_release);
    };
    const auto note_shown = [&] {
        const auto counts = hold->take_counts();
        state.pictures_whole.fetch_add(counts.whole, std::memory_order_relaxed);
        state.pictures_unfinished.fetch_add(counts.unfinished, std::memory_order_relaxed);
        if (counts.longest_us > state.picture_longest_wait_us.load(std::memory_order_relaxed))
            state.picture_longest_wait_us.store(counts.longest_us, std::memory_order_relaxed);
    };
    // A decoded picture; the one already shown is shown again (a resize).
    const auto show_video = [&](const DisplayFrame& frame) {
        try {
            // A resize re-presents the committed texture. Re-decoding the last
            // video frame here would replace an exact snapshot with old lossy
            // pixels and can leave the resized window stale until new traffic.
            if (state.visual_protocol && frame.nv12.frame_id == last_frame_id &&
                state.renderer->present_framebuffer(state.window))
                return;
            std::optional<rwn::viewer::D3D11RenderReceipt> receipt;
            if (state.visual_protocol) {
                const auto previous_epoch = state.canonical_framebuffer.representation_epoch();
                const auto previous_representation = state.canonical_framebuffer.representation();
                if (frame.representation_epoch < previous_epoch) return;
                if (!state.canonical_framebuffer.enter_representation(
                        rwn::desktop::VisualRepresentation::video, frame.representation_epoch)) {
                    throw std::runtime_error("stale H.264 representation epoch");
                }
                if ((previous_epoch != frame.representation_epoch ||
                     previous_representation != rwn::desktop::VisualRepresentation::video) &&
                    !frame.epoch_opened_by_idr) {
                    throw std::runtime_error("video representation transition requires IDR");
                }
                receipt = state.renderer->render_persistent(state.window, frame.nv12);
                // It covers the parts of a patched picture.
                if (hold) hold->dropped();
                // A new surface size dropped the exact frame kept for a
                // restore; the canonical state must not offer it any more.
                if (!state.renderer->has_retained_exact()) state.canonical_framebuffer.forget_retained_exact();
                if (!state.canonical_framebuffer.commit_video(frame.representation_epoch, frame.nv12.frame_id))
                    throw std::runtime_error("H.264 canonical framebuffer commit rejected");
            } else {
                state.renderer->render(state.window, frame.nv12);
            }
            if (last_frame_id == frame.nv12.frame_id) return;
            last_frame_id = frame.nv12.frame_id;
            state.rendered_frames.fetch_add(1, std::memory_order_relaxed);
            const auto presented_at_us = receipt ? receipt->present_submitted_at_us : steady_timestamp_us();
            if (receipt) {
                state.record_present_receipt(*receipt);
                auto lifecycle = state.current_lifecycle();
                if (lifecycle) {
                    lifecycle->record(rwn::desktop::VisualLifecycleStage::framebuffer_commit, receipt->frame_id,
                                      receipt->framebuffer_committed_at_us);
                    lifecycle->record(rwn::desktop::VisualLifecycleStage::present_submitted, receipt->frame_id,
                                      receipt->present_submitted_at_us);
                }
            }
            std::lock_guard lock(state.mutex);
            state.decoded_ready_to_present_ms.push_back(
                static_cast<double>(presented_at_us - frame.decoded_ready_at_us) / 1000.0);
        } catch (const std::exception& error) {
            if (state.tls && !state.stopping) state.report_tls_failure("render", error, true);
            state.set_status(utf8_to_utf16(error.what()));
        }
    };
    while (!stop.stop_requested() && !state.stopping) {
        std::shared_ptr<const DisplayFrame> frame;
        std::optional<SnapshotCommand> snapshot_command;
        std::uint64_t revision{};
        {
            std::unique_lock lock(state.mutex);
            static_cast<void>(state.compositor_ready.wait_for(
                lock, stop, std::chrono::milliseconds{10}, [&] {
                    return state.stopping ||
                        !state.snapshot_commands.empty() ||
                        state.frame_revision != handled_revision;
                }));
            if (stop.stop_requested() || state.stopping) break;
            if (!state.snapshot_commands.empty()) {
                snapshot_command = std::move(state.snapshot_commands.front());
                state.snapshot_commands.pop_front();
                state.snapshot_room.notify_one();
            } else {
                frame = state.frame;
                revision = state.frame_revision;
            }
        }
        // A snapshot expires only when its bytes stop arriving, never for
        // taking long: 8 MB of 1080p BGRA needs seconds over a relay.
        // Read the last progress before now: the reader may stamp a later
        // microsecond in between, and an unsigned "now - last" would wrap.
        const auto last_progress =
            state.snapshot_started_at_us == 0
                ? 0U
                : std::max(state.snapshot_started_at_us, state.snapshot_progress_at_us.load(std::memory_order_acquire));
        const auto checked_at = steady_timestamp_us();
        if (state.snapshot_started_at_us != 0 && checked_at > last_progress &&
            checked_at - last_progress > snapshot_stall_budget_us) {
            state.renderer->cancel_full_snapshot();
            state.snapshot_started_at_us = 0;
            expired_snapshot = active_snapshot;
            ++state.snapshot_cancels;
            // No future visual event is required to recover an expired upload.
            // Clearing the start time above makes this request one-shot.
            if (state.interactive) {
                try {
                    state.enqueue_control({
                        .type = rwn::desktop::ReverseControlType::request_full_snapshot,
                        .payload = {},
                        .occurred_at_us = steady_timestamp_us(),
                    }, false);
                } catch (const std::exception& error) {
                    state.set_status(utf8_to_utf16(error.what()));
                    continue;
                }
            }
            state.set_status(
                L"FULL_SNAPSHOT timed out; retained prior framebuffer");
        }
        // The rest of an expired snapshot may still arrive: it is dropped
        // here, since the renderer no longer holds that upload and would
        // otherwise end the session with a non-retryable error.
        if (snapshot_command && expired_snapshot &&
            (snapshot_command->kind == SnapshotCommandKind::chunk ||
             snapshot_command->kind == SnapshotCommandKind::commit) &&
            snapshot_identity(*snapshot_command) == *expired_snapshot)
            continue;
        // Nothing more came for a picture that waits: it is shown as far as
        // it got.
        if (!snapshot_command && hold && hold->due(steady_timestamp_us()))
            snapshot_command = SnapshotCommand{.kind = SnapshotCommandKind::progressive_show,
                                               .representation_epoch = held_epoch,
                                               .frame_id = held_frame_id};
        if (snapshot_command) {
            try {
                switch (snapshot_command->kind) {
                    case SnapshotCommandKind::begin:
                        static_cast<void>(state.ensure_lifecycle(
                            snapshot_command->session_generation));
                        if (!state.canonical_framebuffer.enter_representation(
                                rwn::desktop::VisualRepresentation::snapshot,
                                snapshot_command->representation_epoch)) {
                            throw std::runtime_error(
                                "stale snapshot representation epoch");
                        }
                        state.h264_quality_reference.clear();
                        state.h264_quality_frame_id = 0;
                        state.h264_quality_mismatches = 0;
                        state.h264_quality_absolute_error = 0;
                        state.h264_quality_squared_error = 0;
                        if (state.verify_exact_pixels &&
                            state.canonical_framebuffer.quality() ==
                                rwn::desktop::FramebufferQuality::lossy &&
                            state.canonical_framebuffer.committed_frame_id() ==
                                snapshot_command->frame_id) {
                            state.h264_quality_reference =
                                state.renderer->committed_framebuffer_bgra();
                            state.h264_quality_frame_id =
                                snapshot_command->frame_id;
                        }
                        state.renderer->begin_full_snapshot(
                            snapshot_command->width,
                            snapshot_command->height);
                        active_snapshot = snapshot_identity(*snapshot_command);
                        expired_snapshot.reset();
                        state.snapshot_started_at_us = steady_timestamp_us();
                        break;
                    case SnapshotCommandKind::chunk:
                        if (!state.h264_quality_reference.empty()) {
                            if (snapshot_command->chunk_offset >
                                    state.h264_quality_reference.size() ||
                                snapshot_command->bytes.size() >
                                    state.h264_quality_reference.size() -
                                        snapshot_command->chunk_offset) {
                                throw std::runtime_error(
                                    "quality evidence chunk exceeds reference");
                            }
                            const auto* reference =
                                state.h264_quality_reference.data() +
                                snapshot_command->chunk_offset;
                            for (std::size_t index = 0;
                                 index < snapshot_command->bytes.size(); ++index) {
                                const auto actual = std::to_integer<unsigned>(
                                    reference[index]);
                                const auto expected = std::to_integer<unsigned>(
                                    snapshot_command->bytes[index]);
                                const auto difference = actual > expected
                                    ? actual - expected : expected - actual;
                                state.h264_quality_mismatches +=
                                    difference != 0 ? 1U : 0U;
                                state.h264_quality_absolute_error += difference;
                                state.h264_quality_squared_error +=
                                    difference * difference;
                            }
                        }
                        state.renderer->write_full_snapshot_chunk(
                            snapshot_command->chunk_offset,
                            snapshot_command->bytes);
                        break;
                    case SnapshotCommandKind::commit: {
                        if (!state.canonical_framebuffer.can_commit_snapshot(
                                snapshot_command->representation_epoch,
                                snapshot_command->frame_id)) {
                            throw std::runtime_error(
                                "snapshot canonical commit precondition failed");
                        }
                        const auto receipt =
                            state.renderer->commit_full_snapshot(
                                state.window, snapshot_command->frame_id);
                        state.record_present_receipt(receipt);
                        if (!state.canonical_framebuffer.commit_snapshot(
                                snapshot_command->representation_epoch,
                                snapshot_command->frame_id)) {
                            throw std::logic_error(
                                "snapshot state changed during compositor commit");
                        }
                        state.exact_surface_width.store(
                            snapshot_command->width,
                            std::memory_order_release);
                        state.exact_surface_height.store(
                            snapshot_command->height,
                            std::memory_order_release);
                        auto lifecycle = state.current_lifecycle();
                        if (lifecycle) {
                            const rwn::desktop::VisualTraceEvent metadata{
                                .representation_epoch =
                                    snapshot_command->representation_epoch,
                                .representation_mode =
                                    rwn::desktop::VisualRepresentationMode::snapshot,
                            };
                            lifecycle->record(
                                rwn::desktop::VisualLifecycleStage::framebuffer_commit,
                                receipt.frame_id,
                                receipt.framebuffer_committed_at_us,
                                metadata);
                            lifecycle->record(
                                rwn::desktop::VisualLifecycleStage::present_submitted,
                                receipt.frame_id,
                                receipt.present_submitted_at_us,
                                metadata);
                            if (!state.h264_quality_reference.empty() &&
                                state.h264_quality_frame_id == receipt.frame_id) {
                                lifecycle->record(
                                    rwn::desktop::VisualLifecycleStage::
                                        h264_quality_compare,
                                    receipt.frame_id, steady_timestamp_us(),
                                    rwn::desktop::VisualTraceEvent{
                                        .representation_epoch =
                                            snapshot_command->representation_epoch,
                                        .payload_bytes =
                                            state.h264_quality_reference.size(),
                                        .verification_mismatches =
                                            state.h264_quality_mismatches,
                                        .absolute_error_sum =
                                            state.h264_quality_absolute_error,
                                        .squared_error_sum =
                                            state.h264_quality_squared_error,
                                    });
                            }
                        }
                        state.h264_quality_reference.clear();
                        state.h264_quality_frame_id = 0;
                        const auto ack =
                            state.canonical_framebuffer.take_commit_ack(
                                snapshot_command->session_generation,
                                snapshot_command->canonical_sha256);
                        if (!ack) {
                            throw std::logic_error(
                                "snapshot commit did not produce ACK");
                        }
                        const auto ack_created_at_us = steady_timestamp_us();
                        if (lifecycle) {
                            lifecycle->record(
                                rwn::desktop::VisualLifecycleStage::ack_created,
                                ack->frame_id, ack_created_at_us,
                                rwn::desktop::VisualTraceEvent{
                                    .representation_epoch =
                                        ack->representation_epoch,
                                    .representation_mode =
                                        rwn::desktop::VisualRepresentationMode::snapshot,
                                });
                        }
                        state.enqueue_control({
                            .type = rwn::desktop::ReverseControlType::
                                frame_commit_ack,
                            .payload = rwn::desktop::encode_frame_commit_ack(*ack),
                            .occurred_at_us = ack_created_at_us,
                            .trace_session_generation =
                                ack->session_generation,
                            .trace_representation_epoch =
                                ack->representation_epoch,
                            .trace_frame_id = ack->frame_id,
                        }, false);
                        const auto ack_enqueued_at_us = steady_timestamp_us();
                        if (lifecycle) {
                            lifecycle->record(
                                rwn::desktop::VisualLifecycleStage::ack_enqueued,
                                ack->frame_id, ack_enqueued_at_us,
                                rwn::desktop::VisualTraceEvent{
                                    .representation_epoch =
                                        ack->representation_epoch,
                                    .representation_mode =
                                        rwn::desktop::VisualRepresentationMode::snapshot,
                                });
                        }
                        state.snapshot_commit_to_ack_us.store(
                            ack_enqueued_at_us -
                                receipt.framebuffer_committed_at_us,
                            std::memory_order_relaxed);
                        state.snapshot_started_at_us = 0;
                        ++state.snapshot_commits;
                        break;
                    }
                    case SnapshotCommandKind::rect_transaction: {
                        if (!state.canonical_framebuffer.enter_representation(
                                rwn::desktop::VisualRepresentation::rect,
                                snapshot_command->representation_epoch) ||
                            !state.canonical_framebuffer.begin_rect(
                                snapshot_command->representation_epoch,
                                snapshot_command->base_frame_id,
                                snapshot_command->frame_id)) {
                            throw std::runtime_error(
                                "raw rectangle canonical precondition failed");
                        }
                        // After video: patch the exact frame kept from before it.
                        if (state.canonical_framebuffer.restoring_retained_exact()) {
                            state.renderer->begin_framebuffer_restore();
                        }
                        const auto patch_started_at_us = steady_timestamp_us();
                        for (const auto& rectangle :
                             snapshot_command->rectangles) {
                            state.renderer->patch_bgra(
                                rectangle.x, rectangle.y,
                                rectangle.width, rectangle.height,
                                rectangle.row_stride, rectangle.bgra);
                        }
                        auto lifecycle = state.current_lifecycle();
                        const auto verification =
                            state.renderer->verify_working_bgra(
                                snapshot_command->rectangles);
                        if (lifecycle) {
                            lifecycle->record(
                                rwn::desktop::VisualLifecycleStage::
                                    gpu_exact_verify,
                                snapshot_command->frame_id,
                                steady_timestamp_us(),
                                rwn::desktop::VisualTraceEvent{
                                    .representation_epoch =
                                        snapshot_command->representation_epoch,
                                    .stage_duration_us = verification.duration_us,
                                    .payload_bytes = verification.verified_bytes,
                                    .rectangle_count =
                                        static_cast<std::uint32_t>(
                                            snapshot_command->rectangles.size()),
                                    .verification_mismatches =
                                        verification.mismatched_bytes,
                                    .absolute_error_sum =
                                        verification.absolute_error_sum,
                                    .squared_error_sum =
                                        verification.squared_error_sum,
                                });
                        }
                        if (verification.mismatched_bytes != 0) {
                            state.trace_invalid.store(true);
                            throw std::runtime_error(
                                "working RAW_RECT GPU pixels are not exact");
                        }
                        const auto receipt = state.renderer->commit_framebuffer(
                            state.window, snapshot_command->frame_id);
                        state.record_present_receipt(receipt);
                        const auto patch_finished_at_us = steady_timestamp_us();
                        if (!state.canonical_framebuffer.commit_rect(
                                snapshot_command->representation_epoch,
                                snapshot_command->base_frame_id,
                                snapshot_command->frame_id)) {
                            throw std::logic_error(
                                "raw rectangle state changed during commit");
                        }
                        if (lifecycle) {
                            const rwn::desktop::VisualTraceEvent metadata{
                                .representation_epoch =
                                    snapshot_command->representation_epoch,
                                .representation_mode =
                                    rwn::desktop::VisualRepresentationMode::rect_exact,
                            };
                            std::uint64_t patch_bytes{};
                            for (const auto& rectangle :
                                 snapshot_command->rectangles) {
                                patch_bytes += rectangle.bgra.size();
                            }
                            lifecycle->record(
                                rwn::desktop::VisualLifecycleStage::gpu_patch,
                                receipt.frame_id, patch_finished_at_us,
                                rwn::desktop::VisualTraceEvent{
                                    .representation_epoch =
                                        snapshot_command->representation_epoch,
                                    .stage_duration_us =
                                        patch_finished_at_us -
                                        patch_started_at_us,
                                    .payload_bytes = patch_bytes,
                                    .rectangle_count = static_cast<std::uint32_t>(
                                        snapshot_command->rectangles.size()),
                                });
                            lifecycle->record(
                                rwn::desktop::VisualLifecycleStage::framebuffer_commit,
                                receipt.frame_id,
                                receipt.framebuffer_committed_at_us, metadata);
                            lifecycle->record(
                                rwn::desktop::VisualLifecycleStage::present_submitted,
                                receipt.frame_id,
                                receipt.present_submitted_at_us, metadata);
                        }
                        const auto ack =
                            state.canonical_framebuffer.take_commit_ack(
                                snapshot_command->session_generation,
                                snapshot_command->canonical_sha256);
                        if (!ack) {
                            throw std::logic_error(
                                "raw rectangle commit did not produce ACK");
                        }
                        const auto ack_created_at_us = steady_timestamp_us();
                        if (lifecycle) {
                            lifecycle->record(
                                rwn::desktop::VisualLifecycleStage::ack_created,
                                ack->frame_id, ack_created_at_us,
                                rwn::desktop::VisualTraceEvent{
                                    .representation_epoch =
                                        ack->representation_epoch,
                                    .representation_mode =
                                        rwn::desktop::VisualRepresentationMode::rect_exact,
                                });
                        }
                        state.enqueue_control({
                            .type = rwn::desktop::ReverseControlType::
                                frame_commit_ack,
                            .payload = rwn::desktop::encode_frame_commit_ack(*ack),
                            .occurred_at_us = ack_created_at_us,
                            .trace_session_generation = ack->session_generation,
                            .trace_representation_epoch =
                                ack->representation_epoch,
                            .trace_frame_id = ack->frame_id,
                        }, false);
                        const auto ack_enqueued_at_us = steady_timestamp_us();
                        if (lifecycle) {
                            lifecycle->record(
                                rwn::desktop::VisualLifecycleStage::ack_enqueued,
                                ack->frame_id, ack_enqueued_at_us,
                                rwn::desktop::VisualTraceEvent{
                                    .representation_epoch =
                                        ack->representation_epoch,
                                    .representation_mode =
                                        rwn::desktop::VisualRepresentationMode::rect_exact,
                                });
                        }
                        state.rect_commit_to_ack_us.store(
                            ack_enqueued_at_us -
                                receipt.framebuffer_committed_at_us,
                            std::memory_order_relaxed);
                        ++state.rect_commits;
                        break;
                    }
                    case SnapshotCommandKind::progressive_batch: {
                        if (!hold) hold.emplace(state.whole_pictures.load(std::memory_order_acquire));
                        for (const auto& step : snapshot_command->progressive) {
                            const bool fresh = state.renderer->ensure_exact(step.surface_width, step.surface_height);
                            held_width = step.surface_width;
                            held_height = step.surface_height;
                            if (step.copy) {
                                if (fresh) throw std::runtime_error("retained exact picture lost; recovery requested");
                                state.renderer->copy_exact(step.surface_copy);
                                state.progressive_copies.fetch_add(1, std::memory_order_relaxed);
                            } else if (step.coarse) {
                                state.renderer->coarse_shown(step.x, step.y, step.width, step.height, step.bgra);
                                state.progressive_coarse.fetch_add(1, std::memory_order_relaxed);
                            } else if (step.restore) {
                                // The retained exact picture the host mirrors
                                // is gone (a new surface size since).
                                if (fresh) throw std::runtime_error("retained exact picture lost; recovery requested");
                                state.renderer->restore_exact(step.rects);
                                state.progressive_restores.fetch_add(1, std::memory_order_relaxed);
                            } else {
                                state.renderer->patch_exact(step.x, step.y, step.width, step.height, step.bgra);
                                state.progressive_patches.fetch_add(1, std::memory_order_relaxed);
                            }
                        }
                        held_epoch = snapshot_command->representation_epoch;
                        held_frame_id = snapshot_command->frame_id;
                        hold->applied(steady_timestamp_us());
                        // Its parts wait for the rest: shown as they come they
                        // are half the new picture and half the old (torn).
                        if (snapshot_command->whole || hold->due(steady_timestamp_us())) {
                            show_held();
                            if (snapshot_command->whole) hold->shown(steady_timestamp_us());
                            else hold->given_up(steady_timestamp_us());
                            note_shown();
                        }
                        break;
                    }
                    case SnapshotCommandKind::progressive_show: {
                        show_held();
                        hold->given_up(steady_timestamp_us());
                        note_shown();
                        break;
                    }
                    case SnapshotCommandKind::progressive_commit: {
                        if (!state.canonical_framebuffer.enter_representation(
                                rwn::desktop::VisualRepresentation::snapshot,
                                snapshot_command->representation_epoch) ||
                            !state.canonical_framebuffer.commit_snapshot(
                                snapshot_command->representation_epoch, snapshot_command->frame_id)) {
                            throw std::runtime_error("progressive canonical commit precondition failed");
                        }
                        const auto digest = state.renderer->exact_sha256();
                        const auto receipt = state.renderer->present_progress(state.window, snapshot_command->frame_id);
                        state.record_present_receipt(receipt);
                        if (hold && hold->holding()) {
                            hold->shown(receipt.present_submitted_at_us);
                            note_shown();
                        }
                        state.exact_surface_width.store(snapshot_command->width, std::memory_order_release);
                        state.exact_surface_height.store(snapshot_command->height, std::memory_order_release);
                        const auto ack = state.canonical_framebuffer.take_commit_ack(
                            snapshot_command->session_generation, digest);
                        if (!ack) throw std::logic_error("progressive commit did not produce ACK");
                        state.enqueue_control({
                            .type = rwn::desktop::ReverseControlType::frame_commit_ack,
                            .payload = rwn::desktop::encode_frame_commit_ack(*ack),
                            .occurred_at_us = steady_timestamp_us(),
                            .trace_session_generation = ack->session_generation,
                            .trace_representation_epoch = ack->representation_epoch,
                            .trace_frame_id = ack->frame_id,
                        }, false);
                        state.progressive_commits.fetch_add(1, std::memory_order_relaxed);
                        break;
                    }
                    case SnapshotCommandKind::cancel:
                        if (hold && !snapshot_command->stream_over && hold->shown_on_reset()) {
                            show_held();
                            hold->given_up(steady_timestamp_us());
                            note_shown();
                        }
                        state.renderer->cancel_full_snapshot();
                        state.renderer->cancel_framebuffer_update();
                        if (hold) hold->dropped();
                        if (snapshot_command->last_video &&
                            snapshot_command->last_video->nv12.frame_id != last_frame_id)
                            show_video(*snapshot_command->last_video);
                        state.canonical_framebuffer.cancel_rect(
                            snapshot_command->representation_epoch);
                        state.snapshot_started_at_us = 0;
                        state.h264_quality_reference.clear();
                        state.h264_quality_frame_id = 0;
                        ++state.snapshot_cancels;
                        break;
                }
            } catch (const std::exception& error) {
                state.renderer->cancel_full_snapshot();
                if (state.tls && !state.stopping) state.report_tls_failure("snapshot", error, true);
                state.renderer->cancel_framebuffer_update();
                if (hold) hold->dropped();
                state.canonical_framebuffer.cancel_rect(
                    snapshot_command->representation_epoch);
                state.snapshot_started_at_us = 0;
                ++state.snapshot_cancels;
                if (snapshot_command->kind ==
                    SnapshotCommandKind::rect_transaction ||
                    snapshot_command->kind == SnapshotCommandKind::progressive_batch ||
                    snapshot_command->kind == SnapshotCommandKind::progressive_show ||
                    snapshot_command->kind == SnapshotCommandKind::progressive_commit) {
                    if (snapshot_command->kind == SnapshotCommandKind::rect_transaction) ++state.rect_cancels;
                    if (state.interactive || state.tls) {
                        state.enqueue_control({
                            .type = rwn::desktop::ReverseControlType::
                                request_full_snapshot,
                            .payload = {},
                            .occurred_at_us = steady_timestamp_us(),
                        }, false);
                    }
                }
                state.set_status(utf8_to_utf16(error.what()));
            }
            continue;
        }
        if (!frame) {
            if (revision != handled_revision && state.visual_protocol) {
                try {
                    static_cast<void>(state.renderer->present_framebuffer(state.window));
                } catch (const std::exception& error) {
                    state.set_status(utf8_to_utf16(error.what()));
                }
            }
            handled_revision = revision;
            state.rendered_revision.store(
                revision, std::memory_order_release);
            continue;
        }
        if (revision == handled_revision) continue;
        show_video(*frame);
        handled_revision = revision;
        state.rendered_revision.store(revision, std::memory_order_release);
    }
}

void control_writer_loop(ViewerState& state) {
    struct Done {
        ViewerState& state;
        ~Done() {
            { std::lock_guard lock(state.control_mutex); state.control_writer_done = true; }
            state.control_written.notify_all();
        }
    } done{state};
    try {
        while (true) {
            PendingControlMessage message;
            std::uint64_t wire_sequence{};
            {
                std::unique_lock lock(state.control_mutex);
                state.control_ready.wait(lock, [&] {
                    return state.control_closing ||
                        state.pointer_control.has_value() ||
                        !state.clipboard_control.empty() ||
                        state.receipt_control.has_value() ||
                        !state.reliable_control.empty();
                });
                if (!state.pointer_control &&
                    state.reliable_control.empty() && state.clipboard_control.empty() &&
                    !state.receipt_control) {
                    if (state.control_closing) break;
                    continue;
                }
                const auto pointer_first = state.pointer_control &&
                    (state.reliable_control.empty() ||
                     state.pointer_control->order <
                         state.reliable_control.front().order);
                if (pointer_first) {
                    message = std::move(*state.pointer_control);
                    state.pointer_control.reset();
                } else if (state.receipt_control &&
                           (state.reliable_control.empty() ||
                            state.receipt_control->order < state.reliable_control.front().order)) {
                    // Never ahead of what was queued before it (the answer to
                    // the visual offer, which a host needs before any receipt).
                    message = std::move(*state.receipt_control);
                    message.input_epoch = state.input_epoch;
                    state.receipt_control.reset();
                } else if(!state.reliable_control.empty()) {
                    message = std::move(state.reliable_control.front());
                    state.reliable_control.pop_front();
                } else {
                    message=std::move(state.clipboard_control.front());
                    message.input_epoch=state.input_epoch;
                    state.clipboard_control.pop_front();
                }
                wire_sequence = ++state.next_wire_sequence;
            }
            const auto header =
                rwn::desktop::encode_reverse_control_header({
                    .type = message.type,
                    .flags = 0,
                    .payload_size = static_cast<std::uint32_t>(
                        message.payload.size()),
                    .input_epoch = message.input_epoch,
                    .sequence = wire_sequence,
                    .occurred_at_us = message.occurred_at_us,
                });
            rwn::desktop::validate_reverse_control_payload(
                rwn::desktop::decode_reverse_control_header(header),
                message.payload);
            state.write_control(header);
            state.write_control(message.payload);
            if (message.input_correlation_id != 0U) {
                if (const auto lifecycle = state.current_lifecycle(); lifecycle) {
                    lifecycle->record(
                        rwn::desktop::VisualLifecycleStage::input_write_complete,
                        0, steady_timestamp_us(),
                        rwn::desktop::VisualTraceEvent{
                            .input_correlation_id =
                                message.input_correlation_id,
                            .input_epoch = message.input_epoch,
                            .input_sequence = message.input_sequence,
                            .input_trace_class = message.input_trace_class,
                        });
                }
            }
            if (message.type ==
                    rwn::desktop::ReverseControlType::frame_commit_ack &&
                message.trace_session_generation != 0) {
                auto lifecycle = state.ensure_lifecycle(
                    message.trace_session_generation);
                if (lifecycle) {
                    lifecycle->record(
                        rwn::desktop::VisualLifecycleStage::ack_write_complete,
                        message.trace_frame_id, steady_timestamp_us(),
                        rwn::desktop::VisualTraceEvent{
                            .representation_epoch =
                                message.trace_representation_epoch,
                        });
                }
            }
        }
        if (!state.tls) static_cast<void>(FlushFileBuffers(state.input_write));
    } catch (const std::exception& error) {
        if (state.tls) {
            if (!state.stopping) state.report_tls_failure("control", error);
            state.tls->cancel();
        }
        if (!state.stopping) {
            state.set_status(utf8_to_utf16(error.what()));
        }
    }
}

void frame_reader_loop(
    ViewerState& state,
    const bool visual_protocol,
    const bool raw_rect_experimental,
    const bool exact_only_requested) {
    try {
        std::unique_ptr<
            rwn::platform::windows::WindowsMediaFoundationH264Decoder> decoder;
        bool exact_only = exact_only_requested;
        // The codec of the RWV2 video the host sends (H.264 unless H.265 was
        // negotiated with a Windows host).
        auto video_codec = rwn::desktop::VideoCodec::h264;
        // After video, RAW_RECT may restore the exact frame kept from before
        // it (a Windows host that negotiated exact_restore).
        bool exact_restore = false;
        // What was negotiated with a Windows host, and whether it sends
        // progressive exact patches (then a visual_receipt follows each
        // read batch).
        std::uint32_t negotiated_visual{};
        bool progressive = false;
        if (!exact_only) {
            decoder = std::make_unique<
                rwn::platform::windows::WindowsMediaFoundationH264Decoder>(
                    state.renderer->native_device());
        } else if (const auto offer = state.windows_host
                       ? state.windows_visual_offer : std::nullopt) {
            // A Windows host offered video with exact refresh: H.265 when it
            // offered it and its decoder starts here, else H.264 when that
            // decoder starts. Answer either way so that the host knows;
            // without an answer it keeps sending exact pixels.
            using rwn::platform::windows::WindowsMediaFoundationH264Decoder;
            using rwn::desktop::VideoCodec;
            std::unique_ptr<WindowsMediaFoundationH264Decoder> hevc_decoder;
            std::unique_ptr<WindowsMediaFoundationH264Decoder> h264_decoder;
            if (raw_rect_experimental && !state.verify_exact_pixels) {
                if ((offer->capabilities & rwn::desktop::visual_capability_h265) != 0) {
                    try {
                        hevc_decoder = std::make_unique<WindowsMediaFoundationH264Decoder>(
                            state.renderer->native_device(), VideoCodec::hevc);
                    } catch (const std::exception& error) {
                        std::cerr << "LanPilot: H.265 decoder unavailable, trying H.264: " << error.what() << '\n';
                    }
                }
                if (!hevc_decoder) {
                    try {
                        h264_decoder = std::make_unique<WindowsMediaFoundationH264Decoder>(
                            state.renderer->native_device(), VideoCodec::h264);
                    } catch (const std::exception& error) {
                        std::cerr << "LanPilot: H.264 decoder unavailable, exact pixels only: "
                                  << error.what() << '\n';
                    }
                }
            }
            const auto answer = rwn::desktop::negotiate_visual_capabilities(
                offer, rwn::desktop::visual_answer_for(hevc_decoder != nullptr, h264_decoder != nullptr, true, true, true, true));
            negotiated_visual = answer;
            progressive = (answer & rwn::desktop::visual_capability_progressive) != 0;
            const bool whole_pictures = (answer & rwn::desktop::visual_capability_whole_pictures) != 0;
            state.whole_pictures.store(whole_pictures, std::memory_order_release);
            const auto codec = rwn::desktop::negotiated_video_codec(answer);
            if (codec == VideoCodec::hevc) decoder = std::move(hevc_decoder);
            else if (codec == VideoCodec::h264) decoder = std::move(h264_decoder);
            if (codec) video_codec = *codec;
            exact_only = decoder == nullptr;
            exact_restore = (answer & rwn::desktop::visual_capability_exact_restore) != 0;
            // The GPU copy per exact commit only when a restore can use it.
            if (state.renderer) state.renderer->set_retain_exact(exact_restore && !progressive);
            state.enqueue_control({
                .type = rwn::desktop::ReverseControlType::visual_capabilities,
                .payload = rwn::desktop::encode_visual_capabilities(answer),
                .occurred_at_us = steady_timestamp_us(),
            }, false);
            std::cerr << "LanPilot Windows picture: "
                      << (exact_only                                     ? "exact pixels"
                          : video_codec == rwn::desktop::VideoCodec::hevc ? "H.265 with exact refresh"
                                                                          : "H.264 with exact refresh")
                      << (progressive ? ", progressive patches" : "")
                      << (whole_pictures ? ", whole pictures" : "")
                      << '\n';
        }
        if (exact_only) {
            state.set_status(
                L"Exact-only: Media Foundation decoder not started");
        }
        std::array<
            std::byte,
            rwn::desktop::encoded_preview_frame_header_size> wire{};
        auto report_started = std::chrono::steady_clock::now();
        std::uint64_t report_received{};
        std::uint64_t report_decoded{};
        std::uint64_t report_bytes{};
        std::uint64_t last_rendered{};
        std::uint64_t last_replacements{};
        std::int64_t minimum_clock_delta =
            std::numeric_limits<std::int64_t>::max();
        std::vector<double> decode_ms;
        std::vector<double> receive_to_submit_ms;
        std::vector<double> dynamic_frame_age_ms;
        // Only the first frame of each capture: tail repeats re-encode a capture
        // with its own capture time, so their age includes the repeat delay.
        std::vector<double> fresh_frame_age_ms;
        std::uint64_t last_aged_frame_id{};
        std::size_t maximum_mf_lineage{};
        std::size_t maximum_mf_ready{};
        bool mf_low_latency{};
        bool mf_d3d11_output{};
        rwn::desktop::VisualSequenceTracker visual_sequence;
        struct IncomingSnapshot {
            std::uint64_t session_generation{};
            std::uint64_t representation_epoch{};
            std::uint64_t frame_id{};
            std::uint32_t width{};
            std::uint32_t height{};
            std::uint32_t total_bytes{};
            std::uint32_t next_offset{};
            std::uint32_t gpu_upload_offset{};
            std::vector<std::byte> gpu_upload_bytes;
            rwn::core::Sha256Accumulator canonical_hash;
        };
        struct IncomingRect {
            std::uint64_t session_generation{};
            std::uint64_t representation_epoch{};
            std::uint64_t base_frame_id{};
            std::uint64_t target_frame_id{};
            rwn::desktop::RawRectTransactionGuard guard;
            std::vector<rwn::desktop::VisualRawRect> rectangles;
        };
        std::optional<IncomingSnapshot> incoming_snapshot;
        std::optional<IncomingRect> incoming_rect;
        std::uint64_t pixel_representation_epoch{};
        // The last exact frame (snapshot or RAW_RECT commit): what RAW_RECT
        // builds on, also after video when exact_restore keeps it.
        std::uint64_t exact_frame_id{};
        // Its surface size: video of another size replaces the surface, and
        // the exact frame kept with it (no restore from it then).
        std::uint32_t exact_width{};
        std::uint32_t exact_height{};
        rwn::core::Sha256Digest pixel_canonical_digest{};
        bool pixel_canonical_digest_valid{};
        std::optional<rwn::desktop::VisualRepresentation>
            pixel_representation;
        std::optional<std::uint64_t> reset_epoch;
        std::optional<std::uint64_t> poisoned_raw_rect_epoch;
        const auto recover_snapshot = [&](const std::wstring& reason) {
            incoming_snapshot.reset();
            incoming_rect.reset();
            state.enqueue_snapshot_command({
                .kind = SnapshotCommandKind::cancel,
                .rectangles = {},
                .bytes = {},
            });
            if (state.interactive || state.tls) {
                state.enqueue_control({
                    .type = rwn::desktop::ReverseControlType::
                        request_full_snapshot,
                    .payload = {},
                    .occurred_at_us = steady_timestamp_us(),
                }, false);
            }
            state.set_status(reason);
        };
        const auto poison_raw_rect_transaction = [&] (
            const std::uint64_t epoch, const std::wstring& reason) {
            poisoned_raw_rect_epoch = std::max(
                poisoned_raw_rect_epoch.value_or(0U), epoch);
            recover_snapshot(reason);
        };
        // Progressive patches: the epoch they build in, the read batch not yet
        // shown, and the visual bytes received (and last receipted).
        std::uint64_t progressive_epoch{};
        std::uint32_t progressive_surface_width{};
        std::uint32_t progressive_surface_height{};
        SnapshotCommand progressive_pending{.kind = SnapshotCommandKind::progressive_batch};
        std::uint64_t visual_bytes_received{};
        std::uint64_t visual_bytes_receipted{};
        const auto flush_progressive = [&] {
            if (progressive_pending.progressive.empty()) return;
            state.enqueue_snapshot_command(std::move(progressive_pending));
            progressive_pending = SnapshotCommand{.kind = SnapshotCommandKind::progressive_batch};
        };
        constexpr std::uint64_t progressive_receipt_bytes = 64U * 1024U;
        constexpr std::size_t progressive_batch_steps = 64U;
        rwn::viewer::VideoEpochGate video_epoch_gate;
        bool session_started = false;
        while (!state.stopping) {
            rwn::desktop::VideoFrame encoded;
            std::uint64_t frame_session_generation{};
            if (visual_protocol) {
                // A read batch ends when nothing more is here: show it and
                // tell the host what arrived (its patches wait for that).
                if (progressive && (!progressive_pending.progressive.empty() ||
                                    visual_bytes_received != visual_bytes_receipted)) {
                    const bool more = state.visual_pending();
                    if (!more || progressive_pending.progressive.size() >= progressive_batch_steps)
                        flush_progressive();
                    if (!more || visual_bytes_received - visual_bytes_receipted >= progressive_receipt_bytes) {
                        state.enqueue_control({
                            .type = rwn::desktop::ReverseControlType::visual_receipt,
                            .payload = rwn::desktop::encode_visual_receipt(visual_bytes_received),
                            .occurred_at_us = steady_timestamp_us(),
                        }, false);
                        visual_bytes_receipted = visual_bytes_received;
                    }
                }
                std::array<
                    std::byte,
                    rwn::desktop::visual_message_header_size> visual_wire{};
                if (!state.read_visual(visual_wire, true)) break;
                const auto header =
                    rwn::desktop::decode_visual_message_header(visual_wire);
                std::vector<std::byte> payload(header.payload_size);
                if (!state.read_visual(payload)) break;
                visual_bytes_received += rwn::desktop::visual_message_header_size + payload.size();
                rwn::desktop::validate_visual_message_payload(header, payload);
                const bool progressive_step = header.type == rwn::desktop::VisualMessageType::lz4_rect ||
                                              header.type == rwn::desktop::VisualMessageType::exact_restore ||
                                              header.type == rwn::desktop::VisualMessageType::surface_copy ||
                                              header.type == rwn::desktop::VisualMessageType::lz4_coarse_rect ||
                                              header.type == rwn::desktop::VisualMessageType::pixel_batch;
                // Anything else after patches: they are shown first, in order.
                if (!progressive_step) flush_progressive();
                if (!rwn::desktop::visual_message_allowed(
                        exact_only
                            ? rwn::desktop::VisualRuntimeMode::exact_only
                            : rwn::desktop::VisualRuntimeMode::hybrid,
                        header.type, negotiated_visual)) {
                    throw std::runtime_error(
                        "visual message is forbidden by the selected runtime mode");
                }
                if (header.type ==
                    rwn::desktop::VisualMessageType::session_end) {
                    // Only the Windows LAN host sends it; the Mac path keeps
                    // treating the type as an error, as before.
                    if (!state.windows_host) {
                        throw std::runtime_error(
                            "unexpected session end from this host");
                    }
                    const auto reason =
                        rwn::desktop::decode_visual_session_end(payload);
                    std::cerr << "tls_session_end reason="
                              << static_cast<unsigned>(reason) << '\n';
                    // Reconnectable reasons are an ordinary drop: leave the
                    // loop and take the stream-ended path below.
                    if (rwn::desktop::visual_session_end_allows_reconnect(
                            reason)) {
                        break;
                    }
                    state.session_refused.store(!session_started);
                    state.final_session_end.store(reason);
                    state.set_status(session_end_text(reason, !session_started));
                    PostMessageW(state.window, session_ended_message,
                                 state.connection_instance, 0);
                    break;
                }
                session_started = true;
                const auto sequence_result = visual_sequence.receive(header);
                if (sequence_result == rwn::desktop::VisualSequenceResult::gap) {
                    recover_snapshot(
                        L"RWV2 sequence gap; requested full snapshot");
                    continue;
                }
                if (header.type ==
                    rwn::desktop::VisualMessageType::cursor_position) {
                    const auto cursor =
                        rwn::desktop::decode_visual_cursor_position(payload);
                    const auto received_at_us = steady_timestamp_us();
                    {
                        std::lock_guard lock(state.mutex);
                        state.remote_cursor = cursor;
                        state.remote_cursor_received = true;
                        ++state.remote_cursor_messages;
                        if (received_at_us >= header.captured_at_us) {
                            state.remote_cursor_age_ms.push_back(
                                static_cast<double>(
                                    received_at_us - header.captured_at_us) /
                                1000.0);
                        }
                    }
                    PostMessageW(
                        state.window, cursor_changed_message, 0, 0);
                    continue;
                }
                if (header.type ==
                    rwn::desktop::VisualMessageType::cursor_shape) {
                    const auto shape =
                        rwn::desktop::decode_visual_cursor_shape(payload);
                    state.install_cursor_shape(shape);
                    PostMessageW(
                        state.window, cursor_changed_message, 0, 0);
                    continue;
                }
                if (header.type ==
                    rwn::desktop::VisualMessageType::state_reset) {
                    static_cast<void>(
                        rwn::desktop::decode_visual_state_reset(payload));
                    if (header.representation_epoch <=
                        pixel_representation_epoch) {
                        throw std::runtime_error(
                            "STATE_RESET did not advance representation epoch");
                    }
                    incoming_snapshot.reset();
                    incoming_rect.reset();
                    if (poisoned_raw_rect_epoch &&
                        header.representation_epoch >
                            *poisoned_raw_rect_epoch) {
                        poisoned_raw_rect_epoch.reset();
                    }
                    state.video_liveness_enabled.store(
                        false, std::memory_order_release);
                    reset_epoch = header.representation_epoch;
                    if (decoder) decoder->flush_representation();
                    std::shared_ptr<const DisplayFrame> last_video;
                    {
                        std::lock_guard lock(state.mutex);
                        if (state.frame && state.frame->representation_epoch <
                                header.representation_epoch) {
                            last_video = std::exchange(state.frame, nullptr);
                            ++state.frame_revision;
                        }
                    }
                    state.compositor_ready.notify_one();
                    state.enqueue_snapshot_command({
                        .kind = SnapshotCommandKind::cancel,
                        .session_generation = header.session_generation,
                        .representation_epoch = header.representation_epoch,
                        .frame_id = header.frame_id,
                        .rectangles = {},
                        .bytes = {},
                        .last_video = std::move(last_video),
                    });
                    continue;
                }
                if (progressive_step) {
                    if (poisoned_raw_rect_epoch &&
                        header.representation_epoch <= *poisoned_raw_rect_epoch) {
                        continue;
                    }
                    // The first patch of an epoch follows its STATE_RESET.
                    if (header.representation_epoch != progressive_epoch) {
                        if (!reset_epoch || *reset_epoch != header.representation_epoch) {
                            poison_raw_rect_transaction(
                                header.representation_epoch,
                                L"Progressive patch without STATE_RESET; recovery requested");
                            continue;
                        }
                        progressive_epoch = header.representation_epoch;
                        pixel_representation = rwn::desktop::VisualRepresentation::snapshot;
                        pixel_representation_epoch = header.representation_epoch;
                        pixel_canonical_digest_valid = false;
                        reset_epoch.reset();
                        incoming_snapshot.reset();
                        incoming_rect.reset();
                        state.video_liveness_enabled.store(false, std::memory_order_release);
                    }
                    ProgressiveStep step;
                    if (header.type == rwn::desktop::VisualMessageType::surface_copy) {
                        // No size of its own: the surface the patches built.
                        if (progressive_surface_width == 0)
                            throw std::runtime_error("surface_copy before any progressive patch");
                        step.surface_width = progressive_surface_width;
                        step.surface_height = progressive_surface_height;
                        step.copy = true;
                        step.surface_copy = rwn::desktop::decode_visual_surface_copy(payload);
                        rwn::desktop::validate_visual_surface_copy(step.surface_copy, step.surface_width,
                                                                   step.surface_height);
                    } else if (header.type == rwn::desktop::VisualMessageType::lz4_coarse_rect) {
                        const auto rect = rwn::desktop::decode_visual_lz4_coarse_rect(payload);
                        step.surface_width = rect.surface_width;
                        step.surface_height = rect.surface_height;
                        step.coarse = true;
                        step.x = rect.x;
                        step.y = rect.y;
                        step.width = rect.width;
                        step.height = rect.height;
                        step.bgra = rwn::desktop::upscale_coarse_pixels(rect, rwn::desktop::decode_visual_lz4_coarse_pixels(rect));
                    } else if (header.type == rwn::desktop::VisualMessageType::exact_restore) {
                        auto restore = rwn::desktop::decode_visual_exact_restore(payload);
                        step.surface_width = restore.surface_width;
                        step.surface_height = restore.surface_height;
                        step.restore = true;
                        step.rects = std::move(restore.rects);
                    } else if (header.type == rwn::desktop::VisualMessageType::pixel_batch) {
                        // One step for each rectangle; the last one is added below.
                        const auto batch = rwn::desktop::decode_visual_pixel_batch(payload);
                        const auto pixels = rwn::desktop::decode_visual_pixel_batch_pixels(batch);
                        auto from = pixels.begin();
                        for (std::size_t i = 0; i < batch.rects.size(); ++i) {
                            const auto& rect = batch.rects[i];
                            const auto to = from + static_cast<std::ptrdiff_t>(rect.width) * rect.height * 4;
                            step = ProgressiveStep{};
                            step.surface_width = batch.surface_width;
                            step.surface_height = batch.surface_height;
                            step.x = rect.x;
                            step.y = rect.y;
                            step.width = rect.width;
                            step.height = rect.height;
                            step.bgra.assign(from, to);
                            from = to;
                            if (i + 1U < batch.rects.size())
                                progressive_pending.progressive.push_back(std::move(step));
                        }
                    } else {
                        const auto block = rwn::desktop::decode_visual_lz4_rect(payload);
                        step.surface_width = block.surface_width;
                        step.surface_height = block.surface_height;
                        step.x = block.x;
                        step.y = block.y;
                        step.width = block.width;
                        step.height = block.height;
                        step.bgra = rwn::desktop::decode_visual_lz4_pixels(block);
                    }
                    progressive_pending.session_generation = header.session_generation;
                    progressive_pending.representation_epoch = header.representation_epoch;
                    progressive_pending.frame_id = header.frame_id;
                    progressive_surface_width = step.surface_width;
                    progressive_surface_height = step.surface_height;
                    progressive_pending.progressive.push_back(std::move(step));
                    // The picture is whole: shown now, whatever comes next.
                    if ((header.flags & rwn::desktop::visual_flag_frame_final) != 0) {
                        progressive_pending.whole = true;
                        flush_progressive();
                    }
                    continue;
                }
                if (header.type ==
                    rwn::desktop::VisualMessageType::raw_rect) {
                    if (poisoned_raw_rect_epoch &&
                        header.representation_epoch <=
                            *poisoned_raw_rect_epoch) {
                        continue;
                    }
                    if (!raw_rect_experimental || incoming_snapshot ||
                        !pixel_canonical_digest_valid) {
                        poison_raw_rect_transaction(
                            header.representation_epoch,
                            L"RAW_RECT rejected outside experimental exact mode");
                        continue;
                    }
                    const auto transition = !pixel_representation ||
                        *pixel_representation !=
                            rwn::desktop::VisualRepresentation::rect;
                    if (transition &&
                        (!reset_epoch || *reset_epoch !=
                            header.representation_epoch)) {
                        poison_raw_rect_transaction(
                            header.representation_epoch,
                            L"RAW_RECT transition missing STATE_RESET");
                        continue;
                    }
                    if (!transition && header.representation_epoch !=
                            pixel_representation_epoch) {
                        poison_raw_rect_transaction(
                            header.representation_epoch,
                            L"RAW_RECT epoch mismatch; recovery requested");
                        continue;
                    }
                    auto rectangle =
                        rwn::desktop::decode_visual_raw_rect(payload);
                    if (!incoming_rect) {
                        incoming_rect = IncomingRect{
                            .session_generation = header.session_generation,
                            .representation_epoch = header.representation_epoch,
                            .base_frame_id = rectangle.base_frame_id,
                            .target_frame_id = header.frame_id,
                            .guard = {},
                            .rectangles = {},
                        };
                    }
                    if (incoming_rect->base_frame_id != exact_frame_id ||
                        !incoming_rect->guard.accept(header, rectangle)) {
                        poison_raw_rect_transaction(
                            header.representation_epoch,
                            L"RAW_RECT transaction mismatch; recovery requested");
                        continue;
                    }
                    incoming_rect->rectangles.push_back(std::move(rectangle));
                    continue;
                }
                if (header.type ==
                    rwn::desktop::VisualMessageType::full_snapshot) {
                    auto chunk =
                        rwn::desktop::decode_visual_full_snapshot_chunk(payload);
                    if (!reset_epoch || *reset_epoch !=
                            header.representation_epoch) {
                        recover_snapshot(
                            L"Snapshot missing STATE_RESET; recovery requested");
                        continue;
                    }
                    if (!incoming_snapshot) {
                        if (chunk.chunk_offset != 0) {
                            recover_snapshot(
                                L"Snapshot offset mismatch; recovery requested");
                            continue;
                        }
                        incoming_snapshot = IncomingSnapshot{
                            .session_generation = header.session_generation,
                            .representation_epoch = header.representation_epoch,
                            .frame_id = header.frame_id,
                            .width = chunk.surface_width,
                            .height = chunk.surface_height,
                            .total_bytes = chunk.total_bytes,
                            .next_offset = 0,
                            .gpu_upload_offset = 0,
                            .gpu_upload_bytes = {},
                            .canonical_hash = {},
                        };
                        state.enqueue_snapshot_command({
                            .kind = SnapshotCommandKind::begin,
                            .session_generation = header.session_generation,
                            .representation_epoch = header.representation_epoch,
                            .frame_id = header.frame_id,
                            .width = chunk.surface_width,
                            .height = chunk.surface_height,
                            .rectangles = {},
                            .bytes = {},
                        });
                    }
                    const auto& active = *incoming_snapshot;
                    if (active.session_generation != header.session_generation ||
                        active.representation_epoch !=
                            header.representation_epoch ||
                        active.frame_id != header.frame_id ||
                        active.width != chunk.surface_width ||
                        active.height != chunk.surface_height ||
                        active.total_bytes != chunk.total_bytes ||
                        active.next_offset != chunk.chunk_offset) {
                        recover_snapshot(
                            L"Snapshot transaction mismatch; recovery requested");
                        continue;
                    }
                    incoming_snapshot->next_offset +=
                        static_cast<std::uint32_t>(chunk.chunk.size());
                    state.snapshot_progress_at_us.store(
                        steady_timestamp_us(), std::memory_order_release);
                    incoming_snapshot->canonical_hash.update(chunk.chunk);
                    const auto upload_limit = rwn::desktop::snapshot_upload_batch_size(
                        static_cast<std::size_t>(active.width) * 4U,
                        snapshot_gpu_upload_batch_bytes);
                    std::size_t consumed{};
                    while (consumed < chunk.chunk.size()) {
                        if (incoming_snapshot->gpu_upload_bytes.empty()) {
                            incoming_snapshot->gpu_upload_offset = chunk.chunk_offset +
                                static_cast<std::uint32_t>(consumed);
                        }
                        const auto count = std::min(chunk.chunk.size() - consumed,
                            upload_limit - incoming_snapshot->gpu_upload_bytes.size());
                        incoming_snapshot->gpu_upload_bytes.insert(
                            incoming_snapshot->gpu_upload_bytes.end(),
                            chunk.chunk.begin() + static_cast<std::ptrdiff_t>(consumed),
                            chunk.chunk.begin() + static_cast<std::ptrdiff_t>(consumed + count));
                        consumed += count;
                        const bool complete = incoming_snapshot->next_offset ==
                            incoming_snapshot->total_bytes && consumed == chunk.chunk.size();
                        if (incoming_snapshot->gpu_upload_bytes.size() != upload_limit &&
                            !complete) continue;
                        state.enqueue_snapshot_command({
                            .kind = SnapshotCommandKind::chunk,
                            .session_generation = header.session_generation,
                            .representation_epoch =
                                header.representation_epoch,
                            .frame_id = header.frame_id,
                            .chunk_offset =
                                incoming_snapshot->gpu_upload_offset,
                            .rectangles = {},
                            .bytes = std::move(
                                incoming_snapshot->gpu_upload_bytes),
                        });
                        incoming_snapshot->gpu_upload_bytes.clear();
                    }
                    continue;
                }
                if (header.type ==
                    rwn::desktop::VisualMessageType::frame_commit) {
                    const auto commit =
                        rwn::desktop::decode_visual_frame_commit(payload);
                    // Progressive: the patched picture is the frame.
                    if (!incoming_rect && !incoming_snapshot && progressive_epoch != 0 &&
                        header.representation_epoch == progressive_epoch) {
                        if (commit.base_frame_id != header.frame_id) {
                            poison_raw_rect_transaction(
                                header.representation_epoch,
                                L"Progressive commit mismatch; recovery requested");
                            continue;
                        }
                        state.enqueue_snapshot_command({
                            .kind = SnapshotCommandKind::progressive_commit,
                            .session_generation = header.session_generation,
                            .representation_epoch = header.representation_epoch,
                            .frame_id = header.frame_id,
                            .width = progressive_surface_width,
                            .height = progressive_surface_height,
                            .rectangles = {},
                            .bytes = {},
                        });
                        exact_frame_id = header.frame_id;
                        continue;
                    }
                    if (incoming_rect) {
                        if (!incoming_rect->guard.ready_to_commit(
                                header, commit)) {
                            poison_raw_rect_transaction(
                                header.representation_epoch,
                                L"Incomplete RAW_RECT commit; recovery requested");
                            continue;
                        }
                        const auto digest =
                            rwn::desktop::advance_canonical_rect_digest(
                                pixel_canonical_digest, header.frame_id,
                                incoming_rect->rectangles);
                        if (auto lifecycle = state.ensure_lifecycle(
                                header.session_generation)) {
                            lifecycle->record(
                                rwn::desktop::VisualLifecycleStage::
                                    raw_rect_receive,
                                header.frame_id, steady_timestamp_us(),
                                rwn::desktop::VisualTraceEvent{
                                    .representation_epoch =
                                        header.representation_epoch,
                                    .payload_bytes =
                                        incoming_rect->guard.packed_bytes(),
                                    .rectangle_count = static_cast<std::uint32_t>(
                                        incoming_rect->rectangles.size()),
                                });
                        }
                        state.enqueue_snapshot_command({
                            .kind = SnapshotCommandKind::rect_transaction,
                            .session_generation = header.session_generation,
                            .representation_epoch = header.representation_epoch,
                            .frame_id = header.frame_id,
                            .base_frame_id = commit.base_frame_id,
                            .canonical_sha256 = digest,
                            .rectangles = std::move(
                                incoming_rect->rectangles),
                            .bytes = {},
                        });
                        pixel_representation_epoch =
                            header.representation_epoch;
                        pixel_representation =
                            rwn::desktop::VisualRepresentation::rect;
                        exact_frame_id = header.frame_id;
                        pixel_canonical_digest = digest;
                        reset_epoch.reset();
                        incoming_rect.reset();
                        continue;
                    }
                    if (!incoming_snapshot ||
                        incoming_snapshot->session_generation !=
                            header.session_generation ||
                        incoming_snapshot->representation_epoch !=
                            header.representation_epoch ||
                        incoming_snapshot->frame_id != header.frame_id ||
                        incoming_snapshot->next_offset !=
                            incoming_snapshot->total_bytes ||
                        !incoming_snapshot->gpu_upload_bytes.empty() ||
                        commit.base_frame_id != 0) {
                        recover_snapshot(
                            L"Incomplete snapshot commit; recovery requested");
                        continue;
                    }
                    const auto digest =
                        incoming_snapshot->canonical_hash.finish();
                    state.enqueue_snapshot_command({
                        .kind = SnapshotCommandKind::commit,
                        .session_generation = header.session_generation,
                        .representation_epoch = header.representation_epoch,
                        .frame_id = header.frame_id,
                        .width = incoming_snapshot->width,
                        .height = incoming_snapshot->height,
                        .canonical_sha256 = digest,
                        .rectangles = {},
                        .bytes = {},
                    });
                    pixel_representation_epoch = header.representation_epoch;
                    pixel_representation =
                        rwn::desktop::VisualRepresentation::snapshot;
                    exact_frame_id = header.frame_id;
                    pixel_canonical_digest = digest;
                    pixel_canonical_digest_valid = true;
                    exact_width = incoming_snapshot->width;
                    exact_height = incoming_snapshot->height;
                    state.video_liveness_enabled.store(
                        false, std::memory_order_release);
                    reset_epoch.reset();
                    incoming_snapshot.reset();
                    continue;
                }
                if (header.type != rwn::desktop::VisualMessageType::h264_access_unit &&
                    header.type != rwn::desktop::VisualMessageType::h265_access_unit) {
                    state.set_status(L"RWV2 message remains frozen in this milestone");
                    continue;
                }
                if (!decoder) {
                    throw std::runtime_error(
                        "exact visual mode received a video access unit");
                }
                if (header.type != rwn::desktop::visual_video_message_type(video_codec)) {
                    throw std::runtime_error("video access unit in a codec that was not negotiated");
                }
                if (incoming_snapshot) {
                    incoming_snapshot.reset();
                    state.enqueue_snapshot_command({
                        .kind = SnapshotCommandKind::cancel,
                        .rectangles = {},
                        .bytes = {},
                    });
                }
                if (incoming_rect) {
                    incoming_rect.reset();
                    state.enqueue_snapshot_command({
                        .kind = SnapshotCommandKind::cancel,
                        .representation_epoch = header.representation_epoch,
                        .rectangles = {},
                        .bytes = {},
                    });
                }
                const auto transition = !pixel_representation ||
                    *pixel_representation !=
                        rwn::desktop::VisualRepresentation::video ||
                    header.representation_epoch !=
                        pixel_representation_epoch;
                if (transition) {
                    if (pixel_representation &&
                        (!reset_epoch || *reset_epoch !=
                            header.representation_epoch)) {
                        throw std::runtime_error(
                            "video transition is missing STATE_RESET");
                    }
                    if ((header.flags &
                         rwn::desktop::visual_flag_keyframe) == 0) {
                        throw std::runtime_error(
                            "video transition did not begin with IDR");
                    }
                    pixel_representation =
                        rwn::desktop::VisualRepresentation::video;
                    pixel_representation_epoch = header.representation_epoch;
                    // The exact frame survives video only for exact_restore.
                    pixel_canonical_digest_valid =
                        pixel_canonical_digest_valid && exact_restore;
                    reset_epoch.reset();
                    state.video_liveness_enabled.store(
                        true, std::memory_order_release);
                } else if (header.representation_epoch !=
                           pixel_representation_epoch) {
                    throw std::runtime_error(
                        "video epoch changed without representation reset");
                }
                auto access_unit =
                    rwn::desktop::decode_visual_h264_access_unit(payload);
                if (access_unit.width != exact_width ||
                    access_unit.height != exact_height) {
                    pixel_canonical_digest_valid = false;
                }
                frame_session_generation = header.session_generation;
                encoded = {
                    .frame_id = header.frame_id,
                    .representation_epoch = header.representation_epoch,
                    .captured_at_us = header.captured_at_us,
                    .width = access_unit.width,
                    .height = access_unit.height,
                    .codec = video_codec,
                    .keyframe =
                        (header.flags & rwn::desktop::visual_flag_keyframe) != 0,
                    .encoded = std::move(access_unit.encoded),
                };
                if (!video_epoch_gate.submitted(frame_session_generation, encoded.representation_epoch,
                                                encoded.keyframe)) {
                    throw std::runtime_error("video representation transition requires IDR");
                }
            } else {
                if (!state.read_visual(wire)) break;
                const auto header =
                    rwn::desktop::decode_encoded_preview_frame_header(wire);
                encoded = {
                    .frame_id = header.frame_id,
                    .captured_at_us = header.captured_at_us,
                    .width = header.width,
                    .height = header.height,
                    .codec = rwn::desktop::VideoCodec::h264,
                    .keyframe = header.keyframe,
                    .encoded = std::vector<std::byte>(header.payload_size),
                };
                if (!state.read_visual(encoded.encoded)) break;
            }
            const auto received_at_us = steady_timestamp_us();
            auto lifecycle = state.ensure_lifecycle(frame_session_generation);
            if (lifecycle) {
                lifecycle->record(
                    rwn::desktop::VisualLifecycleStage::wire_receive,
                    encoded.frame_id, received_at_us);
            }
            ++report_received;
            report_bytes += wire.size() + encoded.encoded.size();
            const auto decode_started = std::chrono::steady_clock::now();
            receive_to_submit_ms.push_back(
                static_cast<double>(steady_timestamp_us() - received_at_us) /
                1000.0);
            auto decoded = decoder->submit_nv12(encoded);
            const auto queue_depths = decoder->queue_depths();
            maximum_mf_lineage = std::max(
                maximum_mf_lineage, queue_depths.compressed_lineage);
            maximum_mf_ready = std::max(
                maximum_mf_ready, queue_depths.decoded_ready);
            mf_low_latency = queue_depths.low_latency_enabled;
            mf_d3d11_output = queue_depths.d3d11_output_active;
            const auto decode_finished = std::chrono::steady_clock::now();
            decode_ms.push_back(
                std::chrono::duration<double, std::milli>(
                    decode_finished - decode_started).count());
            if (!decoded) continue;
            ++report_decoded;
            if (lifecycle) {
                lifecycle->record(
                    rwn::desktop::VisualLifecycleStage::mf_output,
                    decoded->frame_id, steady_timestamp_us());
            }
            auto next = std::make_shared<const DisplayFrame>(DisplayFrame{
                .nv12 = std::move(*decoded),
                .decoded_ready_at_us = steady_timestamp_us(),
                .session_generation = frame_session_generation,
                .representation_epoch = decoded->representation_epoch,
                .keyframe = decoded->keyframe,
                .epoch_opened_by_idr = visual_protocol
                    ? video_epoch_gate.opened(frame_session_generation, decoded->representation_epoch)
                    : decoded->keyframe,
            });
            const auto now = std::chrono::steady_clock::now();
            const auto local_us =
                std::chrono::duration_cast<std::chrono::microseconds>(
                    now.time_since_epoch()).count();
            const auto clock_delta = local_us -
                static_cast<std::int64_t>(next->nv12.captured_at_us);
            minimum_clock_delta = std::min(minimum_clock_delta, clock_delta);
            const auto frame_age_ms = std::max<std::int64_t>(
                0, (clock_delta - minimum_clock_delta) / 1000);
            dynamic_frame_age_ms.push_back(
                static_cast<double>(frame_age_ms));
            if (next->nv12.frame_id != last_aged_frame_id) {
                last_aged_frame_id = next->nv12.frame_id;
                fresh_frame_age_ms.push_back(static_cast<double>(frame_age_ms));
            }
            const auto report_elapsed = now - report_started;
            const auto report_due = report_elapsed >= std::chrono::seconds{1};
            {
                std::lock_guard lock(state.mutex);
                if (state.frame_revision != state.rendered_revision.load(
                        std::memory_order_acquire)) {
                    state.decoded_replacements.fetch_add(
                        1, std::memory_order_relaxed);
                }
                state.frame = std::move(next);
                ++state.frame_revision;
                state.status = state.interactive
                    ? L"Live interactive preview"
                    : L"Live view-only preview";
                if (report_due) {
                    const auto elapsed_seconds =
                        std::chrono::duration<double>(report_elapsed).count();
                    const auto rendered = state.rendered_frames.load(
                        std::memory_order_relaxed);
                    const auto replacements = state.decoded_replacements.load(
                        std::memory_order_relaxed);
                    std::wostringstream title;
                    title << std::fixed << std::setprecision(1)
                          << L"Remote Workspace Viewer ["
                          << (state.interactive ? L"CONTROL" : L"VIEW ONLY")
                          << L"] - "
                          << state.frame->nv12.width << L"x"
                          << state.frame->nv12.height
                          << (video_codec == rwn::desktop::VideoCodec::hevc ? L" H.265" : L" H.264")
                          << L" RX " << static_cast<double>(report_received) /
                                                elapsed_seconds
                          << L" Decode " << static_cast<double>(report_decoded) /
                                                    elapsed_seconds
                          << L" Render "
                          << static_cast<double>(rendered - last_rendered) /
                                 elapsed_seconds
                          << L" FPS | age+ p50/p95/max "
                          << percentile_ms(dynamic_frame_age_ms, 0.50)
                          << L"/"
                          << percentile_ms(dynamic_frame_age_ms, 0.95)
                          << L"/" << maximum_ms(dynamic_frame_age_ms)
                          << L" ms | fresh p50/p95/max "
                          << percentile_ms(fresh_frame_age_ms, 0.50) << L"/"
                          << percentile_ms(fresh_frame_age_ms, 0.95) << L"/"
                          << maximum_ms(fresh_frame_age_ms)
                          << L" ms | decode p50/p95 "
                          << percentile_ms(decode_ms, 0.50) << L"/"
                          << percentile_ms(decode_ms, 0.95)
                          << L"/" << maximum_ms(decode_ms)
                          << L" ms | recv-submit p95 "
                          << percentile_ms(receive_to_submit_ms, 0.95)
                          << L" ms | ready-present p50/p95/max "
                          << percentile_ms(
                                 state.decoded_ready_to_present_ms, 0.50)
                          << L"/" << percentile_ms(
                                 state.decoded_ready_to_present_ms, 0.95)
                          << L"/" << maximum_ms(
                                 state.decoded_ready_to_present_ms)
                          << L" ms | drop-display "
                          << replacements - last_replacements
                          << L" | MF lineage/ready max "
                          << maximum_mf_lineage << L"/" << maximum_mf_ready
                          << L" low-latency=" << mf_low_latency
                          << L" output="
                          << (mf_d3d11_output ? L"d3d11" : L"cpu")
                          << L" | "
                          << static_cast<double>(report_bytes) * 8.0 /
                                  elapsed_seconds / 1'000'000.0
                          << L" Mbps";
                    title << L" | scale="
                          << (state.one_to_one_scale.load(
                                  std::memory_order_relaxed)
                                  ? L"1:1" : L"fit");
                    title << L" | present="
                          << (state.renderer->present_mode() ==
                                      rwn::viewer::D3D11PresentMode::extreme
                                  ? L"extreme" : L"balanced");
                    if (visual_protocol) {
                        title << L" | RWV2 cursor="
                              << state.remote_cursor.x << L","
                              << state.remote_cursor.y
                              << L" messages=" << state.remote_cursor_messages
                              << L" age p95="
                              << percentile_ms(
                                     state.remote_cursor_age_ms, 0.95)
                              << L" ms";
                        title << L" snapshot commits/cancels="
                              << state.snapshot_commits.load() << L"/"
                              << state.snapshot_cancels.load()
                              << L" commit-ack="
                              << static_cast<double>(
                                  state.snapshot_commit_to_ack_us.load()) /
                                     1000.0
                              << L" ms rect commits/cancels="
                              << state.rect_commits.load() << L"/"
                              << state.rect_cancels.load()
                              << L" rect commit-ack="
                              << static_cast<double>(
                                  state.rect_commit_to_ack_us.load()) /
                                  1000.0
                              << L" ms";
                        state.remote_cursor_age_ms.clear();
                    }
                    if (!state.remote_metrics.empty()) {
                        title << L" | " << state.remote_metrics;
                    }
                    if (!state.snapshot_metrics.empty()) {
                        title << L" | " << state.snapshot_metrics;
                    }
                    if (state.visual_trace_enabled) {
                        const auto tracker = state.current_lifecycle();
                        const auto snapshot = tracker
                            ? tracker->snapshot()
                            : rwn::desktop::VisualLifecycleSnapshot{};
                        title << L" | trace dropped="
                              << state.trace_queue->dropped_events() +
                                     state.trace_write_dropped.load()
                              << L" invalid=" << state.trace_invalid.load()
                              << L" gen rx/dec/commit/present="
                              << snapshot.received_generation << L"/"
                              << snapshot.decoded_generation << L"/"
                              << snapshot.committed_generation << L"/"
                              << snapshot.present_submitted_generation;
                    }
                    state.title = (state.resume_control_required?L"[Click picture to resume control] ":L"")+title.str();
                    last_rendered = rendered;
                    last_replacements = replacements;
                    state.decoded_ready_to_present_ms.clear();
                }
            }
            state.compositor_ready.notify_one();
            if (report_due) {
                report_started = now;
                report_received = 0;
                report_decoded = 0;
                report_bytes = 0;
                decode_ms.clear();
                receive_to_submit_ms.clear();
                dynamic_frame_age_ms.clear();
                fresh_frame_age_ms.clear();
                maximum_mf_lineage = 0;
                maximum_mf_ready = 0;
                PostMessageW(state.window, status_changed_message, 0, 0);
            }
        }
        if (!state.stopping && (incoming_snapshot || incoming_rect || progressive)) {
            // EOF may cut a payload short after earlier chunks reached the GPU.
            // Cancel explicitly rather than relying on the snapshot watchdog;
            // the disconnected transport cannot service a recovery request.
            // The parts of a patched picture go too: what stays on the screen
            // while the Viewer reconnects is a whole one.
            state.enqueue_snapshot_command({
                .kind = SnapshotCommandKind::cancel,
                .rectangles = {},
                .bytes = {},
                .stream_over = true,
            });
        }
        // A final session_end already set the status and asked the window to
        // end the session; it is not a drop to reconnect from.
        if (!state.stopping && state.final_session_end.load() == 0) {
            state.set_status(L"Desktop stream ended");
            if (state.tls) state.report_tls_failure("visual_read",rwn::transport::TlsTransportInterrupted(rwn::transport::TlsTransportInterrupted::Reason::closed,"desktop stream ended"));
        }
        if (state.tls) state.tls->cancel();
    } catch (const std::exception& error) {
        // A decoder that lost its graphics device fails here as well.
        if (state.tls && !state.stopping)
            state.report_tls_failure("visual_read", error, state.renderer && state.renderer->device_lost());
        // Never commit an incomplete upload.
        state.enqueue_snapshot_command({
            .kind = SnapshotCommandKind::cancel,
            .rectangles = {},
            .bytes = {},
            .stream_over = true,
        });
        state.set_status(utf8_to_utf16(error.what()));
        if (state.tls) state.tls->cancel();
    }
}

void error_reader_loop(ViewerState& state) {
    std::array<char, 1024> buffer{};
    std::string pending;
    std::string errors;
    constexpr std::string_view trace_prefix{"RWN_VISUAL_TRACE "};
    constexpr std::string_view snapshot_prefix{"RWN_SNAPSHOT "};
    bool discard_overlong_line{};
    while (!state.stopping) {
        DWORD received{};
        if (!ReadFile(
                state.error_read, buffer.data(), static_cast<DWORD>(buffer.size()),
                &received, nullptr) || received == 0) {
            break;
        }
        if (discard_overlong_line) {
            const std::string_view incoming(buffer.data(), received);
            const auto newline = incoming.find('\n');
            if (newline == std::string_view::npos) continue;
            discard_overlong_line = false;
            pending.append(incoming.substr(newline + 1U));
        } else {
            pending.append(buffer.data(), received);
        }
        for (auto newline = pending.find('\n'); newline != std::string::npos;
             newline = pending.find('\n')) {
            auto line = pending.substr(0, newline);
            pending.erase(0, newline + 1U);
            if (line.ends_with('\r')) line.pop_back();
            if (line.starts_with(trace_prefix)) {
                try {
                    if (line.size() - trace_prefix.size() >
                        rwn::desktop::maximum_visual_trace_line_bytes) {
                        throw std::length_error(
                            "remote visual trace line exceeds limit");
                    }
                    state.enqueue_remote_trace(
                        std::string_view(line).substr(trace_prefix.size()));
                } catch (const std::exception& error) {
                    state.trace_invalid.store(true);
                    state.set_status(utf8_to_utf16(error.what()));
                }
            } else if (line.starts_with("RWN_METRICS ")) {
                {
                    std::lock_guard lock(state.mutex);
                    state.remote_metrics = utf8_to_utf16(line);
                }
                PostMessageW(state.window, status_changed_message, 0, 0);
            } else if (line.starts_with(snapshot_prefix)) {
                {
                    std::lock_guard lock(state.mutex);
                    state.snapshot_metrics = utf8_to_utf16(line);
                }
                state.set_status(utf8_to_utf16(line));
            } else if (!line.empty()) {
                errors += line + '\n';
                if (errors.size() > 4096U) {
                    errors.erase(0, errors.size() - 4096U);
                }
            }
        }
        if (pending.size() >
            trace_prefix.size() +
                rwn::desktop::maximum_visual_trace_line_bytes) {
            pending.clear();
            discard_overlong_line = true;
            state.trace_invalid.store(true);
            state.set_status(L"Remote visual trace line exceeds limit");
        }
    }
    errors += pending;
    if (!errors.empty() && !state.stopping) {
        state.set_status(utf8_to_utf16(errors));
    }
}

void start_ssh(
    ViewerState& state, const std::wstring& host,
    const std::filesystem::path& identity,
    const std::wstring& remote_agent, const std::uint32_t maximum_width,
    const std::uint32_t maximum_height,
    const std::uint32_t frames_per_second,
    const std::uint32_t bitrate_kbps,
    const std::wstring_view vt_mode,
    const bool visual_protocol,
    const bool dirty_analysis,
    const bool visual_trace,
    const bool interactive,
    const bool raw_rect_experimental,
    const bool h264_only_explicit,
    const bool snapshot_only_explicit,
    const bool exact_only) {
    const std::filesystem::path ssh =
        L"C:\\Windows\\System32\\OpenSSH\\ssh.exe";
    if (!std::filesystem::is_regular_file(ssh)) {
        throw std::runtime_error("Windows OpenSSH client is not installed");
    }
    if (!identity.is_absolute() || !std::filesystem::is_regular_file(identity)) {
        throw std::invalid_argument("SSH identity must be an existing absolute file");
    }
    if (!safe_remote_token(host, false) || !safe_remote_token(remote_agent, true)) {
        throw std::invalid_argument("unsafe SSH host or remote agent path");
    }
    if (vt_mode != L"baseline" && vt_mode != L"low-latency" &&
        vt_mode != L"delay-1" && vt_mode != L"delay-0") {
        throw std::invalid_argument("invalid VideoToolbox latency mode");
    }

    SECURITY_ATTRIBUTES security{
        .nLength = sizeof(SECURITY_ATTRIBUTES),
        .lpSecurityDescriptor = nullptr,
        .bInheritHandle = TRUE,
    };
    HANDLE output_write{};
    HANDLE error_write{};
    HANDLE child_input{};
    if (!CreatePipe(&state.output_read, &output_write, &security, 0) ||
        !CreatePipe(&state.error_read, &error_write, &security, 0)) {
        throw std::runtime_error("create SSH pipe failed");
    }
    SetHandleInformation(state.output_read, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(state.error_read, HANDLE_FLAG_INHERIT, 0);
    if (interactive) {
        if (!CreatePipe(
                &child_input, &state.input_write, &security, 0)) {
            CloseHandle(output_write);
            CloseHandle(error_write);
            throw std::runtime_error("create SSH input pipe failed");
        }
        SetHandleInformation(state.input_write, HANDLE_FLAG_INHERIT, 0);
    } else {
        child_input = CreateFileW(
            L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
            &security, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    if (child_input == INVALID_HANDLE_VALUE || child_input == nullptr) {
        CloseHandle(output_write);
        CloseHandle(error_write);
        throw std::runtime_error("open null input failed");
    }

    std::wstring command = quote_windows_argument(ssh.native());
    command += L" -T -o BatchMode=yes -o IdentitiesOnly=yes "
               L"-o StrictHostKeyChecking=yes -o ConnectTimeout=10 -i ";
    command += quote_windows_argument(identity.native());
    command += L" ";
    command += host;
    command += L" ";
    command += remote_agent;
    command += interactive && visual_trace
        ? L" --stream-visual-interactive-trace-stdio "
        : interactive ? L" --stream-visual-interactive-stdio "
        : visual_trace ? L" --stream-visual-trace-stdio "
        : dirty_analysis
        ? L" --stream-visual-analyze-stdio "
        : visual_protocol ? L" --stream-visual-stdio "
                          : L" --stream-h264-stdio ";
    command += std::to_wstring(maximum_width);
    command += L" ";
    command += std::to_wstring(maximum_height);
    command += L" ";
    command += std::to_wstring(frames_per_second);
    command += L" ";
    command += std::to_wstring(bitrate_kbps);
    command += L" ";
    command += vt_mode;
    if (raw_rect_experimental) {
        command += exact_only ? L" exact-only" : L" raw-rect-experimental";
    } else if (h264_only_explicit) {
        command += L" h264-only";
    } else if (snapshot_only_explicit) {
        command += L" snapshot-only";
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(STARTUPINFOW);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = child_input;
    startup.hStdOutput = output_write;
    startup.hStdError = error_write;
    PROCESS_INFORMATION process{};
    std::vector<wchar_t> mutable_command(command.begin(), command.end());
    mutable_command.push_back(L'\0');
    const auto created = CreateProcessW(
        ssh.c_str(), mutable_command.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
    CloseHandle(child_input);
    CloseHandle(output_write);
    CloseHandle(error_write);
    if (!created) {
        if (state.input_write != nullptr) {
            CloseHandle(state.input_write);
            state.input_write = nullptr;
        }
        throw std::runtime_error("start SSH preview process failed");
    }
    CloseHandle(process.hThread);
    state.ssh_process = process.hProcess;
    state.interactive = interactive;
    if (interactive) {
        state.control_writer = std::jthread(
            [&state] { control_writer_loop(state); });
    }
    state.frame_reader = std::jthread(
        [&state, visual_protocol, raw_rect_experimental, exact_only] {
            frame_reader_loop(
                state, visual_protocol, raw_rect_experimental, exact_only);
        });
    state.error_reader = std::jthread([&state] { error_reader_loop(state); });
}

std::optional<std::pair<std::uint16_t, std::uint16_t>>
map_client_pointer_to_surface(
    ViewerState& state, const HWND window,
    const LONG client_x, const LONG client_y, const bool clamp_to_image = false) {
    std::uint32_t surface_width{};
    std::uint32_t surface_height{};
    {
        std::lock_guard lock(state.mutex);
        if (state.frame) {
            surface_width = state.frame->nv12.width;
            surface_height = state.frame->nv12.height;
        }
    }
    if (surface_width == 0 || surface_height == 0) {
        surface_width = state.exact_surface_width.load(
            std::memory_order_acquire);
        surface_height = state.exact_surface_height.load(
            std::memory_order_acquire);
    }
    if (surface_width == 0 || surface_height == 0) return std::nullopt;
    RECT client{};
    GetClientRect(window, &client);
    const auto client_width = std::max<LONG>(1, client.right - client.left);
    const auto client_height = std::max<LONG>(1, client.bottom - client.top);
    const auto one_to_one = state.one_to_one_scale.load(
        std::memory_order_relaxed);
    const auto scale = one_to_one &&
            client_width >= static_cast<LONG>(surface_width) &&
            client_height >= static_cast<LONG>(surface_height)
        ? 1.0
        : std::min(
            static_cast<double>(client_width) / surface_width,
            static_cast<double>(client_height) / surface_height);
    const auto content_width = static_cast<double>(surface_width) * scale;
    const auto content_height = static_cast<double>(surface_height) * scale;
    const auto offset_x =
        (static_cast<double>(client_width) - content_width) / 2.0;
    const auto offset_y =
        (static_cast<double>(client_height) - content_height) / 2.0;
    if (!clamp_to_image && (client_x < offset_x || client_y < offset_y ||
        client_x >= offset_x + content_width ||
        client_y >= offset_y + content_height)) {
        return std::nullopt;
    }
    const auto source_x = std::clamp(
        (static_cast<double>(client_x) - offset_x) / scale,
        0.0, static_cast<double>(surface_width - 1U));
    const auto source_y = std::clamp(
        (static_cast<double>(client_y) - offset_y) / scale,
        0.0, static_cast<double>(surface_height - 1U));
    return std::pair{
        static_cast<std::uint16_t>(
            source_x * 65535.0 /
            static_cast<double>(std::max(1U, surface_width - 1U))),
        static_cast<std::uint16_t>(
            source_y * 65535.0 /
            static_cast<double>(std::max(1U, surface_height - 1U))),
    };
}

bool enqueue_input_safely(
    ViewerState& state, rwn::desktop::InputEvent event) {
    try {
        state.enqueue_input(std::move(event));
        return true;
    } catch (const std::exception& error) {
        state.set_status(utf8_to_utf16(error.what()));
        return false;
    }
}

bool enqueue_pointer_position(ViewerState& state,
    const std::pair<std::uint16_t, std::uint16_t>& position) {
    return enqueue_input_safely(state, {
        .kind = rwn::desktop::InputKind::pointer_move,
        .value_a = position.first,
        .value_b = position.second,
        .text = {},
    });
}

void cancel_forwarded_pointer(ViewerState& state) {
    if (std::exchange(state.forwarded_pointer_buttons, 0U) == 0) return;
    try { state.enqueue_release_all(); }
    catch (const std::exception& error) { state.set_status(utf8_to_utf16(error.what())); }
}

class FocusedKeyboardCapture final {
public:
    explicit FocusedKeyboardCapture(const HWND window) : window_(window) {
        if (active_ != nullptr) {
            throw std::logic_error("keyboard capture is already active");
        }
        active_ = this;
        hook_ = SetWindowsHookExW(
            WH_KEYBOARD_LL, &FocusedKeyboardCapture::hook_callback,
            GetModuleHandleW(nullptr), 0);
        if (hook_ == nullptr) {
            active_ = nullptr;
            throw std::runtime_error("install focused keyboard capture failed");
        }
    }

    ~FocusedKeyboardCapture() {
        if (hook_ != nullptr) UnhookWindowsHookEx(hook_);
        if (active_ == this) active_ = nullptr;
    }

    FocusedKeyboardCapture(const FocusedKeyboardCapture&) = delete;
    FocusedKeyboardCapture& operator=(const FocusedKeyboardCapture&) = delete;

private:
    static LRESULT CALLBACK hook_callback(
        const int code, const WPARAM message, const LPARAM detail) {
        if (code < HC_ACTION || active_ == nullptr) {
            return CallNextHookEx(nullptr, code, message, detail);
        }
        return active_->handle(message, detail);
    }

    LRESULT handle(const WPARAM message, const LPARAM detail) {
        const auto pressed = message == WM_KEYDOWN || message == WM_SYSKEYDOWN;
        const auto released = message == WM_KEYUP || message == WM_SYSKEYUP;
        if (!pressed && !released) {
            return CallNextHookEx(hook_, HC_ACTION, message, detail);
        }
        const auto* key = reinterpret_cast<const KBDLLHOOKSTRUCT*>(detail);
        update_modifier_state(key->vkCode, pressed);
        if (GetForegroundWindow() != window_) {
            return CallNextHookEx(hook_, HC_ACTION, message, detail);
        }
        auto* state = reinterpret_cast<ViewerState*>(
            GetWindowLongPtrW(window_, GWLP_USERDATA));
        if (state == nullptr || !state->interactive || state->resume_control_required || !state->connection_usable) {
            return CallNextHookEx(hook_, HC_ACTION, message, detail);
        }

        // This is the only local keyboard escape while interactive capture is
        // focused. All other keyboard input, including Windows shortcuts, is
        // consumed locally and forwarded to the Mac.
        if (pressed && key->vkCode == VK_F12 && control_down_ &&
            alt_down_ && shift_down_) {
            PostMessageW(window_, WM_CLOSE, 0, 0);
            return 1;
        }

        forward_raw_key(*state, static_cast<std::uint16_t>(key->scanCode),
            (key->flags & LLKHF_EXTENDED) != 0,
            static_cast<std::uint16_t>(key->vkCode), pressed);
        return 1;
    }

public:
    [[nodiscard]] static bool capturing(const HWND window) noexcept {
        return active_ != nullptr && active_->window_ == window;
    }

    // Windows silently unhooks a callback after repeated timeouts. A key that
    // reached the window proves the hook missed it, so install it again.
    static void reinstall(const HWND window) noexcept {
        if (!capturing(window)) return;
        if (active_->hook_ != nullptr) UnhookWindowsHookEx(active_->hook_);
        active_->hook_ = SetWindowsHookExW(
            WH_KEYBOARD_LL, &FocusedKeyboardCapture::hook_callback,
            GetModuleHandleW(nullptr), 0);
    }

    static void forward_raw_key(
        ViewerState& state, const std::uint16_t scan_code, const bool extended,
        const std::uint16_t virtual_key, const bool pressed) {
        const auto usage =
            rwn::platform::windows::map_windows_raw_keyboard_to_hid_usage(
                scan_code, static_cast<std::uint16_t>(extended ? RI_KEY_E0 : 0),
                virtual_key);
        if (!usage) return;
        // Track the observed state even if enqueueing fails; the next
        // keyboard_state report then releases what the Mac still holds.
        if (*usage < 256U) state.held_keys.set(*usage, pressed);
        enqueue_input_safely(state, {
            .kind = rwn::desktop::InputKind::raw_key,
            .value_a = *usage,
            .pressed = pressed,
            .text = {},
        });
    }

private:

    void update_modifier_state(const DWORD virtual_key, const bool pressed) {
        switch (virtual_key) {
            case VK_CONTROL:
            case VK_LCONTROL:
            case VK_RCONTROL: control_down_ = pressed; break;
            case VK_MENU:
            case VK_LMENU:
            case VK_RMENU: alt_down_ = pressed; break;
            case VK_SHIFT:
            case VK_LSHIFT:
            case VK_RSHIFT: shift_down_ = pressed; break;
            default: break;
        }
    }

    static inline FocusedKeyboardCapture* active_{};
    HWND window_{};
    HHOOK hook_{};
    bool control_down_{};
    bool alt_down_{};
    bool shift_down_{};
};

LRESULT CALLBACK window_procedure(
    const HWND window, const UINT message, const WPARAM wparam,
    const LPARAM lparam) {
    auto* state = reinterpret_cast<ViewerState*>(
        GetWindowLongPtrW(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lparam);
        state = static_cast<ViewerState*>(create->lpCreateParams);
        state->window = window;
        SetWindowLongPtrW(
            window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
    }
    switch (message) {
        case reconnect_requested_message:
        case session_failed_message:
            // The connection broke, or a worker cannot go on. The session's
            // caller decides what follows (throw_failure, run_sessions).
            if(state && wparam==state->connection_instance && state->allow_reconnect &&
               !state->user_closed && state->final_session_end.load()==0){
                state->stop();
                PostQuitMessage(message==session_failed_message?session_failed_exit:reconnect_session_exit);
            }
            return 0;
        case network_silent_message:
            // lparam: whether the network stands still now.
            if(state && wparam==state->connection_instance && state->notice && !state->stopping){
                using rwn::ui::Str;
                if(lparam)state->notice->show(window,std::wstring(rwn::ui::text(Str::session_network_silent)));
                else if(state->resume_control_required)
                    state->notice->show(window,std::wstring(rwn::ui::text(Str::session_reconnected_click)));
                else state->notice->hide();
            }
            return 0;
        case WM_WINDOWPOSCHANGED:
            rwn::viewer::SessionNotice::follow(window);
            break;
        case session_ended_message:
            // The session's caller shows why it ended; no reconnect follows.
            if(state && wparam==state->connection_instance && !state->user_closed){
                state->stop();
                PostQuitMessage(session_ended_exit);
            }
            return 0;
        case WM_CLOSE:
            if(state)state->user_closed=true;
            DestroyWindow(window);return 0;
        case WM_GETMINMAXINFO: {
            const auto dpi = GetDpiForWindow(window);
            RECT minimum{0, 0, MulDiv(480, static_cast<int>(dpi), 96),
                         MulDiv(270, static_cast<int>(dpi), 96)};
            AdjustWindowRectExForDpi(&minimum,
                static_cast<DWORD>(GetWindowLongPtrW(window, GWL_STYLE)),
                FALSE, 0, dpi);
            auto* limits = reinterpret_cast<MINMAXINFO*>(lparam);
            limits->ptMinTrackSize = {
                minimum.right - minimum.left, minimum.bottom - minimum.top};
            return 0;
        }
        case WM_SIZE:
            if (state != nullptr && wparam != SIZE_MINIMIZED) {
                {
                    std::lock_guard lock(state->mutex);
                    ++state->frame_revision;
                }
                state->compositor_ready.notify_one();
            }
            return 0;
        case WM_KEYDOWN:
        case WM_KEYUP:
        case WM_SYSKEYDOWN:
        case WM_SYSKEYUP:
            // While capture is active the hook consumes every key. One that
            // arrives here was skipped after a hook timeout (window thread
            // stalled), so forward it instead of letting the Mac miss a release.
            if (state != nullptr && state->interactive && state->tls &&
                !state->resume_control_required && state->connection_usable &&
                FocusedKeyboardCapture::capturing(window)) {
                FocusedKeyboardCapture::forward_raw_key(*state,
                    static_cast<std::uint16_t>((lparam >> 16) & 0xffU),
                    (lparam & (1L << 24)) != 0,
                    static_cast<std::uint16_t>(wparam),
                    message == WM_KEYDOWN || message == WM_SYSKEYDOWN);
                FocusedKeyboardCapture::reinstall(window);
                return 0;
            }
            if (message != WM_KEYDOWN) break;
            if (state != nullptr &&
                (GetKeyState(VK_CONTROL) & 0x8000) != 0 &&
                (wparam == L'1' || wparam == L'F')) {
                const auto mode = wparam == L'1'
                    ? rwn::viewer::D3D11ScaleMode::one_to_one
                    : rwn::viewer::D3D11ScaleMode::fit;
                state->renderer->set_scale_mode(mode);
                state->one_to_one_scale.store(
                    mode == rwn::viewer::D3D11ScaleMode::one_to_one,
                    std::memory_order_relaxed);
                {
                    std::lock_guard lock(state->mutex);
                    ++state->frame_revision;
                }
                state->compositor_ready.notify_one();
                return 0;
            }
            break;
        case WM_MOUSEMOVE:
            if (state != nullptr && state->interactive) {
                // Windows also sends it when something came or went under a
                // pointer that rests. Sent on, it would be input at the host:
                // a window that was left open would stay in use, and the
                // pointer would leave the place somebody there moved it to.
                if (const auto mapped = map_client_pointer_to_surface(
                        *state, window, GET_X_LPARAM(lparam),
                        GET_Y_LPARAM(lparam), state->forwarded_pointer_buttons != 0);
                    mapped && mapped != state->forwarded_pointer_position)
                    enqueue_pointer_position(*state, *mapped);
                return 0;
            }
            break;
        case WM_LBUTTONDOWN:
        case WM_LBUTTONUP:
        case WM_RBUTTONDOWN:
        case WM_RBUTTONUP:
        case WM_MBUTTONDOWN:
        case WM_MBUTTONUP:
            if (state != nullptr && state->interactive) {
                if(!state->connection_usable)return 0;
                if(state->resume_control_required){
                    if(message==WM_LBUTTONDOWN && map_client_pointer_to_surface(*state, window,
                            GET_X_LPARAM(lparam), GET_Y_LPARAM(lparam))){
                        state->resume_control_required=false;state->consume_resume_button_up=true;
                        if(state->notice)state->notice->hide();
                        SetFocus(window);state->focus_acquired();state->set_status(L"Connected. Control resumed.");
                    }
                    return 0;
                }
                if(message==WM_LBUTTONUP && state->consume_resume_button_up){state->consume_resume_button_up=false;return 0;}
                const auto button =
                    message == WM_LBUTTONDOWN || message == WM_LBUTTONUP
                    ? 1U : message == WM_RBUTTONDOWN ||
                               message == WM_RBUTTONUP
                    ? 2U : 3U;
                const auto pressed =
                    message == WM_LBUTTONDOWN ||
                    message == WM_RBUTTONDOWN ||
                    message == WM_MBUTTONDOWN;
                const auto mask = 1U << (button - 1U);
                const bool was_pressed = (state->forwarded_pointer_buttons & mask) != 0;
                if (pressed == was_pressed) return 0;
                const auto position = map_client_pointer_to_surface(*state, window,
                    GET_X_LPARAM(lparam), GET_Y_LPARAM(lparam), !pressed);
                if (pressed && !position) return 0;
                const bool positioned = !position || enqueue_pointer_position(*state, *position);
                const bool queued = (positioned || !pressed) && enqueue_input_safely(*state, {
                    .kind = rwn::desktop::InputKind::pointer_button,
                    .value_a = button,
                    .pressed = pressed,
                    .text = {},
                });
                if (pressed && queued) {
                    state->forwarded_pointer_buttons |= mask;
                    if (GetCapture() != window) SetCapture(window);
                }
                if (!pressed) {
                    if (queued) state->forwarded_pointer_buttons &= ~mask;
                    else cancel_forwarded_pointer(*state);
                    if (state->forwarded_pointer_buttons == 0 && GetCapture() == window)
                        ReleaseCapture();
                }
                return 0;
            }
            break;
        case WM_CAPTURECHANGED:
        case WM_CANCELMODE:
            if (state != nullptr && state->interactive) {
                cancel_forwarded_pointer(*state);
                if (message == WM_CANCELMODE && GetCapture() == window) ReleaseCapture();
                return 0;
            }
            break;
        case WM_MOUSEWHEEL:
        case WM_MOUSEHWHEEL:
            if (state != nullptr && state->interactive) {
                POINT point{GET_X_LPARAM(lparam), GET_Y_LPARAM(lparam)};
                if (!ScreenToClient(window, &point)) return 0;
                const auto position = map_client_pointer_to_surface(*state, window, point.x, point.y);
                if (!position || !enqueue_pointer_position(*state, *position)) return 0;
                const auto delta = static_cast<std::int32_t>(
                    GET_WHEEL_DELTA_WPARAM(wparam));
                enqueue_input_safely(*state, {
                    .kind = message == WM_MOUSEHWHEEL
                        ? rwn::desktop::InputKind::horizontal_wheel
                        : rwn::desktop::InputKind::vertical_wheel,
                    .value_a = std::bit_cast<std::uint32_t>(delta),
                    .text = {},
                });
                return 0;
            }
            break;
        case WM_SETFOCUS:
            if (state != nullptr) state->focus_acquired();
            break;
        case WM_ACTIVATEAPP:
            if (state != nullptr && wparam != FALSE) {
                state->focus_acquired();
            } else if (state != nullptr) {
                try {
                    state->release_input_for_focus_loss();
                } catch (const std::exception& error) {
                    state->set_status(utf8_to_utf16(error.what()));
                }
            }
            break;
        case WM_KILLFOCUS:
            if (state != nullptr) {
                try {
                    state->release_input_for_focus_loss();
                } catch (const std::exception& error) {
                    state->set_status(utf8_to_utf16(error.what()));
                }
            }
            break;
        case cursor_changed_message:
            if (state != nullptr && state->interactive) {
                if(state->resume_control_required || !state->connection_usable)return 0;
                POINT point{};
                RECT client{};
                if (GetCursorPos(&point) && WindowFromPoint(point) == window &&
                    ScreenToClient(window, &point) && GetClientRect(window, &client) &&
                    PtInRect(&client, point))
                    SetCursor(state->interactive_cursor());
            }
            return 0;
        case WM_SETCURSOR:
            if (state != nullptr && state->interactive &&
                LOWORD(lparam) == HTCLIENT) {
                if(state->resume_control_required || !state->connection_usable){
                    SetCursor(LoadCursorW(nullptr,MAKEINTRESOURCEW(32512)));return TRUE;
                }
                SetCursor(state->interactive_cursor());
                return TRUE;
            }
            break;
        case status_changed_message:
            if (state != nullptr) {
                std::wstring title;
                {
                    std::lock_guard lock(state->mutex);
                    title = state->title;
                }
                if(state->clipboard){
                    title+=state->clipboard->failed ? L" | Clipboard unavailable" :
                        state->clipboard->active() ? L" | Clipboard ON" :
                        state->clipboard_enabled ? L" | Clipboard starting" : L" | Clipboard OFF";
                }
                SetWindowTextW(window, title.c_str());
            }
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT paint{};
            const auto context = BeginPaint(window, &paint);
            RECT client{};
            GetClientRect(window, &client);
            std::shared_ptr<const DisplayFrame> frame;
            std::wstring status;
            if (state != nullptr) {
                std::lock_guard lock(state->mutex);
                frame = state->frame;
                status = state->status;
            }
            if (!frame) {
                FillRect(
                    context, &client,
                    static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));
                SetBkMode(context, TRANSPARENT);
                SetTextColor(context, RGB(235, 235, 235));
                DrawTextW(
                    context, status.c_str(),
                    static_cast<int>(status.size()),
                    &client, DT_CENTER | DT_VCENTER | DT_WORDBREAK);
            }
            EndPaint(window, &paint);
            return 0;
        }
        case WM_DESTROY:
            if (state != nullptr) state->stop();
            PostQuitMessage(0);
            return 0;
        case WM_SYSCOMMAND:
            if((wparam&0xfff0U)==text_clipboard_menu && state && state->clipboard){
                state->clipboard_enabled=!state->clipboard_enabled;
                if(state->clipboard_choice)*state->clipboard_choice=state->clipboard_enabled;
                state->clipboard->set_enabled(state->clipboard_enabled);
                CheckMenuItem(GetSystemMenu(window,FALSE),text_clipboard_menu,
                    MF_BYCOMMAND|(state->clipboard_enabled?MF_CHECKED:MF_UNCHECKED));
                return 0;
            }
            if((wparam&0xfff0U)==secure_attention_menu){
                // The host serves it only in a session granted input.
                if(state && state->offer_secure_attention && state->connection_usable){
                    // As the keyboard-state timer: a full queue drops this one
                    // request; the session itself is unaffected.
                    try{state->enqueue_control({
                        .type = rwn::desktop::ReverseControlType::secure_attention,
                        .payload = {},
                        .occurred_at_us = steady_timestamp_us(),
                    }, false);}catch(const std::exception&){}
                }
                return 0;
            }
            break;
        case WM_TIMER:
            if(wparam==0x4350U){PostMessageW(window,status_changed_message,0,0);return 0;}
            if(wparam==keyboard_state_timer){
                if(state && GetForegroundWindow()==window){
                    try{state->enqueue_keyboard_state();}catch(const std::exception&){}
                }
                return 0;
            }
            if (wparam == 0x52574eU) {
                KillTimer(window, wparam);
                PostMessageW(window, WM_CLOSE, 0, 0);
                return 0;
            }
            break;
        default:
            return DefWindowProcW(window, message, wparam, lparam);
    }
    return DefWindowProcW(window, message, wparam, lparam);
}


// The pause before the next session. False when the window was closed.
bool wait_for_reconnect(HWND window,std::chrono::milliseconds delay){
    InvalidateRect(window,nullptr,TRUE);
    const auto deadline=std::chrono::steady_clock::now()+delay;
    while(IsWindow(window)){
        MSG message{};
        while(PeekMessageW(&message,nullptr,0,0,PM_REMOVE)){
            if(message.message==WM_QUIT)return false;
            TranslateMessage(&message);DispatchMessageW(&message);
        }
        if(!IsWindow(window))return false;
        const auto remaining=std::chrono::ceil<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now());
        if(remaining.count()<=0)return true;
        if(MsgWaitForMultipleObjectsEx(0,nullptr,static_cast<DWORD>(remaining.count()),QS_ALLINPUT,MWMO_INPUTAVAILABLE)==WAIT_FAILED)
            throw std::runtime_error("reconnect wait failed");
    }
    return false;
}

void discard_session_input(HWND window){
    MSG message{};
    // Only this viewer's queued input is retired. Other applications' input and
    // system state are untouched. No old event becomes input for a new session.
    while(PeekMessageW(&message,window,WM_KEYFIRST,WM_KEYLAST,PM_REMOVE)){}
    while(PeekMessageW(&message,window,WM_MOUSEFIRST,WM_MOUSELAST,PM_REMOVE)){}
}

// What one Viewer window keeps from session to session; everything else is
// new in each.
struct ViewerWindow {
    HWND window{};
    // As the user left it.
    std::optional<bool> clipboard_choice;
    // Where the paired Windows host answered last.
    std::string route;
    rwn::viewer::ReturningWindow returning;
    rwn::viewer::SessionNotice notice;

    ViewerWindow()=default;
    ViewerWindow(const ViewerWindow&)=delete;
    ViewerWindow& operator=(const ViewerWindow&)=delete;
    ~ViewerWindow(){notice.hide();if(IsWindow(window))DestroyWindow(window);}
};

bool may_reconnect(const ViewerLaunchOptions& options){
    return options.tls && !options.probe_seconds && !options.visual_trace;
}

// Keeps the control channel from going idle and watches the network under
// it: the user is told when it stands still, and the log gets a line then and
// one a minute.
void tls_heartbeat_loop(ViewerState& state,const std::stop_token stop){
    using Clock=std::chrono::steady_clock;
    rwn::transport::AcknowledgementWatch acknowledged;
    rwn::transport::ConnectionHealth control_before{},picture_before{};
    auto heartbeat_at=Clock::now()+std::chrono::seconds{5};
    auto report_at=Clock::now()+std::chrono::seconds{60};
    bool silent{};
    std::chrono::milliseconds longest{};
    while(!stop.stop_requested() && !state.stopping){
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        const auto now=Clock::now();
        if(now>=heartbeat_at){
            heartbeat_at=now+std::chrono::seconds{5};
            try{state.enqueue_heartbeat();}
            catch(const std::exception& error){state.report_tls_failure("heartbeat",error);state.tls->cancel();break;}
        }
        const auto control=state.tls->control_health();
        if(control){
            const auto silence=acknowledged.silent_for(*control,now);
            if(silence>=network_silent_after)longest=silence;
            if(silent!=(silence>=network_silent_after)){
                silent=!silent;
                debug_log(silent?"network: nothing sent has been acknowledged for "+std::to_string(silence.count())+" ms"
                                :"network: acknowledges again after "+std::to_string(longest.count())+" ms");
                PostMessageW(state.window,network_silent_message,state.connection_instance,silent?1:0);
            }
        }
        if(now>=report_at){
            report_at=now+std::chrono::seconds{60};
            const auto picture=state.tls->picture_health();
            if(control)debug_log("control channel: "+describe(*control,control_before));
            if(picture)debug_log("picture channel: "+describe(*picture,picture_before));
            const auto whole=state.pictures_whole.exchange(0),unfinished=state.pictures_unfinished.exchange(0);
            const auto longest_us=state.picture_longest_wait_us.exchange(0);
            if(whole!=0 || unfinished!=0)debug_log("pictures shown whole="+std::to_string(whole)+
                " unfinished="+std::to_string(unfinished)+" longest_wait_ms="+std::to_string(longest_us/1000U));
            control_before=control.value_or(control_before);
            picture_before=picture.value_or(picture_before);
        }
    }
}

int run_viewer_session(HINSTANCE instance,ViewerLaunchOptions options,int show_command,ViewerWindow& kept,bool resumed,
    std::optional<rwn::desktop::SessionReconnectPolicy::Clock::time_point>& connected_at){
    constexpr wchar_t class_name[]=L"RwnPreviewWindow";
        HWND& window=kept.window;
        ViewerState state;
        state.allow_reconnect=may_reconnect(options);
        if(state.allow_reconnect)state.notice=&kept.notice;
        state.resume_control_required=resumed && options.interactive;
        state.visual_protocol = options.visual_protocol;
        state.interactive = options.interactive;
        state.windows_lan_pointer = options.windows_lan;
        state.windows_host = options.windows_lan;
        state.offer_secure_attention = options.tls && options.windows_lan && options.interactive &&
                                       options.tls_options.pairing_tag.has_value();
        state.send_session_close = options.tls && options.windows_lan &&
                                   options.tls_options.pairing_tag.has_value();
        state.video_liveness_enabled.store(
            !options.exact_only, std::memory_order_relaxed);
        state.verify_exact_pixels = options.verify_exact_pixels;
        state.status = rwn::ui::text(rwn::ui::Str::session_connecting);
        state.renderer =
            std::make_unique<rwn::viewer::D3D11Nv12Renderer>();
        state.renderer->set_scale_mode(options.scale_mode);
        state.renderer->set_present_mode(
            options.extreme_present
                ? rwn::viewer::D3D11PresentMode::extreme
                : rwn::viewer::D3D11PresentMode::balanced);
        state.one_to_one_scale.store(
            options.scale_mode == rwn::viewer::D3D11ScaleMode::one_to_one,
            std::memory_order_relaxed);
        constexpr DWORD window_style = WS_OVERLAPPEDWINDOW;
        RECT desired_window{
            0, 0,
            static_cast<LONG>(options.lan_quality ? 1920U : 1280U),
            static_cast<LONG>(options.lan_quality ? 1080U : 720U)};
        if (!AdjustWindowRectExForDpi(
                &desired_window, window_style, FALSE, 0, GetDpiForSystem())) {
            throw std::runtime_error("calculate DPI-aware viewer size failed");
        }
        RECT work_area{};
        if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &work_area, 0)) {
            const auto native_width = options.lan_quality ? 1920L : 1280L;
            const auto native_height = options.lan_quality ? 1080L : 720L;
            const auto border_width = desired_window.right - desired_window.left - native_width;
            const auto border_height = desired_window.bottom - desired_window.top - native_height;
            const auto scale = std::min({1.0,
                (0.9 * (work_area.right - work_area.left) - border_width) / native_width,
                (0.9 * (work_area.bottom - work_area.top) - border_height) / native_height});
            desired_window = {0, 0,
                static_cast<LONG>(std::lround(native_width * scale)) + border_width,
                static_cast<LONG>(std::lround(native_height * scale)) + border_height};
        }
        const bool created=window==nullptr;
        if(created) window = CreateWindowExW(
            0, class_name, L"Remote Workspace Viewer - View Only",
            window_style, CW_USEDEFAULT, CW_USEDEFAULT,
            desired_window.right - desired_window.left,
            desired_window.bottom - desired_window.top,
            nullptr, nullptr, instance, &state);
        if (window == nullptr) throw std::runtime_error("create viewer window failed");
        state.window=window;
        if(resumed)discard_session_input(window);
        SetWindowLongPtrW(window,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(&state));
        struct Attachment {
            ViewerState& state;HWND window;
            ~Attachment(){state.stop();KillTimer(window,0x4350U);KillTimer(window,keyboard_state_timer);
                if(IsWindow(window)){SetWindowLongPtrW(window,GWLP_USERDATA,0);
                    if(GetForegroundWindow()==window)SetCursor(LoadCursorW(nullptr,MAKEINTRESOURCEW(32512)));}}
        } attachment{state,window};
        if(created){
            AppendMenuW(GetSystemMenu(window,FALSE),MF_SEPARATOR,0,nullptr);
            AppendMenuW(GetSystemMenu(window,FALSE),MF_STRING|MF_GRAYED,text_clipboard_menu,
                L"Sync text clipboard (this connection)");
            // U+50B3 U+9001: "Send" (Traditional Chinese), Send Ctrl+Alt+Del.
            if(state.offer_secure_attention)
                AppendMenuW(GetSystemMenu(window,FALSE),MF_STRING,secure_attention_menu,
                    L"\u50b3\u9001 Ctrl+Alt+Del");
        }else EnableMenuItem(GetSystemMenu(window,FALSE),text_clipboard_menu,MF_BYCOMMAND|MF_GRAYED);
        std::optional<FocusedKeyboardCapture> keyboard_capture;
        if (!options.tls && options.interactive && options.probe_seconds == 0)
            keyboard_capture.emplace(window);
        if (options.visual_trace) {
            state.initialize_visual_trace(options.visual_trace_path);
        }
        if (options.probe_seconds == 0 && created && !options.tls) {
            ShowWindow(window, show_command);
            UpdateWindow(window);
        }
        try {
            state.renderer->initialize(window);
        } catch (const std::exception& error) {
            throw ViewerPictureLost(error.what());
        }
        state.compositor = std::jthread(
            [&state](const std::stop_token stop) {
                compositor_loop(state, stop);
            });
        if (options.tls) {
            state.connection_usable=false;
            debug_log(resumed?"session: connecting again":"session: connecting");
            kept.returning.by_itself=resumed;
            rwn::viewer::ConnectionStartup<rwn::viewer::RoutedConnection> startup(
                // `kept` outlives the startup, whose thread alone uses it meanwhile.
                [options,last_route=kept.route,returning=&kept.returning](rwn::core::CancellationToken stop)mutable{
                    options.tls_options.establishment_stop=stop;
                    if(options.paired_host){
                        namespace win=rwn::platform::windows;
                        const auto& route=*options.paired_host;
                        // Read again for every connect and reconnect: routes
                        // remembered since (a DHCP change) and an imported
                        // journal that moved under hosts\ after its first
                        // verified connect.
                        const auto journal=rwn::viewer::host_journal_directory(
                            rwn::viewer::HostDirectory::load(rwn::viewer::hosts_file()),route.pairing_id);
                        // After a drop the address that worked comes first
                        // and at once; the search is for a host that moved.
                        std::vector<std::string> known;
                        if(!last_route.empty())known.push_back(last_route);
                        const auto search=[&]{
                            return rwn::viewer::paired_host_routes(rwn::viewer::hosts_file(),
                                route.pairing_id,rwn::viewer::discover_hosts(std::chrono::milliseconds{1500}));
                        };
                        auto routed=[&]{
                            try{
                                return rwn::viewer::connect_paired_windows_host(options.tls_options,options.tls_endpoint,
                                    known,search,options.interactive,
                                    [&](const win::SchannelFallbackClientOptions& attempt,const rwn::transport::TransportEndpoint& via){
                                        // The status port is reached through the same
                                        // address; the record checked is the label's.
                                        const auto status=rwn::platform::enrollment::parse_route_ipv4(via.host);
                                        auto file=win::enrollment_journal_when_free(journal,win::EnrollmentScope::user,stop);
                                        auto keys=win::enrollment_key_store();auto ids=win::enrollment_identity_store();
                                        auto verifier=win::enrollment_pairing_verifier();
                                        return win::refresh_native_credentials(attempt,options.tls_endpoint,*file,*keys,*ids,
                                            *verifier,rwn::platform::enrollment::pairing_port,stop,status);
                                    },returning);
                            }catch(const rwn::transport::TlsPeerNotPinned&){
                                // Final review m7: another identity answered for
                                // this selector pairing. Not retried; the user is
                                // told to pair again.
                                if(!options.tls_options.pairing_tag)throw;
                                throw ViewerExplained(rwn::viewer::host_identity_changed_text(chinese_ui()));
                            }
                        }();
                        // A verified connect: remember the address that worked.
                        try{rwn::viewer::remember_host_route(route.pairing_id,routed.address);}
                        catch(const std::exception& error){
                            std::cerr<<"LanPilot: the address that worked was not saved: "<<error.what()<<'\n';
                        }
                        return routed;
                    }
                    if(options.native_status){
                        using Slot=rwn::platform::windows::EnrollmentSlot;
                        options.tls_options=rwn::platform::windows::refresh_native_credentials(
                            options.tls_options,options.tls_endpoint,stop,
                            options.windows_lan?Slot::windows_client:Slot::mac_client);
                    }
                    return rwn::viewer::RoutedConnection{std::make_unique<rwn::viewer::TlsPreviewConnection>(
                        options.tls_options,options.tls_endpoint,options.interactive,nullptr,options.windows_lan,
                        returning),{}};
                });
            if(!rwn::viewer::wait_for_connection(window,startup,
                    [&]{return !state.stopping && !state.retry_forbidden && !state.picture_lost;})){
                if(!state.user_closed)state.throw_failure();
                return options.probe_seconds?3:0;
            }
            {
                auto routed=startup.take();
                state.tls=std::move(routed.connection);
                kept.route=std::move(routed.address);
            }
            state.windows_visual_offer=state.tls->visual_offer();
            if(options.probe_seconds==0 && created){ShowWindow(window,show_command);UpdateWindow(window);}
            state.connection_usable=true;
            connected_at=rwn::desktop::SessionReconnectPolicy::Clock::now();
            state.connected_at_us=steady_timestamp_us();
            if(resumed)discard_session_input(window);
            if(resumed){
                using rwn::ui::Str;
                const auto text=rwn::ui::text(state.resume_control_required?Str::session_reconnected_click:Str::session_reconnected);
                state.set_status(std::wstring(text));
                if(state.notice)state.notice->show(window,std::wstring(text),state.resume_control_required
                    ?std::nullopt:std::optional(std::chrono::milliseconds{3000}));
            }
            debug_log(std::string("session: connected, input=")+(options.interactive?"1":"0")+
                      " clipboard="+(state.tls->clipboard_allowed()?"1":"0")+" sound="+(state.tls->sound()?"1":"0")+
                      (kept.route.empty()?std::string():" address="+kept.route));
            if(options.text_clipboard && !state.tls->clipboard_allowed())
                throw std::runtime_error("Mac has not enabled text clipboard sharing. Update/authorize the Mac agent first.");
            if (options.interactive && options.probe_seconds == 0) {
                keyboard_capture.emplace(window);
                if(!SetTimer(window,keyboard_state_timer,250,nullptr))
                    throw std::runtime_error("keyboard state timer failed");
            }
            state.control_writer = std::jthread([&state] { control_writer_loop(state); });
            if(state.tls->clipboard_allowed()){
                if(!SetTimer(window,0x4350U,250,nullptr))throw std::runtime_error("clipboard status timer failed");
                state.clipboard_backend=std::make_unique<rwn::platform::windows::WindowsClipboardBackend>(window);
                state.clipboard=std::make_unique<rwn::desktop::TextClipboardPump>(false,true,rwn::desktop::TextClipboardCallbacks{
                    [&]{return state.clipboard_backend->change_token();},
                    [&]{return state.clipboard_backend->read_available_utf8_text();},
                    [&](std::string_view value){state.clipboard_backend->write_utf8_text(value);},
                    [&](const rwn::desktop::TextClipboardMessage& update){state.enqueue_control({
                        .type=rwn::desktop::ReverseControlType::text_clipboard,
                        .payload=rwn::desktop::encode_text_clipboard(update),
                        .occurred_at_us=steady_timestamp_us()},false);},
                    [](std::string_view why){
                        debug_log(why.empty()?std::string("clipboard: this computer's can be used again"):
                            "clipboard: this computer's cannot be used, trying on: "+
                            rwn::platform::windows::windows_clipboard_refusal()+"; "+std::string(why));
                    }},state.tls->clipboard_parts());
                // On when the host shares it, and as the user left it after a
                // reconnect. Never in a probe: it would touch the user's clipboard.
                state.clipboard_choice=&kept.clipboard_choice;
                if(!kept.clipboard_choice)kept.clipboard_choice=options.text_clipboard || options.probe_seconds==0;
                state.clipboard_enabled=*kept.clipboard_choice;
                state.clipboard->set_enabled(state.clipboard_enabled);
                EnableMenuItem(GetSystemMenu(window,FALSE),text_clipboard_menu,MF_BYCOMMAND|MF_ENABLED);
                CheckMenuItem(GetSystemMenu(window,FALSE),text_clipboard_menu,
                    MF_BYCOMMAND|(state.clipboard_enabled?MF_CHECKED:MF_UNCHECKED));
                state.clipboard_reader=std::jthread([&state](std::stop_token stop){
                    try{while(!stop.stop_requested() && !state.stopping){
                        const auto update=state.tls->read_clipboard();
                        if(update)state.clipboard->receive(*update);
                    }}catch(const std::exception& error){if(!state.stopping){state.report_tls_failure("clipboard",error);state.tls->cancel();}}
                });
            }
            state.frame_reader = std::jthread([&state,&options] {
                frame_reader_loop(state,true,options.raw_rect_experimental,options.exact_only);
            });
            state.tls_heartbeat = std::jthread([&state](std::stop_token stop) { tls_heartbeat_loop(state,stop); });
        } else start_ssh(
            state, options.host, options.identity, options.remote_agent,
            options.maximum_width, options.maximum_height,
            options.frames_per_second, options.bitrate_kbps,
            options.vt_mode, options.visual_protocol,
            options.dirty_analysis, options.visual_trace,
            options.interactive, options.raw_rect_experimental,
            options.h264_only_explicit, options.snapshot_only_explicit,
            options.exact_only);

        if (options.probe_seconds != 0 &&
            !SetTimer(window, 0x52574eU, options.probe_seconds * 1000U, nullptr)) {
            throw std::runtime_error("start bounded probe timer failed");
        }
        MSG message{};
        while (GetMessageW(&message, nullptr, 0, 0) > 0) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        if (const auto reason = state.final_session_end.load(); reason != 0)
            throw ViewerSessionEnded(reason, state.session_refused.load());
        if (state.allow_reconnect && !state.user_closed) state.throw_failure();
        if (options.tls && options.probe_seconds) {
            std::uint64_t cursor_messages{};
            {
                std::lock_guard lock(state.mutex);
                cursor_messages = state.remote_cursor_messages;
            }
            std::cerr << "tls_viewer_probe present_receipts=" << state.successful_present_receipts.load()
                      << " runtime_failed=" << state.tls_runtime_failed.load()
                      << " snapshot_commits=" << state.snapshot_commits
                      << " cursor_messages=" << cursor_messages << '\n';
            return state.successful_present_receipts.load() > 0 &&
                !state.tls_runtime_failed.load() ? 0 : 3;
        }
        return static_cast<int>(message.wParam);
}

// --check-ui-kit: headless (memory DC only, no window) checks of the shared UI kit.
int check_ui_kit() {
    using namespace rwn::ui;
    bool ok = true;
    const auto expect = [&](bool condition, const char* what) {
        if (!condition) { ok = false; std::printf("ui_kit FAIL: %s\n", what); }
    };
    // R1.2: WCAG AA (4.5:1) for every text pair, both themes.
    for (const Theme& t : {Theme::light(), Theme::dark_theme(), Theme::legacy_setup()}) {
        const char* name = t.dark ? "dark" : "light";
        expect(contrast_ratio(t.text, t.background) >= 4.5, name);
        expect(contrast_ratio(t.text, t.surface) >= 4.5, name);
        expect(contrast_ratio(t.muted, t.background) >= 4.5, name);
        expect(contrast_ratio(t.muted, t.surface) >= 4.5, name);
        expect(contrast_ratio(t.accent_text, t.accent) >= 4.5, name);
        expect(contrast_ratio(t.accent, t.background) >= 4.5, name);
        expect(contrast_ratio(RGB(255, 255, 255), t.error) >= 4.5, name);
    }
    const auto light = Theme::light(), dark = Theme::dark_theme(), legacy = Theme::legacy_setup();
    // I2: status TEXT roles reach 4.5:1 on background and surface (dots are always paired with text).
    for (const Theme* tp : {&light, &dark, &legacy}) {
        for (const COLORREF c : {tp->online_text, tp->offline_text, tp->error_text}) {
            expect(contrast_ratio(c, tp->background) >= 4.5, "status text on background");
            expect(contrast_ratio(c, tp->surface) >= 4.5, "status text on surface");
        }
    }
    // I4/R1.5: legacy_setup pins setup.cpp's colours.
    expect(legacy.background == RGB(255, 255, 255) && legacy.surface == RGB(245, 247, 250) &&
           legacy.text == RGB(22, 36, 57) && legacy.muted == RGB(68, 83, 105) &&
           legacy.accent == RGB(30, 64, 112) && legacy.accent_pressed == RGB(21, 47, 83) &&
           legacy.disabled_fill == RGB(220, 226, 235) && legacy.disabled_text == RGB(91, 105, 126) &&
           legacy.error == RGB(170, 45, 45) && legacy.online == RGB(28, 112, 78), "legacy_setup pins setup.cpp colours");
    for (const UINT dpi : {96u, 144u, 192u}) {
        const Scale scale{dpi};
        LOGFONTW lf{};
        const std::pair<FontRole, int> roles[] = {{FontRole::heading, 28}, {FontRole::body, 16}, {FontRole::caption, 13}};
        for (const auto& [role, size] : roles) {
            GetObjectW(font(scale, role), sizeof(lf), &lf);
            expect(lf.lfHeight == -scale.px(size), "font role size matches setup.cpp");
        }
        expect(GetObjectW(font(scale, FontRole::heading), sizeof(lf), &lf) && lf.lfWeight == FW_SEMIBOLD, "heading weight");
    }
    expect(light.accent == RGB(0x25, 0x63, 0xEB) && dark.accent == RGB(0x60, 0xA5, 0xFA), "accent");
    expect(light.online == RGB(0x16, 0xA3, 0x4A) && light.offline == RGB(0x9C, 0xA3, 0xAF) &&
           light.error == RGB(0xDC, 0x26, 0x26), "status colors");
    // R1.1: follows the system setting; reacts to ImmersiveColorSet only.
    DWORD system_light = 1, size = sizeof(system_light);
    RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                 L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &system_light, &size);
    expect(Theme::current().dark == (system_light == 0), "Theme::current follows registry");
    expect(is_theme_change(WM_SETTINGCHANGE, reinterpret_cast<LPARAM>(L"ImmersiveColorSet")), "ImmersiveColorSet");
    expect(!is_theme_change(WM_SETTINGCHANGE, reinterpret_cast<LPARAM>(L"Environment")), "other setting");
    expect(!is_theme_change(WM_PAINT, reinterpret_cast<LPARAM>(L"ImmersiveColorSet")), "other message");
    // DPI scale: 8 DIP grid.
    expect(Scale{144}.px(8) == 12 && Scale{96}.px(8) == 8 && Scale{192}.px(8) == 16, "Scale::px");
    // R1.4: copy under a forced zh-TW LANGID; en elsewhere; every key in both languages.
    force_language(0x0404);
    expect(text(Str::tab_connect) == L"連到其他電腦", "zh-TW tab_connect");
    expect(text(Str::tab_this) == L"這台電腦", "zh-TW tab_this");
    expect(text(Str::add_by_address) == L"＋ 用位址新增（LAN 或 VPN）", "zh-TW add_by_address");
    expect(format(Str::consent_title, L"小明") == L"小明 想要控制這台電腦", "zh-TW consent");
    expect(format(Str::controlled_bar, L"小明") == L"正在被 小明 控制", "zh-TW controlled");
    force_language(0x0409);
    expect(text(Str::tab_connect) == L"Connect to other computers", "en tab_connect");
    clear_forced_language();
    for (std::size_t i = 0; i < string_count; ++i) {
        const auto key = static_cast<Str>(i);
        expect(!text(key, Language::zh_tw).empty() && !text(key, Language::en).empty(), "string missing");
    }
    // Memory-DC drawing at 100/150/200%: pixels land, text fits, no GDI growth (R1.3).
    const HDC screen = GetDC(nullptr);
    const HDC dc = CreateCompatibleDC(screen);
    ReleaseDC(nullptr, screen);
    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = 800; info.bmiHeader.biHeight = -400;
    info.bmiHeader.biPlanes = 1; info.bmiHeader.biBitCount = 32; info.bmiHeader.biCompression = BI_RGB;
    void* bits{};
    const HBITMAP bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
    const auto old_bitmap = SelectObject(dc, bitmap);
    for (const UINT dpi : {96u, 144u, 192u}) {
        const Scale scale{dpi};
        // I3/G3: every key, both languages, boxed by the width its role implies.
        // Role -> box (DIP): button 96 min (label width 80 after 8+8 padding), may grow to 160
        // (pairing_match only needs the grown one); tab label 240; section title 360 @16 semibold;
        // row label / link / checkbox 360 @14; tray menu item 240; consent title wraps in 360 (2 lines);
        // controlled bar one line in 360 with an 11-character device name.
        for (const Language language : {Language::zh_tw, Language::en}) {
            for (std::size_t i = 0; i < string_count; ++i) {
                const auto key = static_cast<Str>(i);
                std::wstring value(text(key, language));
                FitSpec spec{};
                switch (key) {
                    case Str::connect: case Str::pair: case Str::consent_deny: case Str::consent_accept:
                    case Str::controlled_disconnect: case Str::pairing_cancel:
                        spec = {80, 14, FW_SEMIBOLD, 1}; break;
                    case Str::pairing_match: spec = {144, 14, FW_SEMIBOLD, 1}; break;
                    // The bar's 64 DIP button.
                    case Str::controlled_hide: spec = {48, 14, FW_SEMIBOLD, 1}; break;
                    case Str::tab_connect: case Str::tab_this: spec = {240, 14, FW_SEMIBOLD, 1}; break;
                    case Str::section_my_devices: case Str::section_nearby: spec = {360, 16, FW_SEMIBOLD, 1}; break;
                    case Str::add_by_address: case Str::allow_remote: case Str::trusted_devices:
                    case Str::always_accept: case Str::keyboard_mouse: case Str::sound: case Str::clipboard:
                    case Str::share_system_audio: case Str::consent_always: spec = {360, 14, FW_NORMAL, 1}; break;
                    case Str::tray_quit: case Str::tray_open: case Str::tray_respond: case Str::tray_show_bar:
                    case Str::app_title:
                        spec = {240, 14, FW_NORMAL, 1}; break;
                    // Row status labels: app_window.cpp's 64 DIP status box, small (13 px) font.
                    case Str::status_online: case Str::status_offline: case Str::status_error:
                    case Str::status_nearby: spec = {64, 13, FW_NORMAL, 1}; break;
                    case Str::devices_empty: spec = {360, 14, FW_NORMAL, 1}; break;
                    // LanPilot.exe message boxes (the system wraps them; at most 6 lines).
                    case Str::launch_bootstrap_missing: case Str::launch_check_failed:
                    case Str::launch_runtime_missing: spec = {400, 14, FW_NORMAL, 6}; break;
                    case Str::consent_title: value = format(key, L"DESKTOP-ABC"); spec = {360, 16, FW_SEMIBOLD, 2}; break;
                    case Str::controlled_bar: value = format(key, L"DESKTOP-ABC"); spec = {360, 14, FW_SEMIBOLD, 1}; break;
                    // Task 3 (app_connect_tab.cpp). Accessible names only (never drawn) get a wide box.
                    case Str::tab_selected: case Str::row_more_name: spec = {400, 14, FW_NORMAL, 1}; break;
                    case Str::device_mac: case Str::unnamed_device: spec = {200, 14, FW_SEMIBOLD, 1}; break;
                    case Str::status_separator: spec = {400, 14, FW_NORMAL, 1}; break;  // in accessible names only
                    case Str::status_paired: spec = {64, 13, FW_NORMAL, 1}; break;
                    case Str::nearby_empty: case Str::hosts_unreadable: case Str::address_label: spec = {400, 14, FW_NORMAL, 1}; break;
                    case Str::detail_tailscale: case Str::pairing_countdown: spec = {240, 13, FW_NORMAL, 1}; break;
                    case Str::row_more: spec = {24, 14, FW_SEMIBOLD, 1}; break;  // the 40 DIP "⋯" button
                    case Str::diagnostics: spec = {240, 14, FW_NORMAL, 1}; break;
                    case Str::pairing_title: spec = {360, 16, FW_SEMIBOLD, 1}; break;
                    case Str::pairing_connecting: case Str::pairing_compare: case Str::pairing_waiting_peer:
                    case Str::pairing_failed: case Str::pairing_refused: case Str::pairing_not_found:
                    case Str::pairing_malformed: spec = {400, 14, FW_NORMAL, 3}; break;
                    case Str::pairing_close: spec = {80, 14, FW_SEMIBOLD, 1}; break;
                    // Task 4 (app_host_tab.cpp): the minimum window's card holds 440 DIP of text.
                    case Str::host_state_checking: case Str::host_state_missing: case Str::host_state_stopped:
                    case Str::host_state_unreadable: case Str::host_state_off: case Str::host_state_on:
                        spec = {160, 13, FW_NORMAL, 1}; break;
                    case Str::host_checking: case Str::host_missing: case Str::host_stopped: case Str::host_unreadable:
                    case Str::host_off: case Str::host_on: spec = {440, 14, FW_NORMAL, 4}; break;
                    case Str::install_running: case Str::install_declined: case Str::install_failed:
                    case Str::install_unavailable: case Str::change_refused: spec = {440, 14, FW_NORMAL, 2}; break;
                    case Str::host_retry: case Str::rename_save: spec = {96, 14, FW_SEMIBOLD, 1}; break;
                    case Str::remove_device: case Str::remove_action: spec = {144, 14, FW_SEMIBOLD, 1}; break;
                    case Str::info_name: case Str::info_code: case Str::info_addresses: spec = {112, 14, FW_NORMAL, 1}; break;
                    case Str::addresses_none: case Str::rename_label: spec = {320, 14, FW_NORMAL, 1}; break;
                    case Str::trusted_empty: case Str::trusted_unavailable: spec = {440, 14, FW_NORMAL, 2}; break;
                    case Str::audio_on_detail: case Str::audio_off_detail: spec = {360, 13, FW_NORMAL, 2}; break;
                    case Str::toggle_on: case Str::toggle_off: case Str::sound_off_qualifier:
                    case Str::clipboard_off_qualifier:
                        spec = {400, 14, FW_NORMAL, 1}; break;  // accessible names only
                    case Str::host_state_refused: spec = {160, 13, FW_NORMAL, 1}; break;
                    case Str::host_refused: spec = {440, 14, FW_NORMAL, 4}; break;
                    case Str::remove_confirm: case Str::name_invalid: spec = {440, 14, FW_NORMAL, 3}; break;
                    // Task 5: the consent prompt (detail and countdown lines in its 400 DIP
                    // content width) and the bar's timer (an accessible name only).
                    case Str::consent_mode_input: case Str::consent_mode_view: spec = {400, 13, FW_NORMAL, 1}; break;
                    case Str::pairing_request_title: spec = {400, 16, FW_SEMIBOLD, 1}; break;
                    case Str::consent_countdown: spec = {160, 13, FW_NORMAL, 1}; break;
                    case Str::controlled_elapsed: spec = {400, 14, FW_NORMAL, 1}; break;
                    // Task 6: setup.cpp's boxes (its --check-setup-layout checks them too).
                    case Str::setup_window_title: spec = {400, 14, FW_NORMAL, 1}; break;
                    case Str::setup_edition: case Str::setup_edition_personal: spec = {316, 16, FW_SEMIBOLD, 1}; break;
                    case Str::setup_version: value = format(key, L"0.3.0"); spec = {160, 13, FW_NORMAL, 1}; break;
                    case Str::setup_install_title: case Str::setup_update_title: spec = {536, 28, FW_SEMIBOLD, 1}; break;
                    case Str::setup_intro: spec = {536, 16, FW_NORMAL, 2}; break;
                    case Str::setup_location: case Str::setup_license: case Str::setup_license_personal:
                        spec = {536, 13, FW_NORMAL, 1}; break;
                    case Str::setup_host_option: spec = {472, 16, FW_NORMAL, 2}; break;
                    case Str::setup_host_detail: spec = {472, 13, FW_NORMAL, 3}; break;
                    case Str::setup_ready_install: case Str::setup_ready_update: case Str::setup_closing_app:
                    case Str::setup_app_running: case Str::setup_installing: case Str::setup_host_installing:
                    case Str::setup_done: case Str::setup_failed: case Str::setup_start_failed: case Str::setup_integrity_failed:
                    case Str::setup_damaged_failed:
                        spec = {536, 16, FW_SEMIBOLD, 1}; break;
                    case Str::setup_ready_detail: case Str::setup_closing_app_detail: case Str::setup_app_running_detail:
                    case Str::setup_installing_detail: case Str::setup_host_installing_detail: case Str::setup_done_detail:
                    case Str::setup_host_done: case Str::setup_host_declined: case Str::setup_host_failed:
                    case Str::setup_host_unverified: case Str::setup_failed_detail: case Str::setup_start_failed_detail:
                    case Str::setup_close_blocked: case Str::setup_integrity_failed_detail:
                    case Str::setup_damaged_failed_detail: spec = {536, 13, FW_NORMAL, 3}; break;
                    case Str::setup_install_button: case Str::setup_update_button: case Str::setup_retry:
                    case Str::setup_finish: case Str::setup_close: case Str::setup_open: spec = {148, 16, FW_NORMAL, 1}; break;
                    case Str::setup_error_box: spec = {400, 14, FW_NORMAL, 4}; break;  // a MessageBox
                    case Str::setup_no_tls13: spec = {400, 14, FW_NORMAL, 10}; break;  // and another
                    // Final fix wave I1: the uninstaller's message box (the system wraps it).
                    case Str::uninstall_title: spec = {400, 14, FW_NORMAL, 1}; break;
                    case Str::uninstall_app_running: case Str::uninstall_failed:
                    case Str::uninstall_declined: case Str::uninstall_run_setup: spec = {400, 14, FW_NORMAL, 6}; break;
                    // M6: in the device code's value column and the 分享系統聲音 card.
                    case Str::host_update_service: spec = {320, 13, FW_NORMAL, 1}; break;
                    // I3: the window's ⋯ (an accessible name), the ⋯ menus, the
                    // version line, and the panel's re-pair and remove texts.
                    case Str::app_more_name: spec = {400, 14, FW_NORMAL, 1}; break;
                    case Str::app_menu_version: case Str::app_menu_logs: case Str::row_repair:
                        spec = {240, 14, FW_NORMAL, 1}; break;
                    case Str::app_version: value = format(key, L"0.3.0"); spec = {400, 13, FW_NORMAL, 1}; break;
                    case Str::repair_message: case Str::row_remove_confirm: case Str::row_remove_failed:
                        spec = {400, 14, FW_NORMAL, 3}; break;
                    // M12: a row's second line, after its status.
                    case Str::kind_windows_lan: case Str::kind_windows_tailscale: case Str::kind_mac:
                        spec = {160, 13, FW_NORMAL, 1}; break;
                    // The update reminder: the banner's text at the minimum window
                    // (app_window.cpp layout_update_banner), its two buttons, the ⋯ switch.
                    case Str::update_available: value = format(key, L"10.10.10"); spec = {216, 14, FW_SEMIBOLD, 1}; break;
                    case Str::update_download: spec = {80, 14, FW_SEMIBOLD, 1}; break;
                    case Str::update_skip: spec = {128, 14, FW_SEMIBOLD, 1}; break;
                    case Str::update_auto_check: spec = {240, 14, FW_NORMAL, 1}; break;
                    // Over the remote picture (session_notice.cpp wraps at 440 DIP).
                    case Str::session_reconnecting: value = format(key, L"1234"); spec = {440, 16, FW_SEMIBOLD, 3}; break;
                    case Str::session_connecting: case Str::session_reconnected: case Str::session_reconnected_click:
                    case Str::session_network_silent: spec = {440, 16, FW_SEMIBOLD, 2}; break;
                    // The viewer's message boxes (the system wraps them).
                    case Str::session_ended_host: case Str::session_ended_idle: case Str::session_ended_busy:
                    case Str::session_ended_replaced: case Str::session_ended_rejected: case Str::session_ended_revoked:
                    case Str::session_ended_other: case Str::session_unreachable: case Str::session_not_secured:
                    case Str::session_picture_failed:
                    case Str::session_failed: case Str::session_failed_detail: spec = {400, 14, FW_NORMAL, 6}; break;
                    default: expect(false, "string key has no layout role in the probe"); continue;
                }
                // The one runtime slot, in this language: a long Tailscale name, an
                // address, the full countdown or a tab name.
                if (const auto slot = value.find(L"{0}"); slot != std::wstring::npos &&
                    key != Str::consent_title && key != Str::controlled_bar)
                    value.replace(slot, 3, key == Str::pairing_countdown || key == Str::consent_countdown ? L"120"
                                       : key == Str::pairing_request_title ? L"DESKTOP-ABC"
                                       : key == Str::controlled_elapsed    ? L"00:12:34"
                                       : key == Str::detail_tailscale  ? L"100.101.102.103"
                                       : key == Str::tab_selected      ? std::wstring(text(Str::tab_connect, language))
                                                                       : L"office-pc.tail1234.ts.net");
                if (!fits(dc, value, spec, scale)) {
                    expect(false, "string clipped in its role box");
                    std::printf("  clipped: key=%zu lang=%s dpi=%u\n", i, language == Language::en ? "en" : "zh-TW", dpi);
                }
            }
        }
        RECT r{scale.px(8), scale.px(8), scale.px(96), scale.px(40)};
        draw_button(dc, r, text(Str::connect, Language::zh_tw), ButtonKind::primary, ButtonState{}, light, scale);
        expect(GetPixel(dc, r.left + scale.px(12), r.top + scale.px(4)) == light.accent, "primary fill is accent");
        for (const Theme* tp : {&light, &legacy}) {
            draw_button(dc, r, L"x", ButtonKind::primary, ButtonState{.pressed = true}, *tp, scale);
            expect(GetPixel(dc, r.left + scale.px(12), r.top + scale.px(4)) == tp->accent_pressed, "pressed fill");
            draw_button(dc, r, L"x", ButtonKind::primary, ButtonState{.disabled = true}, *tp, scale);
            expect(GetPixel(dc, r.left + scale.px(12), r.top + scale.px(4)) == tp->disabled_fill, "disabled fill");
        }
        draw_card(dc, r, light, scale);
        expect(GetPixel(dc, r.left + scale.px(40), r.top + scale.px(16)) == light.surface, "card fill is surface");
    }
    // C1 (G5): the focus ring sits OUTSIDE every control and has >= 3:1 against the background.
    for (const Theme* theme_ptr : {&light, &dark}) {
        const Theme& t = *theme_ptr;
        for (const UINT dpi : {96u, 144u, 192u}) {
            const Scale scale{dpi};
            const auto ring_visible = [&](RECT r, const char* what) {
                const int x = (r.left + r.right) / 2;
                bool seen = false;
                for (int y = r.top - scale.px(4); y < r.top; ++y)
                    seen = seen || contrast_ratio(GetPixel(dc, x, y), t.background) >= 3.0;
                expect(seen, what);
            };
            for (const ButtonKind kind : {ButtonKind::primary, ButtonKind::secondary, ButtonKind::danger}) {
                SetDCBrushColor(dc, t.background);
                RECT all{0, 0, 800, 400};
                FillRect(dc, &all, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
                const RECT r{scale.px(24), scale.px(24), scale.px(24) + scale.px(96), scale.px(24) + scale.px(32)};
                draw_button(dc, r, text(Str::connect, Language::en), kind, ButtonState{.focused = true}, t, scale);
                ring_visible(r, "focus ring visible outside button");
            }
            for (const bool on : {false, true}) {
                SetDCBrushColor(dc, t.background);
                RECT all{0, 0, 800, 400};
                FillRect(dc, &all, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
                const RECT r{scale.px(24), scale.px(24), scale.px(24) + scale.px(44), scale.px(24) + scale.px(24)};
                draw_toggle(dc, r, on, true, false, t, scale);
                ring_visible(r, "focus ring visible outside toggle");
            }
        }
    }
    {   // fits() really detects clipping.
        const Scale s{96};
        expect(!fits(dc, text(Str::tab_connect, Language::zh_tw), {20, 14, FW_SEMIBOLD, 1}, s), "fits rejects a 20 DIP box");
        expect(!fits(dc, L"WWWWWWWWWW WWWWWWWWWW WWWWWWWWWW WWWWWWWWWW", {100, 14, FW_NORMAL, 1}, s), "fits rejects overflow");
    }
    const auto gdi_before = [] { return GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS); };
    for (const UINT dpi : {96u, 144u, 192u}) { font(Scale{dpi}, 14, FW_NORMAL); font(Scale{dpi}, 14, FW_SEMIBOLD); }  // warm the cache
    const DWORD baseline = gdi_before();
    for (int i = 0; i < 1000; ++i) {
        const Theme& t = (i & 1) ? dark : light;
        const Scale scale{static_cast<UINT>(96 + 48 * (i % 3))};
        RECT r{scale.px(8), scale.px(8), scale.px(96), scale.px(40)};
        const std::wstring_view label = text(Str::connect, (i & 2) ? Language::en : Language::zh_tw);
        draw_button(dc, r, label, static_cast<ButtonKind>(i % 3), ButtonState{.hot = i % 5 == 0, .pressed = i % 13 == 0, .disabled = i % 17 == 0, .focused = i % 7 == 0}, t, scale);
        draw_toggle(dc, {scale.px(120), scale.px(8), scale.px(164), scale.px(32)}, i & 1, i % 11 == 0, i % 19 == 0, t, scale);
        draw_card(dc, {scale.px(8), scale.px(60), scale.px(300), scale.px(120)}, t, scale);
        draw_status_dot(dc, {scale.px(200), scale.px(10), scale.px(210), scale.px(20)}, t.online);
        draw_text(dc, {scale.px(8), scale.px(130), scale.px(100), scale.px(150)}, label, font(scale, 14, FW_NORMAL), t.text);
    }
    GdiFlush();
    const DWORD after = gdi_before();
    std::printf("ui_kit gdi_objects before=%lu after=%lu\n", baseline, after);
    expect(after <= baseline, "no GDI growth over 1000 repaints");
    SelectObject(dc, old_bitmap);
    DeleteObject(bitmap);
    DeleteDC(dc);
    release_fonts();
    std::printf("ui_kit=%s dpi_checked=96,144,192 strings=%zu\n", ok ? "PASS" : "FAIL", string_count);
    return ok ? 0 : 1;
}

}  // namespace

int WINAPI wWinMain(
    HINSTANCE instance, HINSTANCE, PWSTR, const int show_command) {
    bool hidden_probe{},launcher_managed_errors{};
    try {
        static_cast<void>(SetProcessDpiAwarenessContext(
            DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
        int argc{};
        auto** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
        if (argv == nullptr) throw std::runtime_error("parse command line failed");
        const bool probe_local_adapters = argc == 3 && std::wstring_view(argv[2]) == L"local-adapters";
        if((argc==2 || probe_local_adapters) && std::wstring_view(argv[1])==L"--check-windows-lan-layout"){
            hidden_probe=true;LocalFree(argv);return check_windows_lan_layout(probe_local_adapters);
        }
        if(argc==2 && std::wstring_view(argv[1])==L"--check-ui-kit"){
            hidden_probe=true;LocalFree(argv);return check_ui_kit();
        }
        if(argc==2 && std::wstring_view(argv[1])==L"--check-pairing-layout"){
            LocalFree(argv);return run_pairing_client_ui(L"127.0.0.1",true);
        }
        if(argc==2 && std::wstring_view(argv[1])==L"--check-app-layout"){
            hidden_probe=true;LocalFree(argv);return rwn::app::check_app_layout();
        }
        // Task 7 (R7.1): the documentation screenshots, drawn off screen.
        if(argc==3 && std::wstring_view(argv[1])==L"--render-screens"){
            hidden_probe=true;const std::wstring directory(argv[2]);LocalFree(argv);
            return rwn::app::render_screens(directory);
        }
#if defined(LANPILOT_PROCESS_PROBES)
        // Final fix wave M5: probes that start other programs (cmd.exe, a given
        // LanPilot.exe) exist only in a RWN_VIEWER_PROCESS_PROBES test build.
        // Task 6: the installed-runtime helpers (temporary fixtures only).
        if(argc==2 && std::wstring_view(argv[1])==L"--check-installed-runtime"){
            hidden_probe=true;LocalFree(argv);return rwn::app::check_installed_runtime();
        }
#endif
        // Task 6 (R6.3): the installer's upgrade cleanup of the preview windows_host slot.
        if(argc==4 && std::wstring_view(argv[1])==L"--retire-preview-host" && std::wstring_view(argv[2])==L"--data-root"){
            hidden_probe=true;const std::wstring root(argv[3]);LocalFree(argv);
            return rwn::app::run_retire_preview_host(root);
        }
#if defined(LANPILOT_PROCESS_PROBES)  // M5
        // The Mac row of a hidden app window, through a given LanPilot.exe (tests only).
        if(argc==4 && std::wstring_view(argv[1])==L"--check-app-mac-connect"){
            hidden_probe=true;const std::wstring launcher(argv[2]),root(argv[3]);LocalFree(argv);
            return rwn::app::check_app_mac_connect(launcher,root);
        }
#else
        // Final fix wave M5: the shipped viewer refuses the process probes
        // outright (only rwn-viewer-probes.exe has them); never a launch.
        if(argc>=2 && (std::wstring_view(argv[1])==L"--check-app-mac-connect" ||
                       std::wstring_view(argv[1])==L"--check-installed-runtime")){
            LocalFree(argv);return 64;
        }
#endif
        // One LanPilot window per session; --tray (sign-in) starts hidden in the tray.
        if(argc>=2 && (std::wstring_view(argv[1])==L"--app" || std::wstring_view(argv[1])==L"--tray")){
            std::vector<std::wstring_view> words;
            for(int index=1;index<argc;++index)words.emplace_back(argv[index]);
            auto launch=rwn::app::parse_app_arguments(words);
            LocalFree(argv);
            // Malformed: no UI at all (LanPilot.exe only ever forwards valid ones).
            if(!launch)return 64;
            start_viewer_log(launch->data_root);
            debug_log("app started");
            return rwn::app::run_app(*launch);
        }
        if(argc==3 && std::wstring_view(argv[1])==L"--check-pairing-layout"){
            const auto role=std::wstring_view(argv[2]);
            if(role!=L"windows-host" && role!=L"windows-client"){
                LocalFree(argv);return 64;
            }
            const auto target=role==L"windows-host"?PairingTarget::windows_host:PairingTarget::windows_client;
            LocalFree(argv);return run_pairing_client_ui(L"127.0.0.1",true,target);
        }
        if(argc==3 && std::wstring_view(argv[1])==L"--pair"){
            start_viewer_log();
            const std::wstring address(argv[2]);LocalFree(argv);return run_pairing_client_ui(address);
        }
        if(argc==3 && std::wstring_view(argv[1])==L"--pair-windows-lan"){
            start_viewer_log();
            const std::wstring address(argv[2]);LocalFree(argv);
            return run_pairing_client_ui(address,false,PairingTarget::windows_client);
        }
        // A Windows host running LanPilotHost: a new paired-host record.
        if(argc==3 && std::wstring_view(argv[1])==L"--pair-windows-host"){
            start_viewer_log();
            const std::wstring address(argv[2]);LocalFree(argv);
            return run_pairing_client_ui(address,false,PairingTarget::unattended_host);
        }
        // Final review C4: one more address (for example the host's
        // Tailscale IPv4) for a paired Windows host, so --connect-host
        // reaches it there with no new pairing. Only the record's address
        // list changes. One line on stdout; exit 0 when the address is
        // listed afterwards, 1 when it was refused.
        if(argc==4 && std::wstring_view(argv[1])==L"--add-host-route"){
            const auto ascii=[](const std::wstring_view text){
                std::string out;
                for(const auto c:text){if(c<0x20 || c>0x7e)return std::string();out.push_back(static_cast<char>(c));}
                return out;
            };
            const auto id=ascii(argv[2]),address=ascii(argv[3]);LocalFree(argv);hidden_probe=true;
            try{
                const auto result=rwn::viewer::add_host_route(rwn::viewer::hosts_file(),id,address);
                std::cout<<(result==rwn::viewer::AddRouteResult::added?"Added ":"Already listed: ")<<address
                         <<" for paired host "<<id<<'\n'<<std::flush;
                return std::cout.good()?0:1;
            }catch(const std::exception& error){
                std::cout<<"Not added: "<<error.what()<<'\n'<<std::flush;
                return 1;
            }
        }
        // The paired Windows hosts as JSON on stdout (no pins, keys or paths).
        if(argc==2 && std::wstring_view(argv[1])==L"--list-hosts"){
            LocalFree(argv);hidden_probe=true;
            std::cout<<rwn::viewer::open_host_directory().list_json()<<'\n'<<std::flush;
            return std::cout.good()?0:1;
        }
        for (int index = 1; index < argc; ++index)
            if (std::wstring_view(argv[index]) == L"--probe-seconds") hidden_probe = true;
        const bool windows_panel = argc==1 || (argc==2 && std::wstring_view(argv[1])==L"--windows-lan");
        const bool saved_connection = argc >= 2 && (std::wstring_view(argv[1]) == L"--connect-windows" ||
                                                   std::wstring_view(argv[1]) == L"--connect-host");
        if (!windows_panel && argc < 4 && !saved_connection) {
            LocalFree(argv);
            if (hidden_probe) return 64;
            MessageBoxW(
                nullptr,
                L"Usage: rwn-viewer.exe <user@host> <absolute-ssh-key> "
                L"<absolute-remote-rwn-desktop-agent> "
                 L"--profile lan-quality [--control view] "
                 L"[--present balanced] [--scale 1:1|fit] "
                 L"[--hybrid h264|snapshot-only|raw-rect-experimental] "
                 L"[--evidence pixel-quality] "
                 L"[--trace absolute-new-trace.jsonl]\n\nLegacy: "
                 L"[max-width max-height fps "
                 L"[baseline|low-latency|delay-1|delay-0] "
                 L"[legacy|visual|visual-analyze|visual-trace] "
                 L"[absolute-new-trace.jsonl]]",
                L"Remote Workspace Viewer", MB_OK | MB_ICONINFORMATION);
            return 64;
        }
        if(!hidden_probe)start_viewer_log();
        ViewerLaunchOptions options;
        if(windows_panel){
            LocalFree(argv);
            for(;;){
                const auto choice=run_windows_lan_ui();
                if(choice==WindowsLanChoice::closed)return 0;
                try{options=windows_lan_options(choice==WindowsLanChoice::control);break;}
                catch(const std::exception&){
                    MessageBoxW(nullptr,L"Saved Windows pairing is unavailable. Pair with the Windows host and try again.",
                                L"LanPilot Windows LAN",MB_OK|MB_ICONERROR);
                }
            }
        }else{
            try {
                options = parse_launch_options(argc, argv);
            } catch (...) {
                LocalFree(argv);
                throw;
            }
            LocalFree(argv);
        }

        launcher_managed_errors=options.launcher_managed_errors;
        rwn::platform::windows::put_session_first();
        const wchar_t class_name[] = L"RwnPreviewWindow";
        WNDCLASSW window_class{};
        window_class.lpfnWndProc = window_procedure;
        window_class.hInstance = instance;
        window_class.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        window_class.hbrBackground = static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));
        window_class.lpszClassName = class_name;
        if (!RegisterClassW(&window_class)) {
            throw std::runtime_error("register viewer window failed");
        }

        ViewerWindow kept;
        const auto result=rwn::viewer::run_sessions(
            [&](const bool resumed,std::optional<rwn::desktop::SessionReconnectPolicy::Clock::time_point>& connected_at){
                return run_viewer_session(instance,options,show_command,kept,resumed,connected_at);
            },
            [&](const std::chrono::milliseconds delay,const unsigned attempt,const bool refused){
                std::cerr<<("tls_reconnect attempt="+std::to_string(attempt)+" delay_ms="+std::to_string(delay.count())+
                            " fresh_session=1 input_replay=0"+(refused?" refused=1\n":"\n"));
                kept.notice.show(kept.window,rwn::viewer::reconnecting_notice(attempt,refused));
                const auto title=rwn::viewer::reconnecting_notice(attempt,false);
                SetWindowTextW(kept.window,(L"LanPilot - "+title.substr(0,title.find(L'\n'))).c_str());
                return wait_for_reconnect(kept.window,delay);
            },
            may_reconnect(options),[]{return rwn::desktop::SessionReconnectPolicy::Clock::now();});
        if(options.tls)debug_log("session: closed here");
        return result;
    } catch (const ViewerSessionEnded& ended) {
        // Not an error and not retried: tell the user why the session ended.
        if (hidden_probe || launcher_managed_errors) {
            std::cerr << "viewer_session_ended reason=" << static_cast<unsigned>(ended.reason()) << '\n';
            return 1; // Never block an unattended probe on a modal UI.
        }
        debug_log("session: ended by the other computer, reason=" + std::to_string(ended.reason()) +
                  (ended.refused() ? " (refused)" : ""));
        const auto message = session_end_text(ended.reason(), ended.refused());
        MessageBoxW(nullptr, message.c_str(), L"LanPilot", MB_OK | MB_ICONINFORMATION);
        return 0;
    } catch (const std::exception& error) {
        if (hidden_probe || launcher_managed_errors) {
            std::cerr << "viewer_probe_failed=" << error.what() << '\n';
            return 1; // Never block an unattended probe on a modal UI.
        }
        debug_log(std::string("viewer ended with an error: ") + error.what());
        const auto message = session_failure_text(error);
        MessageBoxW(nullptr, message.c_str(), L"LanPilot", MB_OK | MB_ICONERROR);
        return 1;
    }
}
