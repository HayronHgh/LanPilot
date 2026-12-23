// The LanPilotHost service's Application log entries (source LanPilot).
#include "rwn/platform/windows/debug_log.hpp"
#include "rwn/platform/windows/host_service.hpp"

#include <algorithm>
#include <mutex>
#include <string>

namespace rwn::platform::windows {
namespace {

constexpr std::size_t maximum_event_text = 512;

std::mutex& source_mutex() {
    static std::mutex mutex;
    return mutex;
}

std::wstring& source_name() {
    static std::wstring source(host_event_source);
    return source;
}

std::wstring_view event_label(const HostEvent event) noexcept {
    switch (event) {
        case HostEvent::request: return L"Connection request";
        case HostEvent::accepted: return L"Connection accepted";
        case HostEvent::rejected: return L"Connection rejected";
        case HostEvent::session_started: return L"Remote control started";
        case HostEvent::session_ended: return L"Remote control ended";
        case HostEvent::trust_changed: return L"Trusted devices changed";
        case HostEvent::paired: return L"Device paired";
        case HostEvent::refused: return L"Host refused to run";
        case HostEvent::service_warning: return L"Host service problem";
    }
    return L"LanPilot";
}

// Event Viewer expands %n and %%n in inserted strings: a device name must
// never become a parameter reference, so '%' is shown as a fullwidth one.
// Control characters (never in a validated name) become spaces.
void append_inert(std::wstring& out, const std::wstring_view text) {
    for (const wchar_t character : text) {
        if (character == L'%') out.push_back(L'\xFF05');
        else if (character < 0x20 || character == 0x7f) out.push_back(L' ');
        else out.push_back(character);
    }
}

}  // namespace

namespace detail {

std::wstring format_host_event(const HostEvent event, const std::wstring_view device, const std::wstring_view detail) {
    std::wstring text(event_label(event));
    if (!device.empty()) {
        text += L": \"";
        append_inert(text, device);
        text += L"\"";
    }
    if (!detail.empty()) {
        text += device.empty() ? L": " : L", ";
        append_inert(text, detail);
    }
    if (text.size() > maximum_event_text) text.resize(maximum_event_text);
    return text;
}

void set_host_event_source(const std::wstring_view source) {
    if (source.empty() || source.size() > 64) throw std::invalid_argument("event source name");
    std::lock_guard lock(source_mutex());
    source_name() = std::wstring(source);
}

}  // namespace detail

void report_host_event(const HostEvent event, const std::wstring_view device, const std::wstring_view detail) noexcept {
    try {
        const auto text = detail::format_host_event(event, device, detail);
        // The host's own log has every event too, between what led to it.
        const auto size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0,
                                              nullptr, nullptr);
        std::string line(static_cast<std::size_t>(std::max(size, 0)), '\0');
        if (size > 0)
            WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), line.data(), size, nullptr,
                                nullptr);
        debug_log(line);
        std::wstring source;
        {
            std::lock_guard lock(source_mutex());
            source = source_name();
        }
        const HANDLE log = RegisterEventSourceW(nullptr, source.c_str());
        if (!log) return;
        const wchar_t* strings[] = {text.c_str()};
        const WORD type = event == HostEvent::refused    ? EVENTLOG_ERROR_TYPE
                          : event == HostEvent::rejected || event == HostEvent::service_warning ? EVENTLOG_WARNING_TYPE
                                                         : EVENTLOG_INFORMATION_TYPE;
        static_cast<void>(ReportEventW(log, type, 0, static_cast<DWORD>(event), nullptr, 1, 0, strings, nullptr));
        static_cast<void>(DeregisterEventSource(log));
    } catch (const std::exception&) {
        // The log is a record: a failed write (out of memory) is dropped and
        // changes no decision.
    }
}

}  // namespace rwn::platform::windows
