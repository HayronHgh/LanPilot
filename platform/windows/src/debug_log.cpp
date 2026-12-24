#include "rwn/platform/windows/debug_log.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <fstream>
#include <iostream>
#include <utility>

namespace rwn::platform::windows {
namespace {

// Lines of this thread not ended yet. One tee per process in the programs;
// tests use one at a time in a thread.
std::string& unfinished_line() {
    thread_local std::string line;
    return line;
}

[[nodiscard]] std::string line_prefix() {
    SYSTEMTIME now{};
    GetLocalTime(&now);
    std::array<char, 64> text{};
    const auto size = std::snprintf(text.data(), text.size(), "%04u-%02u-%02u %02u:%02u:%02u.%03u [%lu] ", now.wYear,
                                    now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond, now.wMilliseconds,
                                    GetCurrentProcessId());
    return size > 0 ? std::string(text.data(), static_cast<std::size_t>(size)) : std::string{};
}

std::atomic<DebugLog*> process_log{};

// ---- why the program ended ----

LPTOP_LEVEL_EXCEPTION_FILTER previous_filter{};
std::terminate_handler previous_terminate{};

// "rwn-viewer.exe+0x1234", or the bare address outside every module.
void format_place(const void* address, char* out, const std::size_t size) noexcept {
    HMODULE module{};
    std::array<char, MAX_PATH> path{};
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           static_cast<LPCSTR>(address), &module) &&
        GetModuleFileNameA(module, path.data(), static_cast<DWORD>(path.size() - 1U)) != 0) {
        const char* name = path.data();
        for (const char* at = path.data(); *at != 0; ++at)
            if (*at == '\\') name = at + 1;
        std::snprintf(out, size, "%s+0x%llx", name,
                      static_cast<unsigned long long>(std::bit_cast<std::uintptr_t>(address) -
                                                      std::bit_cast<std::uintptr_t>(module)));
    } else {
        std::snprintf(out, size, "%p", address);
    }
}

// An error thrown and not caught, as Microsoft's and GNU's C++ runtimes raise
// it: the runtime's own filter ends it with std::terminate, whose line says
// what it was.
[[nodiscard]] bool thrown(const DWORD code) noexcept { return code == 0xe06d7363U || code == 0x20474343U; }

LONG WINAPI log_crash(EXCEPTION_POINTERS* const crash) {
    if (auto* log = process_log.load();
        log && crash && crash->ExceptionRecord && !(previous_filter && thrown(crash->ExceptionRecord->ExceptionCode))) {
        std::array<char, MAX_PATH + 32> place{};
        format_place(crash->ExceptionRecord->ExceptionAddress, place.data(), place.size());
        std::array<char, MAX_PATH + 96> text{};
        std::snprintf(text.data(), text.size(), "CRASH code=0x%08lx at %s", crash->ExceptionRecord->ExceptionCode,
                      place.data());
        log->last_line(text.data());
    }
    return previous_filter ? previous_filter(crash) : EXCEPTION_CONTINUE_SEARCH;
}

// std::terminate, and the signal std::abort raises: the first one says why.
void log_unhandled_error() noexcept {
    static std::atomic_flag said;
    auto* const log = process_log.load();
    if (!log || said.test_and_set()) return;
    std::array<char, 512> text{};
    std::snprintf(text.data(), text.size(), "CRASH unhandled error");
    if (const auto error = std::current_exception()) {
        try {
            std::rethrow_exception(error);
        } catch (const std::exception& known) {
            std::snprintf(text.data(), text.size(), "CRASH unhandled error: %s", known.what());
        } catch (...) {
            // Not an std::exception: nothing more to say.
        }
    }
    log->last_line(text.data());
}

[[noreturn]] void log_terminate() {
    log_unhandled_error();
    if (previous_terminate) previous_terminate();
    std::abort();
}

// Microsoft's runtime keeps the function of std::set_terminate for the thread
// that set it. On every other one std::terminate goes straight to std::abort,
// whose signal is the process's.
void log_abort(int) { log_unhandled_error(); }

}  // namespace

DebugLog::DebugLog(std::filesystem::path file, const DebugLogLimits limits) : file_(std::move(file)), limits_(limits) {
    limits_.file_bytes = std::max<std::uint64_t>(limits_.file_bytes, 1024U);
    limits_.line_bytes = std::max<std::size_t>(limits_.line_bytes, 16U);
}

DebugLog::~DebugLog() { close(); }

std::filesystem::path DebugLog::previous_file() const {
    auto previous = file_;
    previous.replace_extension(L".old.log");
    return previous;
}

void DebugLog::open() noexcept {
    if (handle_) return;
    // Append only: each WriteFile lands whole at the end, whoever else writes.
    const auto handle = CreateFileW(file_.c_str(), FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_ALWAYS,
                                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return;
    // A link put there by someone else is never followed or written.
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(handle, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0U) {
        CloseHandle(handle);
        return;
    }
    handle_ = handle;
}

void DebugLog::close() noexcept {
    if (handle_) CloseHandle(static_cast<HANDLE>(handle_));
    handle_ = nullptr;
}

void DebugLog::rotate() noexcept {
    close();
    // Another process may have moved the full file already: then the name
    // holds a new, small one, which stays.
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(file_.c_str(), GetFileExInfoStandard, &data)) return;
    const auto size = (static_cast<std::uint64_t>(data.nFileSizeHigh) << 32U) | data.nFileSizeLow;
    if (size < limits_.file_bytes) return;
    try {
        const auto previous = previous_file();
        if (MoveFileExW(file_.c_str(), previous.c_str(), MOVEFILE_REPLACE_EXISTING)) return;
        // A process that wrote its last line before the file was moved still
        // has that one open. Windows does not replace an open file, but takes
        // its name away.
        if (GetLastError() == ERROR_ACCESS_DENIED && DeleteFileW(previous.c_str()) &&
            MoveFileExW(file_.c_str(), previous.c_str(), MOVEFILE_REPLACE_EXISTING))
            return;
        // This one is held open by a program without delete sharing: start
        // over rather than grow without a bound.
        const auto handle = CreateFileW(file_.c_str(), GENERIC_WRITE,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                        TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    } catch (const std::exception&) {
        // Out of memory for a name: this line goes to the full file.
    }
}

void DebugLog::line(const std::string_view text) noexcept { write(text, true); }

void DebugLog::last_line(const std::string_view text) noexcept { write(text, false); }

void DebugLog::write(std::string_view text, const bool wait) noexcept {
    try {
        auto out = line_prefix();
        text = text.substr(0, std::min(text.size(), limits_.line_bytes));
        // Never the first bytes of a UTF-8 character without its last.
        while (!text.empty() && (static_cast<unsigned char>(text.back()) & 0x80U) != 0U) {
            const auto start = text.find_last_not_of(
                "\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b\x8c\x8d\x8e\x8f\x90\x91\x92\x93\x94\x95\x96\x97\x98\x99"
                "\x9a\x9b\x9c\x9d\x9e\x9f\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad\xae\xaf\xb0\xb1\xb2\xb3"
                "\xb4\xb5\xb6\xb7\xb8\xb9\xba\xbb\xbc\xbd\xbe\xbf");
            if (start == std::string_view::npos) break;
            const auto lead = static_cast<unsigned char>(text[start]);
            const auto need = lead >= 0xf0U ? 4U : lead >= 0xe0U ? 3U : lead >= 0xc0U ? 2U : 1U;
            if (text.size() - start >= need) break;
            text = text.substr(0, start);
        }
        for (const char character : text)
            out.push_back(static_cast<unsigned char>(character) < 0x20U || character == 0x7f ? ' ' : character);
        out += "\r\n";
        std::unique_lock lock(mutex_, std::defer_lock);
        if (wait) lock.lock();
        else if (!lock.try_lock()) return;
        open();
        if (!handle_) return;
        LARGE_INTEGER size{};
        if (GetFileSizeEx(static_cast<HANDLE>(handle_), &size) &&
            static_cast<std::uint64_t>(size.QuadPart) >= limits_.file_bytes) {
            rotate();
            open();
            if (!handle_) return;
        }
        DWORD written{};
        if (!WriteFile(static_cast<HANDLE>(handle_), out.data(), static_cast<DWORD>(out.size()), &written, nullptr))
            close();
    } catch (const std::exception&) {
        // The log is a record: a line that cannot be made is dropped.
    }
}

LogTee::LogTee(std::streambuf* next, DebugLog& log, std::function<bool(std::string_view)> keep)
    : next_(next), log_(log), keep_(std::move(keep)) {}

void LogTee::take(std::string_view text) noexcept {
    try {
        auto& line = unfinished_line();
        while (!text.empty()) {
            const auto end = text.find('\n');
            line.append(text.substr(0, end));
            // A line without an end cannot grow without a bound.
            if (end == std::string_view::npos) {
                if (line.size() > 16U * 1024U) line.resize(16U * 1024U);
                return;
            }
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty() && (!keep_ || keep_(line))) log_.line(line);
            line.clear();
            text.remove_prefix(end + 1U);
        }
    } catch (const std::exception&) {
        // Out of memory: this text is not recorded.
    }
}

LogTee::int_type LogTee::overflow(const int_type character) {
    if (traits_type::eq_int_type(character, traits_type::eof())) return traits_type::not_eof(character);
    const auto value = traits_type::to_char_type(character);
    take(std::string_view(&value, 1));
    // As in xsputn: what the log took counts as written.
    if (next_) static_cast<void>(next_->sputc(value));
    return character;
}

std::streamsize LogTee::xsputn(const char* text, const std::streamsize size) {
    if (size <= 0) return 0;
    take(std::string_view(text, static_cast<std::size_t>(size)));
    // A program started without a console has nowhere to pass it on to: what
    // the log took still counts as written, or the stream would stop.
    if (next_) static_cast<void>(next_->sputn(text, size));
    return size;
}

int LogTee::sync() {
    if (next_) static_cast<void>(next_->pubsync());
    return 0;
}

std::string windows_version_text() {
    using RtlGetVersion = LONG(WINAPI*)(OSVERSIONINFOW*);
    const auto module = GetModuleHandleW(L"ntdll.dll");
    const auto query = module ? std::bit_cast<RtlGetVersion>(GetProcAddress(module, "RtlGetVersion")) : nullptr;
    OSVERSIONINFOW info{};
    info.dwOSVersionInfoSize = sizeof(info);
    if (!query || query(&info) != 0) return "unknown";
    return std::to_string(info.dwMajorVersion) + '.' + std::to_string(info.dwMinorVersion) + '.' +
           std::to_string(info.dwBuildNumber);
}

bool start_debug_log(const std::filesystem::path& directory, const std::wstring_view name,
                     std::function<bool(std::string_view)> keep) noexcept {
    try {
        if (process_log.load()) return true;
        if (directory.empty() || name.empty()) return false;
        std::error_code error;
        std::filesystem::create_directories(directory, error);
        if (!std::filesystem::is_directory(directory, error)) return false;
        // Both live until the process ends: a thread may still write while
        // static objects go.
        auto log = std::make_unique<DebugLog>(directory / (std::wstring(name) + L".log"));
        DebugLog* expected = nullptr;
        if (!process_log.compare_exchange_strong(expected, log.get())) return true;
        auto& kept = *log.release();
        std::string narrow(name.size(), '?');
        std::ranges::transform(name, narrow.begin(),
                               [](const wchar_t c) { return c < 0x80 ? static_cast<char>(c) : '?'; });
        kept.line("---- LanPilot " LANPILOT_LOG_VERSION " " + narrow + " started, Windows " + windows_version_text());
        std::cerr.rdbuf(std::make_unique<LogTee>(std::cerr.rdbuf(), kept, std::move(keep)).release());
        // Without a console the first write set the stream's error state.
        std::cerr.clear();
        previous_terminate = std::set_terminate(&log_terminate);
        static_cast<void>(std::signal(SIGABRT, &log_abort));
        previous_filter = SetUnhandledExceptionFilter(&log_crash);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

void debug_log(const std::string_view text) noexcept {
    if (auto* log = process_log.load()) log->line(text);
}

LogPart read_log_part(const std::filesystem::path& file, const std::uint64_t end, const std::size_t bytes) noexcept {
    try {
        std::ifstream in(file, std::ios::binary);
        if (!in) return {};
        in.seekg(0, std::ios::end);
        const auto size = static_cast<std::streamoff>(in.tellg());
        if (size <= 0) return {};
        const auto last = end == 0 || end > static_cast<std::uint64_t>(size) ? size : static_cast<std::streamoff>(end);
        auto start = std::max<std::streamoff>(0, last - static_cast<std::streamoff>(bytes));
        in.seekg(start);
        std::string text(static_cast<std::size_t>(last - start), '\0');
        in.read(text.data(), static_cast<std::streamsize>(text.size()));
        text.resize(static_cast<std::size_t>(std::max<std::streamsize>(0, in.gcount())));
        // Whole lines only: the cut one belongs to the part before this.
        if (start > 0) {
            const auto first = text.find('\n');
            if (first == std::string::npos || first + 1U == text.size()) return {};
            text.erase(0, first + 1U);
            start += static_cast<std::streamoff>(first) + 1;
        }
        return {static_cast<std::uint64_t>(start), std::move(text)};
    } catch (const std::exception&) {
        return {};
    }
}

}  // namespace rwn::platform::windows
