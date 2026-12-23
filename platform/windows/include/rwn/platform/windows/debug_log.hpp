#pragma once

// The program's own record of what happened, for finding out later why a
// connection failed: plain text, one line per event with the local time and
// the process id, in at most two files of a fixed size.
//
// Whoever writes a line keeps secrets out of it: no key, certificate,
// pairing code or copied text, only names, addresses, counts and errors.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <iosfwd>
#include <memory>
#include <mutex>
#include <streambuf>
#include <string>
#include <string_view>

namespace rwn::platform::windows {

struct DebugLogLimits {
    // A file that reached this size becomes `<name>.old.log` (the one before
    // it goes) and a new one starts.
    std::uint64_t file_bytes{2U * 1024U * 1024U};
    // A longer line is cut.
    std::size_t line_bytes{2000};
};

// Several processes may write one file (each line is appended whole). A file
// that cannot be written loses lines and nothing else: no call throws.
class DebugLog {
public:
    explicit DebugLog(std::filesystem::path file, DebugLogLimits limits = {});
    ~DebugLog();
    DebugLog(const DebugLog&) = delete;
    DebugLog& operator=(const DebugLog&) = delete;

    // One line. Control characters (a peer's text could hold a line break)
    // become spaces.
    void line(std::string_view text) noexcept;
    // The same for a program that is about to end: never waits for a line
    // under way (it may be this thread's own).
    void last_line(std::string_view text) noexcept;
    [[nodiscard]] const std::filesystem::path& file() const noexcept { return file_; }
    // `<name>.old.log`.
    [[nodiscard]] std::filesystem::path previous_file() const;

private:
    void open() noexcept;
    void close() noexcept;
    void rotate() noexcept;
    void write(std::string_view text, bool wait) noexcept;

    std::filesystem::path file_;
    DebugLogLimits limits_;
    std::mutex mutex_;
    void* handle_{};
};

// Copies every line written to a stream's buffer into a log and passes
// everything on unchanged. Lines are put together per thread, so two threads
// writing at once never share one.
class LogTee final : public std::streambuf {
public:
    // `keep` picks the lines the log gets (empty: every one).
    LogTee(std::streambuf* next, DebugLog& log, std::function<bool(std::string_view)> keep = {});

protected:
    int_type overflow(int_type character) override;
    std::streamsize xsputn(const char* text, std::streamsize size) override;
    int sync() override;

private:
    void take(std::string_view text) noexcept;

    std::streambuf* next_;
    DebugLog& log_;
    std::function<bool(std::string_view)> keep_;
};

// For the rest of the process: `<directory>\<name>.log`, a first line with
// the program, its version and the Windows build, and from then on every line
// written to std::cerr that `keep` takes (empty: every one), and why the
// program ended when it crashed. The second and later calls do nothing. False
// when the folder cannot be made; the program then runs without a log.
bool start_debug_log(const std::filesystem::path& directory, std::wstring_view name,
                     std::function<bool(std::string_view)> keep = {}) noexcept;
// One line into that log (nothing before start_debug_log).
void debug_log(std::string_view text) noexcept;

// "10.0.26300": the real version, whatever the manifest says.
[[nodiscard]] std::string windows_version_text();

// Whole lines of a log file, at most `bytes`, that end at `end` (0 or past
// the file: at its end). `start` is where they begin: the next part's `end`.
// Nothing there (or unreadable): start 0 and no text.
struct LogPart {
    std::uint64_t start{};
    std::string text;
};
[[nodiscard]] LogPart read_log_part(const std::filesystem::path& file, std::uint64_t end, std::size_t bytes) noexcept;

}  // namespace rwn::platform::windows
