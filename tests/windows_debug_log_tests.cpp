// The program's log: whole lines, bounded files, nothing passed on changed.
#include "rwn/platform/windows/debug_log.hpp"
#include "test_support.hpp"

#include <windows.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using rwn::test::require;
namespace windows = rwn::platform::windows;

struct TemporaryFolder {
    std::filesystem::path path = std::filesystem::temp_directory_path() /
                                 (L"lanpilot-log-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                                  std::to_wstring(GetTickCount64()));
    TemporaryFolder() { std::filesystem::create_directories(path); }
    ~TemporaryFolder() {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }
};

std::string read_all(const std::filesystem::path& file) {
    std::ifstream in(file, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

std::vector<std::string> lines_of(const std::filesystem::path& file) {
    std::istringstream in(read_all(file));
    std::vector<std::string> lines;
    for (std::string line; std::getline(in, line);) {
        require(!line.empty() && line.back() == '\r', "every line ends with CR LF");
        line.pop_back();
        lines.push_back(line);
    }
    return lines;
}

// "2026-12-23 21:04:05.678 [1234] text" -> "text".
std::string message_of(const std::string& line) {
    const auto end = line.find("] ");
    require(end != std::string::npos && line.size() > 24 && line[4] == '-' && line[10] == ' ' && line[13] == ':' &&
                line[19] == '.' && line[24] == '[',
            "a line starts with the local time and the process id");
    return line.substr(end + 2);
}

void a_line_is_whole_and_inert() {
    const TemporaryFolder folder;
    windows::DebugLog log(folder.path / L"one.log", {.file_bytes = 64 * 1024, .line_bytes = 40});
    log.line("connected");
    // A peer's text must not make a line of its own.
    log.line("name\r\n2026-12-23 00:00:00.000 [1] forged\ttab");
    log.line(std::string(100, 'x'));
    // Cut inside a three-byte character: that character goes whole.
    log.line(std::string(38, 'y') + "\xe4\xb8\xad\xe4\xb8\xad");
    log.line("\xe4\xb8\xad\xe6\x96\x87");
    const auto lines = lines_of(folder.path / L"one.log");
    require(lines.size() == 5, "one line per call");
    require(message_of(lines[0]) == "connected", "the text as given");
    require(message_of(lines[1]).starts_with("name  2026-12-23 00:00:00.000"), "line breaks become spaces");
    require(message_of(lines[2]) == std::string(40, 'x'), "a long line is cut");
    require(message_of(lines[3]) == std::string(38, 'y'), "never half a character");
    require(message_of(lines[4]) == "\xe4\xb8\xad\xe6\x96\x87", "a short UTF-8 line stays whole");
}

void the_files_stay_bounded() {
    const TemporaryFolder folder;
    const auto file = folder.path / L"small.log";
    // Two logs on one file: two processes of the same program.
    windows::DebugLog first(file, {.file_bytes = 4096, .line_bytes = 200});
    windows::DebugLog second(file, {.file_bytes = 4096, .line_bytes = 200});
    for (int i = 0; i < 400; ++i) {
        first.line("first " + std::to_string(i));
        second.line("second " + std::to_string(i));
    }
    std::size_t files{};
    for (const auto& entry : std::filesystem::directory_iterator(folder.path)) {
        ++files;
        require(entry.file_size() <= 4096 + 2 * 260, "no file grows past its limit and the lines under way");
    }
    require(files == 2, "the current file and the one before it");
    require(first.previous_file() == folder.path / L"small.old.log", "the previous file's name");
    // The newest lines are always there, in order, across the two files.
    auto lines = lines_of(first.previous_file());
    for (const auto& line : lines_of(file)) lines.push_back(line);
    int newest = -1;
    std::size_t kept{};
    for (const auto& line : lines) {
        const auto text = message_of(line);
        if (!text.starts_with("second ")) continue;
        const auto number = std::stoi(text.substr(7));
        require(newest < 0 || number == newest + 1, "no line is lost between the two files");
        newest = number;
        ++kept;
    }
    require(newest == 399 && kept > 20, "the newest lines are kept");
}

// The service writes a line now and then and keeps the file open in between,
// while its helper fills one file after another.
void a_silent_process_costs_no_lines() {
    const TemporaryFolder folder;
    const auto file = folder.path / L"idle.log";
    windows::DebugLog silent(file, {.file_bytes = 4096, .line_bytes = 200});
    windows::DebugLog busy(file, {.file_bytes = 4096, .line_bytes = 200});
    silent.line("started");
    for (int i = 0; i < 400; ++i) busy.line("line " + std::to_string(i));
    auto lines = lines_of(busy.previous_file());
    require(lines.size() > 20, "the file before this one is full");
    for (const auto& line : lines_of(file)) lines.push_back(line);
    int expected = 400 - static_cast<int>(lines.size());
    for (const auto& line : lines)
        require(message_of(line) == "line " + std::to_string(expected++), "the newest lines, none missing");
}

// A program that has the current file open and does not share its removal: the
// file cannot be moved then, and the one before it stays.
void a_reader_does_not_cost_the_file_before() {
    const TemporaryFolder folder;
    const auto file = folder.path / L"read.log";
    windows::DebugLog log(file, {.file_bytes = 4096, .line_bytes = 200});
    for (int i = 0; i < 1000 && !std::filesystem::exists(log.previous_file()); ++i) log.line("line " + std::to_string(i));
    const auto before = read_all(log.previous_file());
    require(before.size() > 4000, "the file before this one is full");
    const auto reader = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    require(reader != INVALID_HANDLE_VALUE, "the current file is open");
    for (int i = 0; i < 200; ++i) log.line("later " + std::to_string(i));
    const auto size = std::filesystem::file_size(file);
    const auto after = read_all(log.previous_file());
    CloseHandle(reader);
    require(after == before, "the file before this one stays");
    require(size <= 4096 + 260, "and this one does not grow without a bound");
}

void a_folder_that_cannot_be_written_is_no_error() {
    const TemporaryFolder folder;
    windows::DebugLog log(folder.path / L"missing" / L"no.log");
    log.line("dropped");
    require(!std::filesystem::exists(folder.path / L"missing"), "no folder is made by a line");
    // A folder where the file should be.
    std::filesystem::create_directories(folder.path / L"taken.log");
    windows::DebugLog taken(folder.path / L"taken.log");
    taken.line("dropped");
    require(std::filesystem::is_directory(folder.path / L"taken.log"), "the folder is left alone");
}

void the_tee_records_and_passes_on() {
    const TemporaryFolder folder;
    windows::DebugLog log(folder.path / L"tee.log");
    std::ostringstream kept;
    windows::LogTee tee(kept.rdbuf(), log, [](const std::string_view line) { return !line.starts_with("noise "); });
    std::ostream out(&tee);
    out << "state=" << 3 << " reason=" << "closed" << '\n' << "noise 1\n" << "half";
    require(kept.str() == "state=3 reason=closed\nnoise 1\nhalf", "everything is passed on unchanged");
    require(lines_of(folder.path / L"tee.log").size() == 1, "an unfinished line waits");
    out << " done\n\n";
    const auto lines = lines_of(folder.path / L"tee.log");
    require(lines.size() == 2 && message_of(lines[0]) == "state=3 reason=closed" && message_of(lines[1]) == "half done",
            "whole lines only, without the filtered and the empty ones");
}

void a_program_without_a_console_still_logs() {
    const TemporaryFolder folder;
    windows::DebugLog log(folder.path / L"none.log");
    windows::LogTee tee(nullptr, log);
    std::ostream out(&tee);
    out << "one\n" << 'c' << '\n';
    // A target that refuses everything (a GUI program's stderr).
    struct Refusing final : std::streambuf {
        int_type overflow(int_type) override { return traits_type::eof(); }
        std::streamsize xsputn(const char*, std::streamsize) override { return 0; }
        int sync() override { return -1; }
    } refusing;
    windows::LogTee second(&refusing, log);
    std::ostream refused(&second);
    refused << "two\n" << std::flush << "three\n";
    // Single characters too: the streams write numbers and separators so.
    refused << "four" << '\n' << "five\n";
    require(out.good() && refused.good(), "the stream keeps working");
    const auto lines = lines_of(folder.path / L"none.log");
    require(lines.size() == 6 && message_of(lines[3]) == "three" && message_of(lines[4]) == "four" &&
                message_of(lines[5]) == "five",
            "every line is recorded");
}

void threads_never_share_a_line() {
    const TemporaryFolder folder;
    windows::DebugLog log(folder.path / L"threads.log");
    std::ostringstream unused;
    windows::LogTee tee(nullptr, log);
    std::vector<std::jthread> threads;
    for (int t = 0; t < 4; ++t)
        threads.emplace_back([&tee, t] {
            std::ostream out(&tee);
            for (int i = 0; i < 200; ++i) out << "thread " << t << " line " << i << " end\n";
        });
    threads.clear();
    const auto lines = lines_of(folder.path / L"threads.log");
    require(lines.size() == 800, "every line of every thread");
    for (const auto& line : lines) {
        const auto text = message_of(line);
        require(text.starts_with("thread ") && text.ends_with(" end") && text.find("thread", 1) == std::string::npos,
                "no two lines run into each other");
    }
}

void the_parts_are_whole_lines() {
    const TemporaryFolder folder;
    const auto file = folder.path / L"parts.log";
    const auto none = windows::read_log_part(file, 0, 100);
    require(none.start == 0 && none.text.empty(), "no file, no text");
    { std::ofstream(file, std::ios::binary) << "first line\r\nsecond line\r\nthird line\r\n"; }
    const auto whole = windows::read_log_part(file, 0, 1000);
    require(whole.start == 0 && whole.text == "first line\r\nsecond line\r\nthird line\r\n", "a short file whole");
    const auto newest = windows::read_log_part(file, 0, 20);
    require(newest.text == "third line\r\n" && newest.start == 25, "never a cut line");
    // Part after part, from the newest to the oldest, gives the whole file.
    std::string text;
    std::uint64_t end = 0;
    for (int part = 0; part < 10; ++part) {
        const auto read = windows::read_log_part(file, end, 20);
        text = read.text + text;
        end = read.start;
        if (end == 0) break;
    }
    require(text == whole.text, "the parts fit together");
    // A line longer than a part is given up, not looped on.
    { std::ofstream(file, std::ios::binary) << std::string(100, 'x') << "\r\n"; }
    const auto stuck = windows::read_log_part(file, 0, 20);
    require(stuck.start == 0 && stuck.text.empty(), "a line longer than a part ends the reading");
}

void the_process_log_starts_once() {
    const TemporaryFolder folder;
    require(windows::start_debug_log(folder.path / L"logs", L"test",
                                     [](const std::string_view line) { return !line.starts_with("noise"); }),
            "the folder is made");
    const auto* tee = std::cerr.rdbuf();
    require(windows::start_debug_log(folder.path / L"other", L"test"), "a second start changes nothing");
    require(std::cerr.rdbuf() == tee && !std::filesystem::exists(folder.path / L"other"), "still the first log");
    std::cerr << "a line for both\nnoise for stderr alone\n";
    windows::debug_log("only the log");
    const auto lines = lines_of(folder.path / L"logs" / L"test.log");
    require(lines.size() == 3, "the first line, stderr and the direct line");
    require(message_of(lines[0]).starts_with("---- LanPilot ") &&
                message_of(lines[0]).ends_with(" test started, Windows " + windows::windows_version_text()),
            "the first line says which program, version and Windows");
    require(windows::windows_version_text().starts_with("10.0."), "the real Windows version");
    require(message_of(lines[1]) == "a line for both" && message_of(lines[2]) == "only the log", "in order");
}

// What a program that ends like this leaves in its log. It is this one,
// started again with `how` and the folder.
std::vector<std::string> crash_lines(const wchar_t* const how) {
    const TemporaryFolder folder;
    std::wstring program(MAX_PATH, L'\0');
    program.resize(GetModuleFileNameW(nullptr, program.data(), static_cast<DWORD>(program.size())));
    auto command = L"\"" + program + L"\" " + how + L" \"" + folder.path.wstring() + L"\"";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child{};
    require(CreateProcessW(program.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr,
                           &startup, &child) != 0,
            "the program starts again");
    const bool ended = WaitForSingleObject(child.hProcess, 30'000) == WAIT_OBJECT_0;
    if (!ended) TerminateProcess(child.hProcess, 99);
    DWORD code{};
    GetExitCodeProcess(child.hProcess, &code);
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    require(ended && code != 0 && code != 77, "it ends with its error");
    std::vector<std::string> crashes;
    for (const auto& line : lines_of(folder.path / L"crash.log"))
        if (message_of(line).starts_with("CRASH ")) crashes.push_back(message_of(line));
    return crashes;
}

void a_crash_is_in_the_log() {
    const auto first = crash_lines(L"throw");
    require(first.size() == 1 && first[0] == "CRASH unhandled error: fixture", "an error that leaves main");
    // Microsoft's runtime keeps std::set_terminate for one thread only.
    const auto thread = crash_lines(L"throw-in-thread");
    require(thread.size() == 1 && thread[0].starts_with("CRASH unhandled error"), "an error that leaves a thread");
    for (const auto* const how : {L"abort", L"abort-in-thread"}) {
        const auto aborted = crash_lines(how);
        require(aborted.size() == 1 && aborted[0].starts_with("CRASH unhandled error"), "a program that gives up");
    }
    const auto access = crash_lines(L"access");
    require(access.size() == 1 && access[0].starts_with("CRASH code=0xc0000005 at "), "a wrong address");
}

// The other side of crash_lines.
int crash(const std::wstring_view how, const std::filesystem::path& folder) {
    // No dialog and no report: this is meant.
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
#ifdef _MSC_VER
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    if (!windows::start_debug_log(folder, L"crash")) return 77;
    if (how == L"throw") throw std::runtime_error("fixture");
    if (how == L"throw-in-thread") std::thread([] { throw std::runtime_error("fixture"); }).join();
    if (how == L"abort") std::abort();
    if (how == L"abort-in-thread") std::thread([] { std::abort(); }).join();
    if (how == L"access") RaiseException(static_cast<DWORD>(EXCEPTION_ACCESS_VIOLATION), 0, 0, nullptr);
    return 77;
}

}  // namespace

int wmain(const int count, wchar_t** const values) {
    if (count == 3) return crash(values[1], values[2]);
    try {
        a_line_is_whole_and_inert();
        the_files_stay_bounded();
        a_silent_process_costs_no_lines();
        a_reader_does_not_cost_the_file_before();
        a_folder_that_cannot_be_written_is_no_error();
        the_tee_records_and_passes_on();
        a_program_without_a_console_still_logs();
        threads_never_share_a_line();
        the_parts_are_whole_lines();
        the_process_log_starts_once();
        a_crash_is_in_the_log();
        std::cout << "windows_debug_log=PASS\n";
        return 0;
    } catch (const std::exception& error) {
        std::cout << "windows_debug_log=FAIL " << error.what() << '\n';
        return 1;
    }
}
