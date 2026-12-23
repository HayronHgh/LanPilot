#include "rwn/host/json_file.hpp"

#include "atomic_file.hpp"

#include <atomic>
#include <chrono>
#include <fstream>
#include <ios>
#include <random>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>

namespace rwn::host::json_file {
namespace {

// Unique staging name next to the destination; CREATE_NEW/O_EXCL in the
// backend refuses an existing name, so a collision fails instead of
// writing through someone else's file.
[[nodiscard]] std::filesystem::path staging_path(const std::filesystem::path& destination) {
    static std::atomic<std::uint64_t> sequence{};
    std::random_device entropy;
    const auto value = (static_cast<std::uint64_t>(entropy()) << 32U) ^ entropy() ^
                       (sequence.fetch_add(1, std::memory_order_relaxed) * 0x9e3779b97f4a7c15ULL);
    constexpr char digits[] = "0123456789abcdef";
    std::string suffix = ".";
    for (unsigned shift = 64; shift != 0;) {
        shift -= 4U;
        suffix.push_back(digits[(value >> shift) & 0x0fU]);
    }
    suffix += ".tmp";
    auto staging = destination;
    staging += suffix;
    return staging;
}

}  // namespace

std::optional<std::string> read_bounded(const std::filesystem::path& path, const std::size_t maximum,
                                        const std::string_view subject) {
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    if (status.type() == std::filesystem::file_type::not_found) return std::nullopt;
    if (error) reject(subject, "status unavailable");
    if (status.type() != std::filesystem::file_type::regular) reject(subject, "not a regular file");
    const auto size = std::filesystem::file_size(path, error);
    if (error) reject(subject, "size unavailable");
    if (size > maximum) reject(subject, "larger than 64 KiB");
    std::ifstream input(path, std::ios::binary);
#if defined(_WIN32)
    // Nobody else can open a file while it is being replaced, or while a
    // scanner or a backup has it to itself: moments.
    for (unsigned attempt = 0; !input.is_open() && attempt < 100; ++attempt) {
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
        input.clear();
        input.open(path, std::ios::binary);
    }
#endif
    if (!input.is_open()) reject(subject, "cannot be opened");
    std::string text(maximum + 1U, '\0');
    input.read(text.data(), static_cast<std::streamsize>(text.size()));
    if (input.bad()) reject(subject, "cannot be read");
    const auto count = static_cast<std::size_t>(input.gcount());
    if (count > maximum) reject(subject, "larger than 64 KiB");
    text.resize(count);
    return text;
}

void replace(const std::filesystem::path& path, const std::string_view bytes) {
    detail::replace_file_atomically(staging_path(path), path, bytes);
}

void replace(const std::filesystem::path& path, const std::string_view bytes, const std::string_view subject) {
    try {
        replace(path, bytes);
    } catch (const std::runtime_error&) {
        // The backend's messages name the trusted devices file.
        throw std::runtime_error(std::string(subject) + " could not be saved");
    }
}

}  // namespace rwn::host::json_file
