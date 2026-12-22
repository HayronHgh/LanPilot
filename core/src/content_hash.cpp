#include "rwn/core/content_hash.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <fstream>
#include <limits>
#include <cstring>
#include <stdexcept>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#endif

namespace rwn::core {
namespace {

constexpr std::array<std::uint32_t, 64> round_constants{
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

#if defined(__x86_64__) || defined(_M_X64)
#define RWN_SHA256_X86 1

[[nodiscard]] bool cpu_has_sha() noexcept {
    static const bool present = [] {
#if defined(_MSC_VER) && !defined(__clang__)
        int leaf[4]{};
        __cpuid(leaf, 0);
        if (leaf[0] < 7) return false;
        __cpuid(leaf, 1);
        const auto features = static_cast<unsigned>(leaf[2]);
        __cpuidex(leaf, 7, 0);
        const auto extended = static_cast<unsigned>(leaf[1]);
#else
        unsigned a{}, extended{}, features{}, d{}, unused{};
        if (__get_cpuid_max(0, nullptr) < 7U) return false;
        __cpuid(1, a, unused, features, d);
        __cpuid_count(7, 0, a, extended, unused, d);
#endif
        // SSSE3, SSE4.1, SHA.
        return (features >> 9U & 1U) != 0U && (features >> 19U & 1U) != 0U && (extended >> 29U & 1U) != 0U;
    }();
    return present;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("sha,ssse3,sse4.1")))
#endif
void transform_sha(std::array<std::uint32_t, 8>& state, const std::uint8_t* data, std::size_t count) noexcept {
    const auto swap = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
    // The instructions want the state as ABEF and CDGH.
    auto low = _mm_shuffle_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(state.data())), 0xB1);
    auto high = _mm_shuffle_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(state.data() + 4)), 0x1B);
    auto abef = _mm_alignr_epi8(low, high, 8);
    auto cdgh = _mm_blend_epi16(high, low, 0xF0);
    for (; count != 0; --count, data += 64) {
        const auto abef_before = abef;
        const auto cdgh_before = cdgh;
        __m128i words[4];
        for (int i = 0; i < 4; ++i)
            words[i] = _mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i*>(data + i * 16)), swap);
        for (std::size_t round = 0; round < 64U; round += 4U) {
            auto& current = words[round / 4U % 4U];
            if (round >= 16U) {
                // current is w[t-16..t-13]; the next three follow it.
                const auto& after = words[(round / 4U + 1U) % 4U];
                const auto& third = words[(round / 4U + 2U) % 4U];
                const auto& last = words[(round / 4U + 3U) % 4U];
                current = _mm_sha256msg2_epu32(
                    _mm_add_epi32(_mm_sha256msg1_epu32(current, after), _mm_alignr_epi8(last, third, 4)), last);
            }
            const auto keyed = _mm_add_epi32(
                current, _mm_loadu_si128(reinterpret_cast<const __m128i*>(round_constants.data() + round)));
            cdgh = _mm_sha256rnds2_epu32(cdgh, abef, keyed);
            abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32(keyed, 0x0E));
        }
        abef = _mm_add_epi32(abef, abef_before);
        cdgh = _mm_add_epi32(cdgh, cdgh_before);
    }
    low = _mm_shuffle_epi32(abef, 0x1B);
    high = _mm_shuffle_epi32(cdgh, 0xB1);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(state.data()), _mm_blend_epi16(low, high, 0xF0));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(state.data() + 4), _mm_alignr_epi8(high, low, 8));
}
#endif

void transform_portable(std::array<std::uint32_t, 8>& state, const std::uint8_t* const block) {
    std::array<std::uint32_t, 64> schedule{};
    for (std::size_t index = 0; index < 16; ++index) {
        schedule[index] =
            (static_cast<std::uint32_t>(block[index * 4]) << 24U) |
            (static_cast<std::uint32_t>(block[index * 4 + 1]) << 16U) |
            (static_cast<std::uint32_t>(block[index * 4 + 2]) << 8U) |
            static_cast<std::uint32_t>(block[index * 4 + 3]);
    }
    for (std::size_t index = 16; index < schedule.size(); ++index) {
        const auto s0 = std::rotr(schedule[index - 15], 7) ^
                        std::rotr(schedule[index - 15], 18) ^
                        (schedule[index - 15] >> 3U);
        const auto s1 = std::rotr(schedule[index - 2], 17) ^
                        std::rotr(schedule[index - 2], 19) ^
                        (schedule[index - 2] >> 10U);
        schedule[index] = schedule[index - 16] + s0 +
                          schedule[index - 7] + s1;
    }

    auto a = state[0];
    auto b = state[1];
    auto c = state[2];
    auto d = state[3];
    auto e = state[4];
    auto f = state[5];
    auto g = state[6];
    auto h = state[7];
    for (std::size_t index = 0; index < schedule.size(); ++index) {
        const auto sum1 =
            std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
        const auto choice = (e & f) ^ (~e & g);
        const auto temporary1 = h + sum1 + choice +
                                round_constants[index] + schedule[index];
        const auto sum0 =
            std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
        const auto majority = (a & b) ^ (a & c) ^ (b & c);
        const auto temporary2 = sum0 + majority;
        h = g;
        g = f;
        f = e;
        e = d + temporary1;
        d = c;
        c = b;
        b = a;
        a = temporary1 + temporary2;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

std::string to_hex(const Sha256Digest& digest) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(digest.size() * 2);
    for (const auto value : digest) {
        const auto byte = std::to_integer<unsigned int>(value);
        result.push_back(digits[(byte >> 4U) & 0x0fU]);
        result.push_back(digits[byte & 0x0fU]);
    }
    return result;
}

}  // namespace

void Sha256Accumulator::update(const std::span<const std::byte> input) {
    if (finished_) {
        throw std::logic_error("SHA-256 accumulator is already finished");
    }
    if (input.size() > std::numeric_limits<std::uint64_t>::max() -
            bytes_received()) {
        throw std::overflow_error("SHA-256 input length overflow");
    }
    if (input.empty()) return;
    const auto* data = reinterpret_cast<const std::uint8_t*>(input.data());
    auto left = input.size();
    if (buffer_size_ != 0) {
        const auto size = std::min(left, buffer_.size() - buffer_size_);
        std::memcpy(buffer_.data() + buffer_size_, data, size);
        buffer_size_ += size;
        data += size;
        left -= size;
        if (buffer_size_ != buffer_.size()) return;
        transform(buffer_.data(), 1);
        total_bytes_ += buffer_.size();
        buffer_size_ = 0;
    }
    if (const auto blocks = left / buffer_.size(); blocks != 0) {
        transform(data, blocks);
        total_bytes_ += blocks * buffer_.size();
        data += blocks * buffer_.size();
        left -= blocks * buffer_.size();
    }
    if (left != 0) std::memcpy(buffer_.data(), data, left);
    buffer_size_ = left;
}

Sha256Digest Sha256Accumulator::finish() {
    if (finished_) {
        throw std::logic_error("SHA-256 accumulator is already finished");
    }
    finished_ = true;
    const auto message_bytes = bytes_received();
    buffer_[buffer_size_++] = 0x80U;
    if (buffer_size_ > 56) {
        std::fill(buffer_.begin() + static_cast<std::ptrdiff_t>(buffer_size_),
                  buffer_.end(), 0U);
        transform(buffer_.data(), 1);
        buffer_size_ = 0;
    }
    std::fill(buffer_.begin() + static_cast<std::ptrdiff_t>(buffer_size_),
              buffer_.begin() + 56, 0U);
    const auto bit_length = message_bytes * 8U;
    for (std::size_t index = 0; index < 8; ++index) {
        buffer_[63 - index] =
            static_cast<std::uint8_t>(bit_length >> (index * 8U));
    }
    transform(buffer_.data(), 1);

    Sha256Digest digest{};
    for (std::size_t word = 0; word < state_.size(); ++word) {
        for (std::size_t byte = 0; byte < 4; ++byte) {
            digest[word * 4 + byte] = static_cast<std::byte>(
                state_[word] >> ((3U - byte) * 8U));
        }
    }
    return digest;
}

std::uint64_t Sha256Accumulator::bytes_received() const noexcept {
    return total_bytes_ + buffer_size_;
}

void Sha256Accumulator::transform(const std::uint8_t* const blocks, const std::size_t count) {
#if defined(RWN_SHA256_X86)
    if (!portable_ && cpu_has_sha()) {
        transform_sha(state_, blocks, count);
        return;
    }
#endif
    for (std::size_t block = 0; block < count; ++block) transform_portable(state_, blocks + block * 64U);
}

Sha256Digest sha256(const std::span<const std::byte> bytes) {
    Sha256Accumulator state;
    state.update(bytes);
    return state.finish();
}

Sha256Digest sha256_portable(const std::span<const std::byte> bytes) {
    Sha256Accumulator state;
    state.portable_ = true;
    state.update(bytes);
    return state.finish();
}

std::string sha256_hex(const std::span<const std::byte> bytes) {
    return to_hex(sha256(bytes));
}

std::string sha256_hex(const std::string_view text) {
    return sha256_hex(std::as_bytes(std::span{text.data(), text.size()}));
}

std::string sha256_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("content file could not be opened");
    }
    Sha256Accumulator state;
    std::array<char, 64U * 1024U> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const auto count = input.gcount();
        if (count > 0) {
            state.update(std::as_bytes(std::span{
                buffer.data(), static_cast<std::size_t>(count)}));
        }
    }
    if (!input.eof()) {
        throw std::runtime_error("content file could not be read");
    }
    return to_hex(state.finish());
}

bool is_sha256_hex(const std::string_view value) {
    return value.size() == 64 && std::ranges::all_of(value, [](const unsigned char character) {
        return (character >= '0' && character <= '9') ||
               (character >= 'a' && character <= 'f');
    });
}

}  // namespace rwn::core
