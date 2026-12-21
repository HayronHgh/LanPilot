// Our LZ4 block codec against the reference liblz4, when the build finds
// it (MSYS2 has it; CI does not): each decodes what the other wrote.
#include "lz4_block_tests.hpp"

#include <lz4.h>

#include <cstdio>
#include <vector>

namespace {

void check(const std::vector<std::byte>& input) {
    using namespace rwn::desktop;
    const auto ours = lz4_compress_block(input);
    std::vector<char> decoded(input.size() + 1);
    const auto produced = LZ4_decompress_safe(reinterpret_cast<const char*>(ours.data()), decoded.data(),
                                              static_cast<int>(ours.size()), static_cast<int>(decoded.size()));
    RWN_CHECK(produced == static_cast<int>(input.size()));
    RWN_CHECK(std::equal(input.begin(), input.end(), reinterpret_cast<const std::byte*>(decoded.data())));
    std::vector<char> theirs(static_cast<std::size_t>(LZ4_compressBound(static_cast<int>(input.size()))) + 1);
    const auto written = LZ4_compress_default(reinterpret_cast<const char*>(input.data()), theirs.data(),
                                              static_cast<int>(input.size()), static_cast<int>(theirs.size()));
    RWN_CHECK(written > 0);
    const std::span<const std::byte> block(reinterpret_cast<const std::byte*>(theirs.data()),
                                           static_cast<std::size_t>(written));
    RWN_CHECK(lz4_decompress_block(block, input.size()) == input);
}

}  // namespace

int main() {
    using namespace lz4_block_tests;
    check(bytes({7}));
    check(bytes({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}));
    check(std::vector<std::byte>(64U * 1024U));
    check(noise(16U * 1024U, 0x1234567U));
    check(text_block());
    check(noise(64U * 64U * 4U, 99U));
    std::puts("lz4_reference=PASS");
    return 0;
}
