#include "rwn/desktop/byte_packer.hpp"

#include "rwn/desktop/lz4_block.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <stdexcept>

// Packed bytes: a method byte, then
//   0  the raw bytes as they are;
//   1  four streams: LZ4 tokens (with their length bytes), literals, offset
//      low bytes, offset high bytes.
// A stream: varint(count * 4 + kind), then
//   kind 0  the bytes;
//   kind 1  one byte, repeated;
//   kind 2  a code table (symbols used - 1; the symbols, or for more than 32
//           a 256-bit map; one 4-bit code length each, low half first), the
//           varint size of the bits, and the bits (low bit first).
// Codes are canonical: shorter first, then by symbol.

namespace rwn::desktop {
namespace {

constexpr std::size_t minimum_match = 4;
constexpr unsigned code_limit = 12;
constexpr std::size_t code_space = std::size_t{1} << code_limit;
constexpr std::size_t listed_symbols = 32;

enum class StreamKind : std::uint8_t { stored = 0, repeated = 1, coded = 2 };

[[noreturn]] void invalid() { throw std::invalid_argument("invalid packed bytes"); }

using Bytes = std::vector<std::byte>;
using Lengths = std::array<std::uint8_t, 256>;

void put_varint(Bytes& out, std::size_t value) {
    while (value >= 128U) {
        out.push_back(static_cast<std::byte>((value & 127U) | 128U));
        value >>= 7U;
    }
    out.push_back(static_cast<std::byte>(value));
}

// Code lengths of at most code_limit bits that fill the code space exactly.
// At least two symbols are used.
[[nodiscard]] Lengths code_lengths(const std::array<std::uint32_t, 256>& counts) {
    struct Node {
        std::uint64_t weight;
        std::uint16_t left, right;
    };
    std::array<std::uint16_t, 256> order{};
    std::size_t used = 0;
    for (std::uint16_t symbol = 0; symbol < 256U; ++symbol)
        if (counts[symbol] != 0) order[used++] = symbol;
    std::sort(order.begin(), order.begin() + static_cast<std::ptrdiff_t>(used), [&](const auto a, const auto b) {
        return counts[a] != counts[b] ? counts[a] < counts[b] : a < b;
    });
    // Two queues: the leaves by weight, then the joined nodes as they come.
    std::array<Node, 512> nodes{};
    for (std::size_t i = 0; i < used; ++i) nodes[i] = {counts[order[i]], 0, 0};
    std::size_t leaf = 0, joined = used, end = used;
    const auto take = [&] {
        return static_cast<std::uint16_t>(
            leaf < used && (joined == end || nodes[leaf].weight <= nodes[joined].weight) ? leaf++ : joined++);
    };
    for (std::size_t i = 1; i < used; ++i) {
        const auto a = take();
        const auto b = take();
        nodes[end++] = {nodes[a].weight + nodes[b].weight, a, b};
    }
    std::array<std::uint8_t, 512> depth{};
    for (auto node = end; node-- > used;)
        depth[nodes[node].left] = depth[nodes[node].right] = static_cast<std::uint8_t>(depth[node] + 1U);
    // Too long codes are cut; the space they take comes from the rarest
    // shorter ones, and what is then left over goes to the longest that fit.
    std::size_t taken = 0;
    for (std::size_t i = 0; i < used; ++i) {
        depth[i] = static_cast<std::uint8_t>(std::min<unsigned>(depth[i], code_limit));
        taken += code_space >> depth[i];
    }
    for (std::size_t i = 0; taken > code_space;) {
        if (depth[i] < code_limit) {
            ++depth[i];
            taken -= code_space >> depth[i];
        } else {
            ++i;
        }
    }
    for (std::size_t i = used; taken < code_space;) {
        --i;
        while (depth[i] > 1U && (code_space >> depth[i]) <= code_space - taken) {
            taken += code_space >> depth[i];
            --depth[i];
        }
        if (i == 0) i = used;
    }
    Lengths lengths{};
    for (std::size_t i = 0; i < used; ++i) lengths[order[i]] = depth[i];
    return lengths;
}

// Every symbol's code, its bits reversed (the low bit is sent first).
[[nodiscard]] std::array<std::uint16_t, 256> canonical_codes(const Lengths& lengths) {
    std::array<std::uint16_t, 256> codes{};
    std::uint32_t code = 0;
    for (unsigned length = 1; length <= code_limit; ++length) {
        for (std::size_t symbol = 0; symbol < 256U; ++symbol) {
            if (lengths[symbol] != length) continue;
            std::uint32_t reversed = 0;
            for (unsigned bit = 0; bit < length; ++bit) reversed |= ((code >> bit) & 1U) << (length - 1U - bit);
            codes[symbol] = static_cast<std::uint16_t>(reversed);
            ++code;
        }
        code <<= 1U;
    }
    return codes;
}

void put_stream(Bytes& out, const Bytes& stream) {
    const auto header = [&](const StreamKind kind) {
        put_varint(out, stream.size() * 4U + static_cast<std::size_t>(kind));
    };
    std::array<std::uint32_t, 256> counts{};
    for (const auto byte : stream) ++counts[static_cast<std::size_t>(byte)];
    const auto used = static_cast<std::size_t>(std::ranges::count_if(counts, [](const auto n) { return n != 0; }));
    if (used == 1U && stream.size() > 1U) {
        header(StreamKind::repeated);
        out.push_back(stream.front());
        return;
    }
    if (used >= 2U) {
        const auto lengths = code_lengths(counts);
        std::uint64_t bits = 0;
        for (std::size_t symbol = 0; symbol < 256U; ++symbol)
            bits += static_cast<std::uint64_t>(counts[symbol]) * lengths[symbol];
        const auto coded = static_cast<std::size_t>((bits + 7U) / 8U);
        const auto table = 1U + (used <= listed_symbols ? used : 32U) + (used + 1U) / 2U;
        if (coded + table + 3U < stream.size()) {
            header(StreamKind::coded);
            out.push_back(static_cast<std::byte>(used - 1U));
            if (used <= listed_symbols) {
                for (std::size_t symbol = 0; symbol < 256U; ++symbol)
                    if (counts[symbol] != 0) out.push_back(static_cast<std::byte>(symbol));
            } else {
                for (std::size_t group = 0; group < 32U; ++group) {
                    unsigned map = 0;
                    for (unsigned bit = 0; bit < 8U; ++bit) map |= (counts[group * 8U + bit] != 0 ? 1U : 0U) << bit;
                    out.push_back(static_cast<std::byte>(map));
                }
            }
            bool low = true;
            for (std::size_t symbol = 0; symbol < 256U; ++symbol) {
                if (counts[symbol] == 0) continue;
                if (low) out.push_back(static_cast<std::byte>(lengths[symbol]));
                else out.back() |= static_cast<std::byte>(lengths[symbol] << 4U);
                low = !low;
            }
            put_varint(out, coded);
            const auto codes = canonical_codes(lengths);
            const auto first = out.size();
            out.resize(first + coded);
            auto* to = out.data() + first;
            std::uint64_t pending = 0;
            unsigned held = 0;
            for (const auto byte : stream) {
                const auto symbol = static_cast<std::size_t>(byte);
                pending |= static_cast<std::uint64_t>(codes[symbol]) << held;
                held += lengths[symbol];
                while (held >= 8U) {
                    *to++ = static_cast<std::byte>(pending);
                    pending >>= 8U;
                    held -= 8U;
                }
            }
            if (held != 0) *to = static_cast<std::byte>(pending);
            return;
        }
    }
    header(StreamKind::stored);
    out.insert(out.end(), stream.begin(), stream.end());
}

struct Input {
    std::span<const std::byte> bytes;

    [[nodiscard]] unsigned byte() {
        if (bytes.empty()) invalid();
        const auto value = static_cast<unsigned>(bytes.front());
        bytes = bytes.subspan(1);
        return value;
    }
    [[nodiscard]] std::span<const std::byte> take(const std::size_t size) {
        if (size > bytes.size()) invalid();
        const auto taken = bytes.first(size);
        bytes = bytes.subspan(size);
        return taken;
    }
    [[nodiscard]] std::size_t varint() {
        std::size_t value = 0;
        for (unsigned shift = 0; shift < 28U; shift += 7U) {
            const auto part = byte();
            value |= static_cast<std::size_t>(part & 127U) << shift;
            if ((part & 128U) == 0) return value;
        }
        invalid();
    }
};

[[nodiscard]] Bytes decode_coded(Input& in, const std::size_t count) {
    const auto used = static_cast<std::size_t>(in.byte()) + 1U;
    if (used < 2U) invalid();
    std::array<std::uint8_t, 256> symbols{};
    if (used <= listed_symbols) {
        for (std::size_t i = 0; i < used; ++i) {
            symbols[i] = static_cast<std::uint8_t>(in.byte());
            if (i != 0 && symbols[i] <= symbols[i - 1U]) invalid();
        }
    } else {
        std::size_t found = 0;
        for (std::size_t group = 0; group < 32U; ++group) {
            const auto map = in.byte();
            for (unsigned bit = 0; bit < 8U; ++bit)
                if ((map >> bit & 1U) != 0) symbols[found++] = static_cast<std::uint8_t>(group * 8U + bit);
        }
        if (found != used) invalid();
    }
    Lengths lengths{};
    std::size_t taken = 0;
    for (std::size_t i = 0; i < used; i += 2U) {
        const auto pair = in.byte();
        for (std::size_t half = 0; half < 2U; ++half) {
            const auto length = pair >> (half * 4U) & 15U;
            if (i + half >= used) {
                if (length != 0) invalid();
                continue;
            }
            if (length == 0 || length > code_limit) invalid();
            lengths[symbols[i + half]] = static_cast<std::uint8_t>(length);
            taken += code_space >> length;
        }
    }
    if (taken != code_space) invalid();
    // Every 12-bit window: the symbol its first code is, and its length.
    std::array<std::uint16_t, code_space> table;
    const auto codes = canonical_codes(lengths);
    for (std::size_t i = 0; i < used; ++i) {
        const auto length = lengths[symbols[i]];
        const auto entry = static_cast<std::uint16_t>(symbols[i] | static_cast<unsigned>(length) << 8U);
        for (std::size_t window = codes[symbols[i]]; window < code_space; window += std::size_t{1} << length)
            table[window] = entry;
    }
    const auto bits = in.take(in.varint());
    Bytes out(count);
    std::uint64_t window = 0;
    unsigned held = 0;
    std::size_t at = 0;
    for (auto& byte : out) {
        if (held < code_limit) {
            while (held <= 56U && at < bits.size()) {
                window |= static_cast<std::uint64_t>(bits[at++]) << held;
                held += 8U;
            }
        }
        const auto entry = table[window & (code_space - 1U)];
        const auto length = static_cast<unsigned>(entry >> 8U);
        if (length > held) invalid();
        byte = static_cast<std::byte>(entry & 255U);
        window >>= length;
        held -= length;
    }
    // Only the padding of the last byte is left.
    if (at != bits.size() || held >= 8U || window != 0) invalid();
    return out;
}

[[nodiscard]] Bytes get_stream(Input& in, const std::size_t maximum) {
    const auto header = in.varint();
    const auto count = header / 4U;
    if (count > maximum) invalid();
    switch (static_cast<StreamKind>(header & 3U)) {
        case StreamKind::stored: {
            const auto bytes = in.take(count);
            return {bytes.begin(), bytes.end()};
        }
        case StreamKind::repeated:
            return Bytes(count, static_cast<std::byte>(in.byte()));
        case StreamKind::coded:
            return decode_coded(in, count);
    }
    invalid();
}

}  // namespace

std::vector<std::byte> pack_bytes(const std::span<const std::byte> raw) {
    Bytes out;
    if (raw.size() > 16U) {
        const auto block = lz4_compress_block(raw);
        Bytes tokens, literals, low, high;
        literals.reserve(block.size());
        std::size_t at = 0;
        const auto lengths = [&](std::size_t length) {
            if (length != 15U) return length;
            for (;;) {
                const auto extra = block[at++];
                tokens.push_back(extra);
                length += static_cast<std::size_t>(extra);
                if (extra != std::byte{255}) return length;
            }
        };
        for (;;) {
            const auto token = block[at++];
            tokens.push_back(token);
            const auto run = lengths(static_cast<std::size_t>(token) >> 4U);
            const auto from = block.begin() + static_cast<std::ptrdiff_t>(at);
            literals.insert(literals.end(), from, from + static_cast<std::ptrdiff_t>(run));
            at += run;
            if (at == block.size()) break;
            low.push_back(block[at++]);
            high.push_back(block[at++]);
            static_cast<void>(lengths(static_cast<std::size_t>(token) & 15U));
        }
        out.reserve(block.size());
        out.push_back(std::byte{1});
        for (const auto* stream : {&tokens, &literals, &low, &high}) put_stream(out, *stream);
        if (out.size() <= raw.size()) return out;
        out.clear();
    }
    out.reserve(raw.size() + 1U);
    out.push_back(std::byte{0});
    out.insert(out.end(), raw.begin(), raw.end());
    return out;
}

std::vector<std::byte> unpack_bytes(const std::span<const std::byte> packed, const std::size_t raw_size) {
    if (raw_size > packed_bytes_maximum_raw) invalid();
    Input in{packed};
    const auto method = in.byte();
    if (method == 0U) {
        if (in.bytes.size() != raw_size) invalid();
        return {in.bytes.begin(), in.bytes.end()};
    }
    if (method != 1U) invalid();
    const auto tokens = get_stream(in, raw_size + raw_size / 255U + 16U);
    const auto literals = get_stream(in, raw_size);
    const auto low = get_stream(in, raw_size / minimum_match);
    const auto high = get_stream(in, raw_size / minimum_match);
    if (!in.bytes.empty() || low.size() != high.size()) invalid();
    Bytes out(raw_size);
    std::size_t token_at = 0, literal_at = 0, produced = 0;
    const auto length_of = [&](std::size_t length) {
        if (length != 15U) return length;
        for (;;) {
            if (token_at == tokens.size()) invalid();
            const auto extra = static_cast<std::size_t>(tokens[token_at++]);
            length += extra;
            if (length > raw_size) invalid();
            if (extra != 255U) return length;
        }
    };
    for (std::size_t match = 0;; ++match) {
        if (token_at == tokens.size()) invalid();
        const auto token = static_cast<std::size_t>(tokens[token_at++]);
        const auto run = length_of(token >> 4U);
        if (run > literals.size() - literal_at || run > raw_size - produced) invalid();
        if (run != 0) std::memcpy(out.data() + produced, literals.data() + literal_at, run);
        literal_at += run;
        produced += run;
        if (match == low.size()) break;
        const auto offset = static_cast<std::size_t>(low[match]) | static_cast<std::size_t>(high[match]) << 8U;
        const auto length = length_of(token & 15U) + minimum_match;
        if (offset == 0 || offset > produced || length > raw_size - produced) invalid();
        auto* const to = out.data() + produced;
        const auto* const from = to - offset;
        if (offset >= length) {
            std::memcpy(to, from, length);
        } else {
            for (std::size_t i = 0; i < length; ++i) to[i] = from[i];
        }
        produced += length;
    }
    if (produced != raw_size || token_at != tokens.size() || literal_at != literals.size()) invalid();
    return out;
}

}  // namespace rwn::desktop
