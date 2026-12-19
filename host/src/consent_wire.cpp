#include "rwn/host/consent_wire.hpp"

#include "rwn/host/trust_registry.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace rwn::host {
namespace {

constexpr std::array<std::byte, 4> consent_magic{std::byte{'L'}, std::byte{'P'}, std::byte{'C'},
                                                 std::byte{'1'}};
constexpr std::size_t maximum_consent_payload_bytes =
    maximum_consent_frame_bytes - consent_frame_header_bytes;
constexpr std::uint8_t request_wants_input = 0x01U;
constexpr std::uint8_t request_pairing = 0x02U;
constexpr std::uint8_t reply_accept = 0x01U;
constexpr std::uint8_t reply_always_accept = 0x02U;
constexpr std::uint8_t notice_started = 0x01U;

[[noreturn]] void malformed(const char* reason) {
    // Fixed text only; frame contents are never echoed.
    throw std::invalid_argument(std::string("consent message rejected: ") + reason);
}

void require_name(const std::string_view name) {
    if (!valid_device_name(name)) malformed("device name");
}

void validate(const ConsentRequest& request) {
    if (request.id == 0) malformed("request id 0");
    require_name(request.device_name);
    if (request.pairing ? !valid_pairing_comparison(request.comparison) : !request.comparison.empty())
        malformed("comparison");
}

void validate(const ConsentReply& reply) {
    if (reply.always_accept && !reply.accept) malformed("always accept without accept");
    if (reply.id == 0 && reply.accept) malformed("disconnect reply accepts");
}

void validate(const SessionNotice& notice) { require_name(notice.device_name); }

class Writer {
public:
    explicit Writer(const ConsentMessageKind kind) {
        frame_.assign(consent_magic.begin(), consent_magic.end());
        frame_.push_back(static_cast<std::byte>(kind));
        frame_.resize(consent_frame_header_bytes);
    }
    void u8(const std::uint8_t value) { frame_.push_back(static_cast<std::byte>(value)); }
    void u64(const std::uint64_t value) {
        for (const unsigned shift : {56U, 48U, 40U, 32U, 24U, 16U, 8U, 0U})
            frame_.push_back(static_cast<std::byte>((value >> shift) & 0xffU));
    }
    // A text field: u8 length, then the bytes. Validated by the caller.
    void text(const std::string_view value) {
        u8(static_cast<std::uint8_t>(value.size()));
        for (const auto character : value) frame_.push_back(static_cast<std::byte>(character));
    }
    [[nodiscard]] std::vector<std::byte> finish() {
        const auto payload = frame_.size() - consent_frame_header_bytes;
        if (payload > maximum_consent_payload_bytes) malformed("frame too large");
        frame_[5] = static_cast<std::byte>((payload >> 8U) & 0xffU);
        frame_[6] = static_cast<std::byte>(payload & 0xffU);
        return std::move(frame_);
    }

private:
    std::vector<std::byte> frame_;
};

// Checks the header against the whole frame and yields the payload.
class Reader {
public:
    explicit Reader(const std::span<const std::byte> frame) {
        // The cap is checked first, before anything else is read.
        if (frame.size() > maximum_consent_frame_bytes) malformed("frame too large");
        if (frame.size() < consent_frame_header_bytes) malformed("truncated header");
        if (!std::ranges::equal(frame.first(consent_magic.size()), consent_magic)) malformed("magic");
        const auto kind = std::to_integer<std::uint8_t>(frame[4]);
        if (kind < static_cast<std::uint8_t>(ConsentMessageKind::request) ||
            kind > static_cast<std::uint8_t>(ConsentMessageKind::session_notice))
            malformed("unknown kind");
        kind_ = static_cast<ConsentMessageKind>(kind);
        const auto length = (std::to_integer<std::size_t>(frame[5]) << 8U) | std::to_integer<std::size_t>(frame[6]);
        if (length != frame.size() - consent_frame_header_bytes) malformed("length field");
        payload_ = frame.subspan(consent_frame_header_bytes);
    }
    [[nodiscard]] ConsentMessageKind kind() const noexcept { return kind_; }
    void expect(const ConsentMessageKind kind) const {
        if (kind_ != kind) malformed("unexpected kind");
    }
    [[nodiscard]] std::uint8_t u8() {
        require(1);
        return std::to_integer<std::uint8_t>(payload_[offset_++]);
    }
    [[nodiscard]] std::uint64_t u64() {
        require(8);
        std::uint64_t value{};
        for (int i = 0; i < 8; ++i) value = (value << 8U) | std::to_integer<std::uint64_t>(payload_[offset_++]);
        return value;
    }
    // u8 length, then that many bytes, at most `maximum`.
    [[nodiscard]] std::string text(const std::size_t maximum) {
        const auto length = u8();
        if (length > maximum) malformed("text too long");
        require(length);
        std::string value(length, '\0');
        for (auto& character : value) character = static_cast<char>(std::to_integer<unsigned char>(payload_[offset_++]));
        return value;
    }
    void finish() const {
        if (offset_ != payload_.size()) malformed("trailing data");
    }

private:
    void require(const std::size_t count) const {
        if (payload_.size() - offset_ < count) malformed("truncated payload");
    }

    ConsentMessageKind kind_{};
    std::span<const std::byte> payload_;
    std::size_t offset_{};
};

ConsentRequest read_request(Reader& reader) {
    ConsentRequest request;
    request.id = reader.u64();
    const auto flags = reader.u8();
    if ((flags & ~(request_wants_input | request_pairing)) != 0) malformed("request flags");
    request.wants_input = (flags & request_wants_input) != 0;
    request.pairing = (flags & request_pairing) != 0;
    request.device_name = reader.text(maximum_device_name_bytes);
    request.comparison = reader.text(pairing_comparison_text_bytes);
    reader.finish();
    validate(request);
    return request;
}

ConsentReply read_reply(Reader& reader) {
    ConsentReply reply;
    reply.id = reader.u64();
    const auto flags = reader.u8();
    if ((flags & ~(reply_accept | reply_always_accept)) != 0) malformed("reply flags");
    reply.accept = (flags & reply_accept) != 0;
    reply.always_accept = (flags & reply_always_accept) != 0;
    reader.finish();
    validate(reply);
    return reply;
}

SessionNotice read_notice(Reader& reader) {
    SessionNotice notice;
    const auto flags = reader.u8();
    if ((flags & ~notice_started) != 0) malformed("notice flags");
    notice.started = (flags & notice_started) != 0;
    notice.device_name = reader.text(maximum_device_name_bytes);
    reader.finish();
    validate(notice);
    return notice;
}

}  // namespace

std::string format_pairing_comparison(const PairingBinding& binding) {
    constexpr char digits[] = "0123456789ABCDEF";
    std::string text;
    text.reserve(pairing_comparison_text_bytes);
    for (std::size_t i = 0; i < binding.size(); ++i) {
        if (i != 0 && i % pairing_comparison_group_bytes == 0) text += ' ';
        text += digits[binding[i] >> 4U];
        text += digits[binding[i] & 0x0fU];
    }
    return text;
}

bool valid_pairing_comparison(const std::string_view text) noexcept {
    if (text.size() != pairing_comparison_text_bytes) return false;
    constexpr std::size_t group_characters = pairing_comparison_group_bytes * 2U;
    bool nonzero = false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const auto character = text[i];
        if ((i + 1U) % (group_characters + 1U) == 0) {
            if (character != ' ') return false;
            continue;
        }
        if (!((character >= '0' && character <= '9') || (character >= 'A' && character <= 'F'))) return false;
        nonzero |= character != '0';
    }
    return nonzero;
}

std::vector<std::byte> encode_consent_message(const ConsentRequest& request) {
    validate(request);
    Writer writer(ConsentMessageKind::request);
    writer.u64(request.id);
    writer.u8(static_cast<std::uint8_t>((request.wants_input ? request_wants_input : 0U) |
                                        (request.pairing ? request_pairing : 0U)));
    writer.text(request.device_name);
    writer.text(request.comparison);
    return writer.finish();
}

std::vector<std::byte> encode_consent_message(const ConsentReply& reply) {
    validate(reply);
    Writer writer(ConsentMessageKind::reply);
    writer.u64(reply.id);
    writer.u8(static_cast<std::uint8_t>((reply.accept ? reply_accept : 0U) |
                                        (reply.always_accept ? reply_always_accept : 0U)));
    return writer.finish();
}

std::vector<std::byte> encode_consent_message(const SessionNotice& notice) {
    validate(notice);
    Writer writer(ConsentMessageKind::session_notice);
    writer.u8(notice.started ? notice_started : 0U);
    writer.text(notice.device_name);
    return writer.finish();
}

ConsentRequest decode_consent_request(const std::span<const std::byte> frame) {
    Reader reader(frame);
    reader.expect(ConsentMessageKind::request);
    return read_request(reader);
}

ConsentReply decode_consent_reply(const std::span<const std::byte> frame) {
    Reader reader(frame);
    reader.expect(ConsentMessageKind::reply);
    return read_reply(reader);
}

SessionNotice decode_session_notice(const std::span<const std::byte> frame) {
    Reader reader(frame);
    reader.expect(ConsentMessageKind::session_notice);
    return read_notice(reader);
}

ConsentMessage decode_consent_message(const std::span<const std::byte> frame) {
    Reader reader(frame);
    switch (reader.kind()) {
    case ConsentMessageKind::request:
        return read_request(reader);
    case ConsentMessageKind::reply:
        return read_reply(reader);
    case ConsentMessageKind::session_notice:
        return read_notice(reader);
    }
    malformed("unknown kind");
}

}  // namespace rwn::host
