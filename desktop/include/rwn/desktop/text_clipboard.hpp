#pragma once

#include "rwn/desktop/desktop.hpp"
#include "rwn/core/content_hash.hpp"
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <limits>
#include <mutex>
#include <optional>
#include <thread>

namespace rwn::desktop {
// Text only, one message deliberately below the RWC1 payload cap. Never
// truncate Unicode.
inline constexpr std::size_t text_clipboard_limit = 32U * 1024U;
// Between two sides that take parts (a host whose offer has
// visual_capability_clipboard, and the Viewer that turns it on), a longer text
// goes as `part` messages, each acknowledged with `part_ack`. At most two are
// on the way, so a key pressed meanwhile waits for 32 KiB at most, not for the
// whole text.
inline constexpr std::size_t text_clipboard_large_limit = maximum_clipboard_text_size;
inline constexpr std::size_t text_clipboard_part_size = 16U * 1024U;
inline constexpr std::size_t text_clipboard_part_window = 2;
inline constexpr std::size_t text_clipboard_part_prefix = 8;  // u32 total | u32 offset
inline constexpr std::size_t text_clipboard_header_size = 28;
enum class TextClipboardKind : std::uint8_t { enable=1, disable=2, enabled=3, text=4, part=5, part_ack=6 };
struct TextClipboardMessage {
    TextClipboardKind kind{};
    std::uint64_t epoch{}, revision{};
    std::string text;
};
inline std::uint32_t text_clipboard_u32(std::string_view bytes,std::size_t offset) {
    std::uint32_t value{};
    for(std::size_t i=0;i<4;++i)value=(value<<8)|static_cast<unsigned char>(bytes[offset+i]);
    return value;
}
inline void append_text_clipboard_u32(std::string& out,std::uint32_t value) {
    for(int shift=24;shift>=0;shift-=8)out.push_back(static_cast<char>((value>>shift)&0xffU));
}
// `limit`: of a whole text; only the two sides of a transfer in parts hold one
// above text_clipboard_limit.
inline void validate_text_clipboard(const TextClipboardMessage& message,std::size_t limit=text_clipboard_limit) {
    const auto kind=static_cast<unsigned>(message.kind);
    if(message.kind==TextClipboardKind::part || message.kind==TextClipboardKind::part_ack){
        // Raw bytes: the text is checked once it is whole.
        bool valid=message.epoch && message.revision;
        if(message.kind==TextClipboardKind::part_ack)valid=valid && message.text.size()==4;
        else if(valid && message.text.size()>text_clipboard_part_prefix){
            const std::size_t total=text_clipboard_u32(message.text,0),offset=text_clipboard_u32(message.text,4);
            valid=total>text_clipboard_limit && total<=text_clipboard_large_limit && offset<total &&
                offset%text_clipboard_part_size==0 &&
                message.text.size()-text_clipboard_part_prefix==std::min(text_clipboard_part_size,total-offset);
        }else valid=false;
        if(!valid)throw std::invalid_argument("invalid text clipboard part");
        return;
    }
    if (kind<1 || kind>4 || !message.epoch ||
        message.text.size()>limit ||
        message.text.find('\0')!=std::string::npos || !valid_utf8(message.text) ||
        (message.kind==TextClipboardKind::text ? !message.revision :
            (message.revision!=0 || !message.text.empty())))
        throw std::invalid_argument("invalid text clipboard message");
}
inline std::vector<std::byte> encode_text_clipboard(const TextClipboardMessage& message) {
    validate_text_clipboard(message);
    std::vector<std::byte> wire(text_clipboard_header_size+message.text.size());
    wire[0]=std::byte{'L'};wire[1]=std::byte{'P'};wire[2]=std::byte{'C'};wire[3]=std::byte{'1'};
    wire[4]=std::byte{1};wire[5]=static_cast<std::byte>(message.kind);
    const auto integer=[&](std::size_t offset,std::size_t size,std::uint64_t value){
        for(std::size_t i=0;i<size;++i) wire[offset+i]=static_cast<std::byte>(value>>((size-i-1)*8));
    };
    integer(8,8,message.epoch);integer(16,8,message.revision);integer(24,4,message.text.size());
    std::copy(std::as_bytes(std::span{message.text}).begin(),
              std::as_bytes(std::span{message.text}).end(),wire.begin()+text_clipboard_header_size);
    return wire;
}
inline std::size_t text_clipboard_payload_size(std::span<const std::byte> header) {
    if(header.size()!=text_clipboard_header_size || header[0]!=std::byte{'L'} ||
       header[1]!=std::byte{'P'} || header[2]!=std::byte{'C'} || header[3]!=std::byte{'1'} ||
       header[4]!=std::byte{1} || header[6]!=std::byte{} || header[7]!=std::byte{} ||
       std::to_integer<unsigned>(header[5])<1 || std::to_integer<unsigned>(header[5])>6)
        throw std::invalid_argument("invalid text clipboard header");
    std::size_t size{};
    for(std::size_t i=24;i<28;++i) size=(size<<8)|std::to_integer<unsigned>(header[i]);
    if(size>text_clipboard_limit) throw std::invalid_argument("text clipboard exceeds limit");
    if(std::to_integer<unsigned>(header[5])<static_cast<unsigned>(TextClipboardKind::text) && size)
        throw std::invalid_argument("clipboard control contains data");
    return size;
}
inline TextClipboardMessage decode_text_clipboard(std::span<const std::byte> wire) {
    if(wire.size()<text_clipboard_header_size) throw std::invalid_argument("truncated clipboard header");
    const auto size=text_clipboard_payload_size(wire.first(text_clipboard_header_size));
    if(wire.size()!=text_clipboard_header_size+size) throw std::invalid_argument("truncated clipboard text");
    const auto integer=[&](std::size_t offset){
        std::uint64_t value{};
        for(std::size_t i=0;i<8;++i){value=(value<<8)|std::to_integer<unsigned>(wire[offset+i]);}
        return value;
    };
    TextClipboardMessage result{static_cast<TextClipboardKind>(wire[5]),integer(8),integer(16),
        std::string(reinterpret_cast<const char*>(wire.data()+text_clipboard_header_size),size)};
    validate_text_clipboard(result);return result;
}

// Connection-local state. Explicit client consent AND server-local policy are
// required. Lamport versions with a fixed endpoint tie-break converge even
// when both users copy concurrently. Content hashes suppress OS write echoes.
class TextClipboardState {
public:
    TextClipboardState(bool server,bool allowed,std::size_t limit=text_clipboard_limit)
        :server_(server),allowed_(allowed),limit_(limit){}
    TextClipboardMessage request(bool enabled) {
        if(server_ || !allowed_) throw std::logic_error("clipboard consent not granted");
        active_=false;pending_.reset();hash_.reset();
        if(enabled){if(epoch_==UINT64_MAX)throw std::overflow_error("clipboard epoch exhausted");
            ++epoch_;clock_=version_=0;origin_=0;requested_=true;
        } else requested_=false;
        return {enabled?TextClipboardKind::enable:TextClipboardKind::disable,epoch_,0,{}};
    }
    std::optional<TextClipboardMessage> receive(const TextClipboardMessage& message) {
        if(message.kind==TextClipboardKind::part || message.kind==TextClipboardKind::part_ack)
            throw std::invalid_argument("clipboard part outside a transfer");
        validate_text_clipboard(message,limit_);
        if(message.kind==TextClipboardKind::enable){
            if(!server_ || !allowed_ || message.epoch<=epoch_)throw std::invalid_argument("clipboard enable denied");
            epoch_=message.epoch;clock_=version_=0;origin_=0;hash_.reset();pending_.reset();active_=true;
            return TextClipboardMessage{TextClipboardKind::enabled,epoch_,0,{}};
        }
        if(message.kind==TextClipboardKind::enabled){
            if(server_ || !allowed_)
                throw std::invalid_argument("unsolicited clipboard grant");
            if(!requested_ || message.epoch!=epoch_ || active_)return {};
            active_=true;return {};
        }
        if(message.epoch!=epoch_ || !active_){return {};}
        if(message.kind==TextClipboardKind::disable){
            active_=false;pending_.reset();hash_.reset();return {};
        }
        const auto peer_origin=server_?1U:2U;
        clock_=std::max(clock_,message.revision);
        if(message.revision<version_ || (message.revision==version_ && peer_origin<=origin_))return {};
        version_=message.revision;origin_=peer_origin;
        if(hash_ && *hash_==core::sha256_hex(message.text)){pending_.reset();return {};}
        pending_=message;return {};
    }
    std::optional<TextClipboardMessage> local(std::string text) {
        if(!active_)return {};
        TextClipboardMessage message{TextClipboardKind::text,epoch_,1,std::move(text)};
        validate_text_clipboard(message,limit_);
        const auto hash=core::sha256_hex(message.text);
        if(hash_ && hash==*hash_)return {};
        if(clock_==UINT64_MAX)throw std::overflow_error("clipboard revision exhausted");
        message.revision=++clock_;version_=clock_;origin_=server_?2U:1U;
        hash_=hash;pending_.reset();return message;
    }
    // The peer's text with `revision` is on the way: a copy made here meanwhile
    // is the later one.
    void observe(std::uint64_t revision)noexcept{clock_=std::max(clock_,revision);}
    std::uint64_t epoch()const noexcept{return epoch_;}
    bool active()const noexcept{return active_;}
    const std::optional<TextClipboardMessage>& pending()const noexcept{return pending_;}
    void committed(){if(pending_){hash_=core::sha256_hex(pending_->text);pending_.reset();}}
private:
    bool server_{},allowed_{},active_{},requested_{};
    std::size_t limit_{};
    std::uint64_t epoch_{},clock_{},version_{};
    unsigned origin_{};
    std::optional<std::string> hash_;
    std::optional<TextClipboardMessage> pending_;
};

struct TextClipboardCallbacks {
    std::function<std::uint64_t()> change_token;
    std::function<std::optional<std::string>()> read;
    std::function<void(std::string_view)> write;
    std::function<void(const TextClipboardMessage&)> send;
    // For a log: every try to use this computer's clipboard has failed for
    // `refused_after`, and why the last one did; empty once it works again.
    std::function<void(std::string_view)> refused{};
    std::chrono::milliseconds refused_after{3000};
};
// OS operations are confined to this sidecar, never input/render/capture threads.
// No initial clipboard read: only copies made after explicit enable are shared.
// `parts`: the peer takes long texts in parts too (text_clipboard_large_limit).
class TextClipboardPump {
public:
    TextClipboardPump(bool server,bool allowed,TextClipboardCallbacks callbacks,bool parts=false)
        :server_(server),parts_(parts),
         state_(server,allowed,parts?text_clipboard_large_limit:text_clipboard_limit),callbacks_(std::move(callbacks)),
         worker_([this]{run();}){}
    ~TextClipboardPump(){stopping_.store(true);ready_.notify_all();if(worker_.joinable())worker_.join();}
    void set_enabled(bool enabled){desired_.store(enabled);ready_.notify_all();}
    void receive(TextClipboardMessage message){
        validate_text_clipboard(message);
        std::lock_guard lock(mutex_);
        if(message.kind==TextClipboardKind::text && !incoming_.empty() &&
           incoming_.back().kind==TextClipboardKind::text && incoming_.back().epoch==message.epoch){
            if(message.revision>incoming_.back().revision)incoming_.back()=std::move(message);
        }else{
            if(incoming_.size()>=16)throw std::runtime_error("clipboard inbox full");
            incoming_.push_back(std::move(message));
        }
        ready_.notify_all();
    }
    bool active()const noexcept{return active_.load();}
    std::atomic_uint64_t sent{},received{},os_retries{},local_rejected{};
    std::atomic_bool failed{};
private:
    struct Outgoing { std::uint64_t epoch{},revision{};std::string text;std::size_t sent{},acked{}; };
    struct Incoming { std::uint64_t epoch{},revision{};std::size_t total{};std::string text; };
    // A long text of the peer's, or its acknowledgement of one of ours.
    void receive_part(const TextClipboardMessage& message){
        if(!parts_)throw std::invalid_argument("clipboard parts were not agreed");
        if(!state_.active() || message.epoch!=state_.epoch())return; // Sent before it was turned off.
        if(message.kind==TextClipboardKind::part_ack){
            if(!outgoing_ || message.revision!=outgoing_->revision)return; // Of a text given up since.
            const std::size_t acked=text_clipboard_u32(message.text,0);
            if(acked>outgoing_->sent || acked<=outgoing_->acked)throw std::invalid_argument("clipboard acknowledgement");
            outgoing_->acked=acked;
            if(acked==outgoing_->text.size()){outgoing_.reset();++sent;}
            return;
        }
        const std::size_t total=text_clipboard_u32(message.text,0),offset=text_clipboard_u32(message.text,4);
        if(offset==0){
            assembling_=Incoming{message.epoch,message.revision,total,{}};
            state_.observe(message.revision);
        }else if(!assembling_ || assembling_->epoch!=message.epoch || assembling_->revision!=message.revision ||
                 assembling_->total!=total || assembling_->text.size()!=offset)
            throw std::invalid_argument("clipboard part out of order");
        assembling_->text.append(message.text,text_clipboard_part_prefix);
        TextClipboardMessage ack{TextClipboardKind::part_ack,message.epoch,message.revision,{}};
        append_text_clipboard_u32(ack.text,static_cast<std::uint32_t>(assembling_->text.size()));
        callbacks_.send(ack);
        if(assembling_->text.size()!=total)return;
        TextClipboardMessage whole{TextClipboardKind::text,message.epoch,message.revision,std::move(assembling_->text)};
        assembling_.reset();
        static_cast<void>(state_.receive(whole));
    }
    void send_parts(){
        while(outgoing_ && outgoing_->sent<outgoing_->text.size() &&
              outgoing_->sent-outgoing_->acked<text_clipboard_part_window*text_clipboard_part_size){
            TextClipboardMessage part{TextClipboardKind::part,outgoing_->epoch,outgoing_->revision,{}};
            append_text_clipboard_u32(part.text,static_cast<std::uint32_t>(outgoing_->text.size()));
            append_text_clipboard_u32(part.text,static_cast<std::uint32_t>(outgoing_->sent));
            part.text.append(outgoing_->text,outgoing_->sent,text_clipboard_part_size);
            outgoing_->sent=std::min(outgoing_->sent+text_clipboard_part_size,outgoing_->text.size());
            callbacks_.send(part);
        }
    }
    void os_refused(std::string_view why){
        ++os_retries;
        const auto now=std::chrono::steady_clock::now();
        if(!refused_since_)refused_since_=now;
        if(refusal_told_ || !callbacks_.refused || now-*refused_since_<callbacks_.refused_after)return;
        refusal_told_=true;callbacks_.refused(why);
    }
    void os_answered(){
        refused_since_.reset();
        if(refusal_told_){refusal_told_=false;callbacks_.refused({});}
    }
    void run()noexcept{
        bool requested{};std::uint64_t token{};
        try{
            while(!stopping_.load()){
                if(!server_ && requested!=desired_.load()){
                    requested=desired_.load();callbacks_.send(state_.request(requested));
                }
                std::deque<TextClipboardMessage> messages;
                {std::lock_guard lock(mutex_);messages.swap(incoming_);}
                for(const auto& message:messages){
                    if(message.kind==TextClipboardKind::part || message.kind==TextClipboardKind::part_ack){
                        receive_part(message);continue;
                    }
                    const auto was_active=state_.active();
                    const auto reply=state_.receive(message);
                    if(!was_active && state_.active())token=callbacks_.change_token();
                    if(reply)callbacks_.send(*reply);
                }
                // The peer's later text, a new start or the end of sharing: the
                // rest of ours has no use.
                if(outgoing_ && (!state_.active() || state_.epoch()!=outgoing_->epoch || state_.pending()))outgoing_.reset();
                if(assembling_ && (!state_.active() || state_.epoch()!=assembling_->epoch))assembling_.reset();
                active_.store(state_.active() && (server_ || desired_.load()));
                if(active_.load()){
                    std::optional<TextClipboardMessage> outbound;
                    try{
                        const auto current=callbacks_.change_token();
                        bool used=false;
                        if(current!=token){
                            std::optional<std::string> value;
                            // Longer than any text shared: not a busy clipboard, so no retry.
                            try{value=callbacks_.read();}catch(const std::length_error&){token=current;++local_rejected;}
                            used=true;
                            if(token!=current && current==callbacks_.change_token()){
                                token=current;
                                if(value){
                                    try{outbound=state_.local(*value);}
                                    catch(const std::invalid_argument&){++local_rejected;}
                                }
                            }
                        }
                        if(state_.pending() && (server_ || desired_.load())){
                            callbacks_.write(state_.pending()->text);state_.committed();++received;used=true;
                        }
                        if(used)os_answered();
                    }catch(const std::runtime_error& error){os_refused(error.what());}
                    if(outbound){
                        outgoing_.reset(); // An earlier text still going out.
                        if(outbound->text.size()>text_clipboard_limit)
                            outgoing_=Outgoing{outbound->epoch,outbound->revision,std::move(outbound->text)};
                        else{callbacks_.send(*outbound);++sent;}
                    }
                    send_parts();
                }
                std::unique_lock lock(mutex_);
                ready_.wait_for(lock,std::chrono::milliseconds(100),[&]{
                    return stopping_.load() || !incoming_.empty() || (!server_ && requested!=desired_.load());});
            }
        }catch(...){failed.store(true);}
        active_.store(false);
    }
    bool server_{},parts_{};
    TextClipboardState state_;
    TextClipboardCallbacks callbacks_;
    // The pump thread's.
    std::optional<Outgoing> outgoing_;
    std::optional<Incoming> assembling_;
    std::optional<std::chrono::steady_clock::time_point> refused_since_;
    bool refusal_told_{};
    std::mutex mutex_;
    std::condition_variable_any ready_;
    std::deque<TextClipboardMessage> incoming_;
    std::atomic_bool desired_{},active_{},stopping_{};
    std::thread worker_;
};
} // namespace rwn::desktop
