#pragma once
#include "rwn/desktop/text_clipboard.hpp"
#include "rwn/transport/channel_session.hpp"

namespace text_clipboard_tests {
using namespace rwn::desktop;
inline void check(bool value){if(!value)throw std::runtime_error("text clipboard invariant failed");}
template<class F>void rejects(F operation){
    try{operation();}catch(const std::exception&){return;}
    throw std::runtime_error("unsafe clipboard operation accepted");
}
inline void enable(TextClipboardState& client,TextClipboardState& server){
    const auto reply=server.receive(client.request(true));check(reply.has_value());
    static_cast<void>(client.receive(*reply));check(client.active()&&server.active());
}
inline void workflow(){
    TextClipboardState client(false,true),server(true,true);enable(client,server);
    const auto sent=client.local("繁中\nabc 😀");check(sent.has_value());
    const auto wire=encode_text_clipboard(*sent);
    const auto decoded=decode_text_clipboard(wire);check(decoded.text==sent->text);
    const ReverseControlHeader control{ReverseControlType::text_clipboard,0,
        static_cast<std::uint32_t>(wire.size()),1,1,1};
    validate_reverse_control_payload(decode_reverse_control_header(encode_reverse_control_header(control)),wire);
    static_cast<void>(server.receive(decoded));check(server.pending()->text==sent->text);
    server.committed();check(!server.local(sent->text)); // No OS write echo.
    static_cast<void>(server.receive(decoded));check(!server.pending()); // Replay.
    const auto empty=server.local("");check(empty.has_value());
    static_cast<void>(client.receive(*empty));check(client.pending()->text.empty());client.committed();
    // Simultaneous copies: equal Lamport counters converge to the fixed Mac tie-break.
    TextClipboardState a(false,true),b(true,true);enable(a,b);
    const auto x=a.local("windows");const auto y=b.local("mac");
    static_cast<void>(a.receive(*y));static_cast<void>(b.receive(*x));
    check(a.pending()->text=="mac"&&!b.pending());a.committed();check(!a.local("mac"));
    const auto old=*a.local("old");
    static_cast<void>(b.receive(a.request(false)));check(!a.active()&&!b.active());
    static_cast<void>(a.receive({TextClipboardKind::enabled,old.epoch,0,{}}));check(!a.active());
    enable(a,b);static_cast<void>(b.receive(old));check(!b.pending());
    TextClipboardState new_session(true,true);static_cast<void>(new_session.receive(old));check(!new_session.active()&&!new_session.pending());
}
inline void security(){
    TextClipboardState denied(false,false),host_denied(true,false);
    rejects([&]{static_cast<void>(denied.request(true));});
    rejects([&]{static_cast<void>(host_denied.receive({TextClipboardKind::enable,1,0,{}}));});
    rejects([]{static_cast<void>(encode_text_clipboard({TextClipboardKind::text,1,1,std::string(text_clipboard_limit+1,'a')}));});
    rejects([]{static_cast<void>(encode_text_clipboard({TextClipboardKind::text,1,1,std::string("a\0b",3)}));});
    rejects([]{static_cast<void>(encode_text_clipboard({TextClipboardKind::text,1,1,std::string("\xff",1)}));});
    rejects([]{static_cast<void>(encode_text_clipboard({TextClipboardKind::text,0,1,"x"}));});
    rejects([]{static_cast<void>(encode_text_clipboard({TextClipboardKind::text,1,0,"x"}));});
    auto wire=encode_text_clipboard({TextClipboardKind::text,1,1,"x"});
    auto bad=wire;bad.pop_back();rejects([&]{static_cast<void>(decode_text_clipboard(bad));});
    bad=wire;bad.push_back(std::byte{});rejects([&]{static_cast<void>(decode_text_clipboard(bad));});
    bad=wire;bad[6]=std::byte{1};rejects([&]{static_cast<void>(decode_text_clipboard(bad));});
    bad=wire;bad[24]=std::byte{127};rejects([&]{static_cast<void>(text_clipboard_payload_size(std::span{bad}.first(text_clipboard_header_size)));});
    TextClipboardState client(false,true),server(true,true);enable(client,server);
    static_cast<void>(client.receive({TextClipboardKind::text,1,UINT64_MAX,"limit"}));
    rejects([&]{static_cast<void>(client.local("overflow"));});
    rwn::transport::ChannelSessionId id{};id[0]=1;
    const rwn::transport::ChannelAdmission admission{id,1,{true,true,true,true}};
    check(rwn::transport::decode_channel_admission(rwn::transport::encode_channel_admission(admission)).grants.text_clipboard);
    rejects([&]{static_cast<void>(rwn::transport::encode_channel_admission({id,1,{true,true,false,true}}));});
}
struct FakeClipboard {
    std::mutex mutex;std::optional<std::string> content{"private preexisting text"};
    std::atomic_uint64_t revision{1},reads{},writes{};
    std::atomic_bool busy_once{};
    std::optional<std::string> read(){std::lock_guard lock(mutex);++reads;return content;}
    void copy(std::optional<std::string> value){std::lock_guard lock(mutex);content=std::move(value);++revision;}
    void write(std::string_view value){if(busy_once.exchange(false))throw std::runtime_error("fixture busy");++writes;copy(std::string(value));}
    bool equals(std::string_view value){std::lock_guard lock(mutex);return content&&*content==value;}
};
template<class F>void eventually(F condition){
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
    while(!condition()&&std::chrono::steady_clock::now()<deadline)std::this_thread::sleep_for(std::chrono::milliseconds(1));
    check(condition());
}
inline void pump_workflow(){
    FakeClipboard windows,mac;
    std::unique_ptr<TextClipboardPump> client,server;
    const auto callbacks=[&](FakeClipboard& local,std::unique_ptr<TextClipboardPump>& remote){
        return TextClipboardCallbacks{[&local]{return local.revision.load();},
            [&local]{return local.read();},[&local](std::string_view value){local.write(value);},
            [&remote](const TextClipboardMessage& message){if(remote)remote->receive(decode_text_clipboard(encode_text_clipboard(message)));}};
    };
    server=std::make_unique<TextClipboardPump>(true,true,callbacks(mac,client));
    client=std::make_unique<TextClipboardPump>(false,true,callbacks(windows,server));
    client->set_enabled(true);eventually([&]{return client->active()&&server->active();});
    check(windows.reads==0&&mac.reads==0); // Neither initial clipboard is disclosed.
    mac.busy_once.store(true);
    windows.copy("繁中 😀\nfirst");eventually([&]{return mac.equals("繁中 😀\nfirst");});
    check(server->os_retries==1); // Retry a locked OS clipboard without losing text.
    mac.copy("reverse\r\nsecond");eventually([&]{return windows.equals("reverse\r\nsecond");});
    eventually([&]{return windows.reads>=2&&mac.reads>=1;});
    check(windows.writes==1&&mac.writes==1); // No feedback loop.
    windows.copy(std::nullopt); // File/image-only clipboard must not erase remote text.
    eventually([&]{return windows.reads>=3;});check(mac.equals("reverse\r\nsecond"));
    windows.copy(std::string(text_clipboard_limit+1,'x'));eventually([&]{return client->local_rejected==1;});
    check(mac.equals("reverse\r\nsecond"));
    client->set_enabled(false);eventually([&]{return !client->active()&&!server->active();});
    const auto reads=windows.reads.load();windows.copy("not shared");
    std::this_thread::sleep_for(std::chrono::milliseconds(120));check(windows.reads==reads);
    check(!client->failed&&!server->failed);client.reset();server.reset();
}
// While the screen is locked, or while another program has it open, a computer's
// clipboard cannot be used. That is told once, as is its end.
inline void refused_workflow(){
    FakeClipboard windows,host;
    std::atomic_bool locked{};
    std::mutex mutex;std::vector<std::string> told;
    const auto told_count=[&]{std::lock_guard lock(mutex);return told.size();};
    std::unique_ptr<TextClipboardPump> client,server;
    server=std::make_unique<TextClipboardPump>(true,true,TextClipboardCallbacks{
        [&]{return host.revision.load();},
        [&]{if(locked)throw std::runtime_error("OpenClipboard failed");return host.read();},
        [&](std::string_view value){if(locked)throw std::runtime_error("OpenClipboard failed");host.write(value);},
        [&](const TextClipboardMessage& message){client->receive(message);},
        [&](std::string_view why){std::lock_guard lock(mutex);told.emplace_back(why);},
        std::chrono::milliseconds(250)});
    client=std::make_unique<TextClipboardPump>(false,true,TextClipboardCallbacks{
        [&]{return windows.revision.load();},[&]{return windows.read();},
        [&](std::string_view value){windows.write(value);},
        [&](const TextClipboardMessage& message){server->receive(message);}});
    client->set_enabled(true);eventually([&]{return client->active()&&server->active();});
    host.busy_once.store(true); // Only for a moment: nothing to tell.
    windows.copy("first");eventually([&]{return host.equals("first");});
    check(told_count()==0 && server->os_retries==1);
    locked.store(true);
    windows.copy("while locked");eventually([&]{return told_count()==1;});
    const auto retries=server->os_retries.load();check(retries>=3);
    eventually([&]{return server->os_retries>=retries+3;});
    check(told_count()==1 && told[0]=="OpenClipboard failed" && host.equals("first"));
    locked.store(false); // What waited arrives.
    eventually([&]{return host.equals("while locked");});eventually([&]{return told_count()==2;});
    check(told[1].empty() && !client->failed && !server->failed);
    client.reset();server.reset();
}
// Long texts in parts, over a link that shows every message.
inline void parts_workflow(){
    FakeClipboard windows,host;
    std::unique_ptr<TextClipboardPump> client,server;
    std::atomic_uint64_t largest{},ahead{},most_ahead{},parts{};
    std::atomic_bool stall{};
    const auto callbacks=[&](FakeClipboard& local,std::unique_ptr<TextClipboardPump>& remote){
        return TextClipboardCallbacks{[&local]{return local.revision.load();},
            [&local]{return local.read();},[&local](std::string_view value){local.write(value);},
            [&](const TextClipboardMessage& message){
                const auto wire=encode_text_clipboard(message);
                const ReverseControlHeader control{ReverseControlType::text_clipboard,0,static_cast<std::uint32_t>(wire.size()),1,1,1};
                validate_reverse_control_payload(control,wire);
                largest=std::max<std::uint64_t>(largest,wire.size());
                if(message.kind==TextClipboardKind::part){++parts;most_ahead=std::max<std::uint64_t>(most_ahead,++ahead);
                    if(stall)return;}
                if(message.kind==TextClipboardKind::part_ack)--ahead;
                if(remote)remote->receive(decode_text_clipboard(wire));}};
    };
    server=std::make_unique<TextClipboardPump>(true,true,callbacks(host,client),true);
    client=std::make_unique<TextClipboardPump>(false,true,callbacks(windows,server),true);
    client->set_enabled(true);eventually([&]{return client->active()&&server->active();});
    // Characters lie across the parts' edges; both ways, up to the limit.
    std::string text="x";while(text.size()+4<=1000000)text+="繁😀";
    windows.copy(text);eventually([&]{return host.equals(text);});
    std::string back(text_clipboard_large_limit,'y');
    host.copy(back);eventually([&]{return windows.equals(back);});
    check(largest<=text_clipboard_header_size+text_clipboard_part_prefix+text_clipboard_part_size);
    check(most_ahead<=text_clipboard_part_window);
    eventually([&]{return client->sent==1&&server->sent==1;});
    // One byte more is not sent, and is not asked for again and again.
    const auto before=parts.load();
    windows.copy(std::string(text_clipboard_large_limit+1,'z'));eventually([&]{return client->local_rejected==1;});
    check(parts==before&&host.equals(back));
    // A short copy overtakes a long one that is still on its way.
    stall=true;ahead=0;windows.copy(std::string(200000,'a'));
    eventually([&]{return parts==before+text_clipboard_part_window;});
    stall=false;windows.copy("later");eventually([&]{return host.equals("later");});
    windows.copy(text);eventually([&]{return host.equals(text);});
    check(!client->failed&&!server->failed);
    client.reset();server.reset();
}
inline void parts_security(){
    const auto part=[](std::uint32_t total,std::uint32_t offset,std::size_t size){
        TextClipboardMessage message{TextClipboardKind::part,1,1,{}};
        append_text_clipboard_u32(message.text,total);append_text_clipboard_u32(message.text,offset);
        message.text.append(size,'x');return message;
    };
    constexpr auto size=static_cast<std::uint32_t>(text_clipboard_part_size);
    static_cast<void>(encode_text_clipboard(part(3*size,size,size)));
    rejects([&]{static_cast<void>(encode_text_clipboard(part(size,0,size)));});            // Fits one message.
    rejects([&]{static_cast<void>(encode_text_clipboard(part(3*size,size+1,size)));});
    rejects([&]{static_cast<void>(encode_text_clipboard(part(3*size,3*size,size)));});
    rejects([&]{static_cast<void>(encode_text_clipboard(part(3*size,0,size-1)));});
    rejects([&]{static_cast<void>(encode_text_clipboard(part(static_cast<std::uint32_t>(text_clipboard_large_limit)+1,0,size)));});
    // Parts a side did not agree to, and parts out of order, end its sharing.
    for(const bool agreed:{false,true}){
        FakeClipboard host;std::atomic_uint64_t sent{};
        TextClipboardPump server(true,true,{[&]{return host.revision.load();},[&]{return host.read();},
            [&](std::string_view value){host.write(value);},[&](const TextClipboardMessage&){++sent;}},agreed);
        server.receive({TextClipboardKind::enable,1,0,{}});eventually([&]{return server.active();});
        server.receive(part(3*size,agreed?size:0,size));eventually([&]{return server.failed.load();});
        check(sent==1&&host.writes==0);
    }
}
} // namespace text_clipboard_tests
