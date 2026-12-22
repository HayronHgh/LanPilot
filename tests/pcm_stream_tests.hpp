#pragma once
#include "rwn/audio/pcm_stream.hpp"

#include <atomic>
#include <stdexcept>
#include <vector>

namespace pcm_stream_tests {
using namespace rwn::audio;
using namespace std::chrono_literals;
inline void check(bool value){if(!value)throw std::runtime_error("desktop sound invariant failed");}
inline PcmFrame frame(std::int16_t mark){
    PcmFrame result;result.interleaved_samples.assign(desktop_pcm_bytes/2,mark);return result;
}
inline std::int16_t mark(const std::optional<PcmFrame>& value){check(value.has_value());return value->interleaved_samples.front();}

// A lost output device pauses the sound; it does not end it.
inline void capture_comes_back(){
    int opened{};std::vector<std::int16_t> sent;std::vector<std::string> reports;
    struct Capture {
        int number;int left;
        std::optional<CapturedPcmFrame> capture(std::chrono::milliseconds){
            if(left--==0)throw std::runtime_error("device gone");
            return CapturedPcmFrame{frame(static_cast<std::int16_t>(number)),1};
        }
    };
    stream_desktop_pcm([&]{
            ++opened;if(opened==2||opened==3)throw std::runtime_error("no device");
            return std::make_unique<Capture>(Capture{opened,2});},
        [&](const PcmFrame& value){sent.push_back(value.interleaved_samples.front());},
        [&]{return sent.size()>=4;},[&](std::string_view reason){reports.emplace_back(reason);},1ms);
    check(opened==4&&sent==std::vector<std::int16_t>({1,1,4,4}));
    check(reports==std::vector<std::string>({"device gone","no device"})); // The repeat is not reported again.
    // What the socket throws ends the stream.
    bool ended{};
    try{stream_desktop_pcm([]{return std::make_unique<Capture>(Capture{1,5});},
        [](const PcmFrame&){throw std::logic_error("socket");},[]{return false;},[](std::string_view){},1ms);
    }catch(const std::logic_error&){ended=true;}
    check(ended);
}
inline void playout_stays_live(){
    PcmPlayoutQueue queue;
    queue.push(frame(1));queue.push(frame(2));queue.push(frame(3));
    check(mark(queue.pop(1ms))==1&&mark(queue.pop(1ms))==2&&mark(queue.pop(1ms))==3);
    check(!queue.pop(1ms));
    // A sound of one frame still plays, after the wait.
    queue.push(frame(4));
    const auto from=std::chrono::steady_clock::now();
    check(mark(queue.pop(30ms))==4&&std::chrono::steady_clock::now()-from>=25ms);
    check(!queue.pop(1ms));
    // A burst after a stall: the late part is skipped.
    for(std::int16_t i=1;i<=static_cast<std::int16_t>(PcmPlayoutQueue::limit)+1;++i)queue.push(frame(i));
    check(queue.dropped()==PcmPlayoutQueue::limit+1-PcmPlayoutQueue::prebuffer);
    check(mark(queue.pop(1ms))==static_cast<std::int16_t>(PcmPlayoutQueue::limit)-1);
    queue.close();check(!queue.pop(10s));
}
inline void speaker_comes_back(){
    PcmPlayoutQueue queue;int opened{};std::vector<std::int16_t> played;std::vector<std::string> reports;
    struct Speaker {
        int number;std::vector<std::int16_t>* played;
        void play(const PcmFrame& value,std::chrono::milliseconds){
            if(number==1&&played->size()==2)throw std::runtime_error("unplugged");
            played->push_back(value.interleaved_samples.front());
        }
    };
    for(std::int16_t i=1;i<=6;++i)queue.push(frame(i));
    const auto count=play_desktop_pcm(queue,[&]{return std::make_unique<Speaker>(Speaker{++opened,&played});},
        [&]{return played.size()>=5;},[&](std::string_view reason){reports.emplace_back(reason);},0ms);
    check(opened==2&&count==5&&played==std::vector<std::int16_t>({1,2,4,5,6})&&reports.size()==1);
}
} // namespace pcm_stream_tests
