#pragma once
#include <windows.h>
#include <process.h>
#include <cerrno>
#include <functional>
#include <memory>
#include <system_error>
#include <utility>

namespace rwn::platform::windows {

// Runs `work` on a thread of its own that nobody waits for. Throws
// std::system_error when Windows gives no thread, as std::thread does.
//
// Use this, never std::thread(...).detach(). MinGW's thread library takes the
// record of a detached thread back while that thread is still ending; a
// thread started at that moment is lost: Windows never lets it run, or the
// program crashes (measured with every processor busy: 48 lost of 400,000,
// and one crash; none of 290,000 started here). The update check and the
// installer start one thread right after another ended. Threads that are
// joined are not affected, nor are builds made with MSVC.
inline void start_detached(std::function<void()> work) {
    auto kept = std::make_unique<std::function<void()>>(std::move(work));
    const auto run = [](void* const given) -> unsigned {
        const std::unique_ptr<std::function<void()>> owned(static_cast<std::function<void()>*>(given));
        (*owned)();
        return 0U;
    };
    const auto thread = reinterpret_cast<HANDLE>(_beginthreadex(nullptr, 0, run, kept.get(), 0, nullptr));
    if (thread == nullptr) throw std::system_error(errno, std::generic_category(), "a thread could not be started");
    static_cast<void>(kept.release());  // the thread's now
    CloseHandle(thread);
}

}  // namespace rwn::platform::windows
