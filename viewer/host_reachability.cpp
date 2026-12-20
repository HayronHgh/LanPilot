#include "host_reachability.hpp"

#include "rwn/platform/enrollment_tcp.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <algorithm>
#include <cstring>
#include <exception>
#include <iterator>
#include <utility>

namespace rwn::app {

namespace {

struct Winsock {
    bool ready{};
    Winsock() {
        WSADATA data{};
        ready = WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }
    ~Winsock() {
        if (ready) WSACleanup();
    }
    Winsock(const Winsock&) = delete;
    Winsock& operator=(const Winsock&) = delete;
};

struct Socket {
    SOCKET value{INVALID_SOCKET};
    ~Socket() {
        if (value != INVALID_SOCKET) closesocket(value);
    }
};

// A strict dotted quad: four decimal parts 0..255, no leading zeros.
[[nodiscard]] bool dotted_ipv4(const std::string_view text, in_addr& out) {
    unsigned char parts[4]{};
    std::size_t at = 0;
    for (std::size_t part = 0; part < 4; ++part) {
        if (part > 0) {
            if (at >= text.size() || text[at] != '.') return false;
            ++at;
        }
        const auto start = at;
        unsigned value = 0;
        while (at < text.size() && text[at] >= '0' && text[at] <= '9' && at - start < 3)
            value = value * 10U + static_cast<unsigned>(text[at++] - '0');
        const auto digits = at - start;
        if (digits == 0 || value > 255U || (digits > 1 && text[start] == '0')) return false;
        parts[part] = static_cast<unsigned char>(value);
    }
    if (at != text.size()) return false;
    std::memcpy(&out, parts, sizeof(parts));
    return true;
}

}  // namespace

bool tcp_connects(const std::string_view ipv4, const std::uint16_t port, const std::chrono::milliseconds timeout,
                  const std::stop_token stop) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    if (port == 0 || !dotted_ipv4(ipv4, address.sin_addr) || stop.stop_requested()) return false;
    const Winsock winsock;
    if (!winsock.ready) return false;
    Socket socket;
    socket.value = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (socket.value == INVALID_SOCKET) return false;
    u_long nonblocking = 1;
    if (ioctlsocket(socket.value, FIONBIO, &nonblocking) != 0 ||
        !SetHandleInformation(reinterpret_cast<HANDLE>(socket.value), HANDLE_FLAG_INHERIT, 0))
        return false;
    if (::connect(socket.value, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0) return true;
    if (WSAGetLastError() != WSAEWOULDBLOCK) return false;
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!stop.stop_requested()) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const auto slice = std::min(std::chrono::duration_cast<std::chrono::microseconds>(deadline - now),
                                    std::chrono::microseconds{50'000});
        timeval limit{.tv_sec = static_cast<long>(slice.count() / 1'000'000),
                      .tv_usec = static_cast<long>(slice.count() % 1'000'000)};
        fd_set writable;
        FD_ZERO(&writable);
        FD_SET(socket.value, &writable);
        fd_set failed;
        FD_ZERO(&failed);
        FD_SET(socket.value, &failed);
        const auto ready = select(0, nullptr, &writable, &failed, &limit);
        if (ready == SOCKET_ERROR) return false;
        if (ready == 0) continue;
        if (FD_ISSET(socket.value, &failed)) return false;
        int error = 0;
        int length = sizeof(error);
        return getsockopt(socket.value, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length) == 0 &&
               error == 0;
    }
    return false;  // closed by Socket; nothing was ever sent
}

ReachabilityProbe tcp_reachability_probe() {
    return [](const std::string& address, const std::stop_token stop) {
        return tcp_connects(address, rwn::platform::enrollment::pairing_port, reachability_timeout, stop);
    };
}

ReachabilityMonitor::ReachabilityMonitor(ReachabilityProbe probe, std::function<Clock::time_point()> now)
    : probe_(std::move(probe)), now_(std::move(now)) {}

ReachabilityMonitor::~ReachabilityMonitor() {
    for (auto& worker : workers_) worker.thread.request_stop();
    workers_.clear();  // joins each (a probe returns within one 50 ms slice)
}

void ReachabilityMonitor::reap() {
    workers_.remove_if([](const Worker& worker) { return worker.done->load(); });
}

void ReachabilityMonitor::want(std::vector<std::string> addresses) {
    reap();
    std::vector<std::string> due;
    {
        const std::lock_guard lock(mutex_);
        wanted_ = std::set<std::string>(std::make_move_iterator(addresses.begin()),
                                        std::make_move_iterator(addresses.end()));
        const auto now = now_();
        for (const auto& address : wanted_) {
            auto& result = results_[address];
            if (result.running || (result.probed && now - result.started < interval)) continue;
            result.started = now;
            result.probed = true;
            result.running = true;
            due.push_back(address);
        }
        // Forget results nobody wants that are too old to be trusted anyway.
        std::erase_if(results_, [&](const auto& item) {
            return !item.second.running && !wanted_.contains(item.first) && now - item.second.started >= stale_after;
        });
    }
    if (!probe_) return;
    for (const auto& address : due) {
        auto done = std::make_shared<std::atomic_bool>(false);
        try {
            workers_.push_back({std::jthread([this, address, done](const std::stop_token stop) {
                                    bool answered = false;
                                    try {
                                        answered = probe_(address, stop);
                                    } catch (const std::exception&) {
                                        answered = false;
                                    }
                                    {
                                        const std::lock_guard lock(mutex_);
                                        auto& result = results_[address];
                                        result.running = false;
                                        result.known = !stop.stop_requested();
                                        result.reachable = answered && result.known;
                                        ++completed_;
                                    }
                                    done->store(true);
                                }),
                                done});
        } catch (const std::exception&) {
            // No thread: try again after the interval.
            const std::lock_guard lock(mutex_);
            results_[address].running = false;
        }
    }
}

std::set<std::string> ReachabilityMonitor::reachable() const {
    const std::lock_guard lock(mutex_);
    const auto now = now_();
    std::set<std::string> out;
    for (const auto& address : wanted_) {
        const auto found = results_.find(address);
        if (found == results_.end() || !found->second.known || !found->second.reachable) continue;
        if (now - found->second.started >= stale_after) continue;
        out.insert(address);
    }
    return out;
}

std::size_t ReachabilityMonitor::completed() const {
    const std::lock_guard lock(mutex_);
    return completed_;
}

}  // namespace rwn::app
