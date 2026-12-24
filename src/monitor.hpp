#pragma once
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <nlohmann/json.hpp>

// One shared CPU sample window; refreshing another browser does not reset it.
class Monitor {
    using Clock = std::chrono::steady_clock;
    const Clock::time_point start_ = Clock::now();
    std::mutex mutex_;
    std::condition_variable_any wake_;
    nlohmann::json host_cpu_ = nullptr, process_cpu_ = nullptr;
    std::jthread worker_;
    void sample(std::stop_token stop);
public:
    Monitor();
    nlohmann::json snapshot();
};
