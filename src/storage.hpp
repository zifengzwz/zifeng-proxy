#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

struct Device {
    const int64_t id;
    std::atomic<bool> enabled, udpEnabled;
    std::atomic<int64_t> online{0}, udpOnline{0};

    Device(int64_t id, bool enabled, bool udpEnabled);
    void seen(std::string ip);
    void count(bool udp, bool upload, size_t n);

private:
    friend class Storage;
    struct Usage;
    std::shared_ptr<Usage> usage_;
};

class Storage {
public:
    explicit Storage(const std::string& file);
    ~Storage();

    std::shared_ptr<Device> authenticate(std::string_view hex_sha224, bool udp);
    nlohmann::json devices();
    nlohmann::json subscription(const std::string& link, const std::string& client);
    int64_t add(const std::string& name);
    void change(int64_t id, const std::string& action, const std::string& name, bool enabled);
    std::string name(int64_t id);
    void flush();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
