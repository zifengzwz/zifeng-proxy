#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <string>

#include <nlohmann/json.hpp>

struct LogConfig {
    bool enabled = true;
    std::string dir = "logs", level = "info";
    int retention = 7, max_mb = 20;
};

class Logs {
public:
    explicit Logs(const LogConfig&);
    ~Logs();

    // Pass only a safe summary in detail, never a request, URL or credential.
    void write(std::string type, std::string event, std::string ip, int64_t id,
               std::string device, std::string detail, std::string level);
    nlohmann::json query(const std::map<std::string, std::string>& params);
    void clear(const std::string& ip);
    void flush();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
