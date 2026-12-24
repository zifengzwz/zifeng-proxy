#pragma once
#include "storage.hpp"
#include "logs.hpp"
#include <asio/io_context.hpp>
#include <asio/ssl/context.hpp>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

struct Config {
    std::string host, origin, prefix, username, password, cert, key;
    int port, web_port, workers, max_connections, max_device_connections;
    int udp_timeout, udp_max, udp_size, udp_rate, flush_seconds;
    bool udp_enabled, udp_dns, udp_quic, test_loopback = false;
    LogConfig logging;
};
Config load_config(const std::string& filename);

struct State {
    const Config cfg;
    Storage storage;
    Logs logs;
    explicit State(Config config) : cfg(std::move(config)), storage("data/panel.db"), logs(cfg.logging) {}
    std::shared_ptr<Device> authenticate(std::string_view hash, bool udp) {
        if (udp && !cfg.udp_enabled) return {};
        return storage.authenticate(hash, udp);
    }
    void log(std::string type, std::string event, std::string ip={}, int64_t id=0,
             std::string detail={}, std::string level="info") noexcept {
        try {
            if (!cfg.logging.enabled) return;
            logs.write(std::move(type),std::move(event),std::move(ip),id,
                       id ? storage.name(id) : std::string{},std::move(detail),std::move(level));
        } catch (...) { /* Logging must not unwind an I/O handler. */ }
    }
};
struct Relay {
    virtual void disconnect(int64_t id, bool udp_only=false)=0;
    virtual void stop()=0;
    virtual ~Relay()=default;
};
struct Web {
    virtual void stop()=0;
    virtual ~Web()=default;
};
std::shared_ptr<Relay> start_relay(asio::io_context&,asio::ssl::context&,State&);
std::shared_ptr<Web> start_web(State&,Relay&);
