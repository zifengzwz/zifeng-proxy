#include "relay_policy.hpp"
#include <utility>
#include <asio.hpp>
#include <asio/ssl.hpp>
#include <array>
#include <chrono>
#include <deque>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <vector>

namespace {
using namespace std::chrono_literals;
using asio::awaitable;
using asio::use_awaitable;
using asio::ip::address_v4;
using asio::ip::tcp;
using asio::ip::udp;
using Clock = std::chrono::steady_clock;
using Bytes = std::vector<unsigned char>;
using Error = asio::error_code;

uint16_t be16(const unsigned char* p) { return uint16_t((p[0] << 8) | p[1]); }
void put16(unsigned char* p, uint16_t n) { p[0] = n >> 8; p[1] = n & 255; }

struct Target {
    std::string host;
    uint16_t port, length;
    unsigned char type;
};

struct Session;
struct Group {
    int sessions = 0, tunnels = 0, peers = 0, packets = 0;
    Clock::time_point window = Clock::now();
};

// The acceptor has its own strand. The registry lock synchronizes admission,
// revocation, and device-wide quotas, never socket operations or storage I/O.
struct Server final : Relay, std::enable_shared_from_this<Server> {
    asio::io_context& io;
    asio::ssl::context& tls;
    State& state;
    tcp::acceptor listener;
    asio::steady_timer retry;
    std::mutex mutex;
    std::unordered_map<Session*, std::weak_ptr<Session>> active;
    std::unordered_map<int64_t, Group> groups;
    int peer_count = 0;
    bool stopping = false;

    Server(asio::io_context& io, asio::ssl::context& tls, State& state)
        : io(io), tls(tls), state(state), listener(asio::make_strand(io)), retry(listener.get_executor()) {
        const auto port = static_cast<uint16_t>(state.cfg.port);
        Error ec;
        if (!state.cfg.test_loopback) {
            listener.open(tcp::v6(), ec);
            if (!ec) listener.set_option(asio::ip::v6_only(false), ec);
            if (ec) listener.close(ec);
        }
        const bool dual = listener.is_open();
        if (!dual) listener.open(tcp::v4());
        listener.set_option(tcp::acceptor::reuse_address(true));
        if (dual) listener.bind(tcp::endpoint(tcp::v6(), port));
        else listener.bind(tcp::endpoint(state.cfg.test_loopback ? address_v4::loopback() : address_v4::any(), port));
        listener.listen();
    }
    void accept();
    void disconnect(int64_t id, bool udp_only) override;
    void stop() override;
};

struct Peer {
    udp::socket socket;
    udp::endpoint endpoint;
    asio::steady_timer expiry;
    Clock::time_point deadline;

    Peer(const asio::any_io_executor& ex, udp::endpoint ep)
        : socket(ex), endpoint(ep), expiry(ex) {}
    void close() {
        Error ec;
        expiry.cancel();
        socket.close(ec);
    }
};

// Every operation on either stream, the resolver, timers, and connected UDP
// sockets runs on this connection's strand. Only revoke() is called off-strand.
struct Session : std::enable_shared_from_this<Session> {
    std::shared_ptr<Server> server;
    State& state;
    const Config& cfg;
    const asio::any_io_executor ex;
    asio::ssl::stream<tcp::socket> client;
    tcp::socket upstream;
    tcp::resolver resolver;
    asio::steady_timer idle;
    Clock::time_point deadline;
    std::string source;
    std::shared_ptr<Device> device;
    std::atomic<bool> revoked{false};
    bool closed = false, is_udp = false;
    bool reading_tls = false, upload_done = false, download_done = false;
    uint64_t uploaded = 0, downloaded = 0;
    std::unordered_map<uint64_t, std::shared_ptr<Peer>> peers;
    struct CachedAddress { address_v4 ip; Clock::time_point expires; };
    // Per-tunnel cache: do not resolve the same destination for every datagram.
    std::unordered_map<std::string, CachedAddress> dns;
    std::deque<Bytes> replies;
    size_t queued = 0;

    Session(std::shared_ptr<Server> s, tcp::socket socket)
        : server(std::move(s)), state(server->state), cfg(state.cfg), ex(socket.get_executor()),
          client(std::move(socket), server->tls), upstream(ex), resolver(ex), idle(ex) {}

    void spawn(awaitable<void> op) {
        asio::co_spawn(ex, std::move(op), [self = shared_from_this()](std::exception_ptr error) {
            if (!error || self->closed) return;
            if (self->device && self->live()) {
                self->state.log("error", "代理转发失败", self->source, self->device->id,
                    std::string(self->protocol()) + " · 地址或数据不可用", "error");
            }
            self->close();
        });
    }

    const char* protocol() const { return is_udp ? "UDP" : "TCP"; }
    bool live() const {
        return !closed && !revoked && (!device || (device->enabled && (!is_udp || device->udpEnabled)));
    }
    void check() const {
        if (!live()) throw asio::system_error(asio::error::operation_aborted);
    }
    void revoke() {
        revoked = true;
        asio::post(ex, [self = shared_from_this()] { self->close(); });
    }

    bool admit(std::shared_ptr<Device> d) {
        std::lock_guard lock(server->mutex);
        if (server->stopping || revoked || !d->enabled || (is_udp && (!cfg.udp_enabled || !d->udpEnabled))) return false;
        auto& group = server->groups[d->id];
        if (group.sessions >= cfg.max_device_connections || (is_udp && group.tunnels >= cfg.udp_max)) return false;
        device = std::move(d);
        ++group.sessions;
        ++device->online;
        if (is_udp) { ++group.tunnels; ++device->udpOnline; }
        return true;
    }

    void close() {
        if (std::exchange(closed, true)) return;
        Error ec;
        idle.cancel();
        resolver.cancel();
        client.next_layer().close(ec);
        upstream.close(ec);
        for (auto& [key, peer] : peers) peer->close();
        {
            std::lock_guard lock(server->mutex);
            server->active.erase(this);
            if (!device) return;
            auto& group = server->groups.at(device->id);
            group.peers -= static_cast<int>(peers.size());
            server->peer_count -= static_cast<int>(peers.size());
            if (is_udp) { --group.tunnels; --device->udpOnline; }
            --device->online;
            if (!--group.sessions) server->groups.erase(device->id);
        }
        peers.clear();
        state.log("proxy", "连接断开", source, device->id, std::string(protocol()) + " · 上传 " +
            std::to_string(uploaded) + " B · 下载 " + std::to_string(downloaded) + " B");
    }

    void count(bool upload, size_t n) {
        (upload ? uploaded : downloaded) += n;
        device->count(is_udp, upload, n);
    }

    // Fast-path traffic only moves the deadline. Re-arm the actual timer when
    // it fires, or when switching to a shorter timeout (UDP or TLS shutdown).
    void timeout(std::chrono::seconds duration) {
        deadline = Clock::now() + duration;
        if (deadline < idle.expiry()) idle.cancel();
    }
    awaitable<void> watch() {
        while (!closed) {
            idle.expires_at(deadline);
            Error ec;
            co_await idle.async_wait(asio::redirect_error(use_awaitable, ec));
            if (!live() || Clock::now() >= deadline) close();
        }
    }

    awaitable<void> read_exact(void* dst, size_t size) {
        check();
        if (size) co_await asio::async_read(client, asio::buffer(dst, size), use_awaitable);
        check();
    }

    // Exact-length reads leave any payload / coalesced frames in the SSL stream.
    awaitable<Target> read_target(bool frame) {
        std::array<unsigned char, 255 + 6> data;
        unsigned char type, n;
        co_await read_exact(&type, 1);
        if (type == 1) n = 4;
        else if (type == 4) n = 16;
        else if (type == 3) co_await read_exact(&n, 1);
        else throw std::runtime_error("address type");
        co_await read_exact(data.data(), n + (frame ? 6 : 4));
        auto tail = data.data() + n;
        if (be16(tail + (frame ? 4 : 2)) != 0x0d0a) throw std::runtime_error("frame delimiter");
        Target target{{}, be16(tail), uint16_t(frame ? be16(tail + 2) : 0), type};
        if (type == 1) {
            address_v4::bytes_type bytes;
            std::copy_n(data.begin(), 4, bytes.begin());
            target.host = address_v4(bytes).to_string();
        } else if (type == 3) target.host.assign(reinterpret_cast<const char*>(data.data()), n);
        co_return target;
    }

    awaitable<std::optional<address_v4>> resolve(const std::string& host) {
        if (cfg.test_loopback) {
            if (host == "127.0.0.1" || host == "example.org") co_return address_v4::loopback();
            co_return std::nullopt;
        }
        if (host.find('\0') != host.npos) co_return std::nullopt;
        Error ec;
        auto ip = asio::ip::make_address_v4(host, ec);
        if (ec) {
            if (!relay_policy::domain(host)) co_return std::nullopt;
            if (is_udp) {
                auto it = dns.find(host);
                if (it != dns.end() && it->second.expires > Clock::now()) co_return it->second.ip;
            }
            // Absolute name: never try local DNS suffixes. Pin the exact address
            // checked here, not a name to be resolved again at connect time.
            auto results = co_await resolver.async_resolve(tcp::v4(), host + ".", "0", asio::redirect_error(use_awaitable, ec));
            check();
            if (ec || results.empty()) co_return std::nullopt;
            ip = results.begin()->endpoint().address().to_v4();
            if (!relay_policy::public_ip(ip)) co_return std::nullopt;
            if (is_udp) {
                if (dns.size() >= 64) dns.erase(dns.begin());
                dns.insert_or_assign(host, CachedAddress{ip, Clock::now() + 30s});
            }
        }
        if (!relay_policy::public_ip(ip)) co_return std::nullopt;
        co_return ip;
    }

    awaitable<void> start();
    awaitable<void> upload();
    awaitable<void> download();
    awaitable<void> shutdown_tls();
    bool permit();
    void remove(const std::shared_ptr<Peer>& peer);
    awaitable<void> expire(std::shared_ptr<Peer> peer);
    awaitable<void> receive(std::shared_ptr<Peer> peer);
    awaitable<void> write_replies();
    awaitable<void> frames();
};

void Server::accept() {
    if (!listener.is_open()) return;
    auto socket = std::make_shared<tcp::socket>(asio::make_strand(io));
    listener.async_accept(*socket, [self = shared_from_this(), socket](Error ec) {
        if (!self->listener.is_open()) return;
        if (ec) {
            // Back off on exhausted file descriptors instead of spinning.
            self->retry.expires_after(200ms);
            self->retry.async_wait([self](Error e) { if (!e) self->accept(); });
            return;
        }
        self->accept();
        std::shared_ptr<Session> s;
        {
            std::lock_guard lock(self->mutex);
            if (self->stopping || self->active.size() >= size_t(self->state.cfg.max_connections)) return;
            s = std::make_shared<Session>(self, std::move(*socket));
            self->active.emplace(s.get(), s);
        }
        s->spawn(s->start());
    });
}

void Server::disconnect(int64_t id, bool udp_only) {
    std::lock_guard lock(mutex);
    for (auto& [key, weak] : active) {
        auto s = weak.lock();
        if (s && s->device && s->device->id == id && (!udp_only || s->is_udp)) s->revoke();
    }
}

void Server::stop() {
    std::lock_guard lock(mutex);
    if (std::exchange(stopping, true)) return;
    asio::post(listener.get_executor(), [self = shared_from_this()] {
        Error ec;
        self->listener.close(ec);
        self->retry.cancel();
    });
    for (auto& [key, weak] : active) if (auto s = weak.lock()) s->revoke();
}

awaitable<void> Session::start() {
    check();
    auto address = client.next_layer().remote_endpoint().address();
    source = address.to_string();
    if (address.is_v6() && address.to_v6().is_v4_mapped()) source.erase(0, 7);
    client.next_layer().set_option(tcp::no_delay(true));
    timeout(10s);
    spawn(watch());
    co_await client.async_handshake(asio::ssl::stream_base::server, use_awaitable);
    timeout(10s);
    std::array<unsigned char, 59> head;
    co_await read_exact(head.data(), head.size());
    is_udp = head[58] == 3;
    if (be16(head.data() + 56) != 0x0d0a || (!is_udp && head[58] != 1)) co_return close();
    auto target = co_await read_target(false);
    if (!is_udp && (target.type == 4 || !target.port || target.port == 25)) co_return close();
    auto d = state.authenticate({reinterpret_cast<const char*>(head.data()), 56}, false);
    if (!d) {
        state.log("proxy", "代理认证失败", source, 0, {}, "warn");
        co_return close();
    }
    if (!admit(std::move(d))) co_return close();
    check();
    device->seen(source);
    state.log("proxy", "设备连接", source, device->id, protocol());
    if (is_udp) {
        timeout(std::chrono::seconds(cfg.udp_timeout));
        co_await frames();
        co_return;
    }
    timeout(10s);
    auto ip = co_await resolve(target.host);
    if (!ip) throw std::runtime_error("destination denied");
    check();
    co_await upstream.async_connect(tcp::endpoint(*ip, target.port), use_awaitable);
    check();
    upstream.set_option(tcp::no_delay(true));
    timeout(300s);
    spawn(download());
    co_await upload();
}

// One outstanding read followed by one complete write per direction: no
// unbounded application queue, even when only one endpoint is making progress.
awaitable<void> Session::upload() {
    std::array<unsigned char, 16384> data;
    Error ec;
    while (!download_done) {
        check();
        reading_tls = true;
        size_t n = co_await client.async_read_some(asio::buffer(data), asio::redirect_error(use_awaitable, ec));
        reading_tls = false;
        check();
        if (ec) {
            if (ec == asio::error::eof || ec == asio::ssl::error::stream_truncated ||
                (download_done && ec == asio::error::operation_aborted)) break;
            throw asio::system_error(ec);
        }
        timeout(300s);
        co_await asio::async_write(upstream, asio::buffer(data.data(), n), use_awaitable);
        check();
        count(true, n);
    }
    upstream.shutdown(tcp::socket::shutdown_send, ec);
    upload_done = true;
    if (download_done) co_await shutdown_tls();
}

awaitable<void> Session::download() {
    std::array<unsigned char, 16384> data;
    Error ec;
    for (;;) {
        check();
        size_t n = co_await upstream.async_read_some(asio::buffer(data), asio::redirect_error(use_awaitable, ec));
        check();
        if (ec == asio::error::eof) break;
        if (ec) throw asio::system_error(ec);
        timeout(300s);
        co_await asio::async_write(client, asio::buffer(data.data(), n), use_awaitable);
        check();
        count(false, n);
    }
    download_done = true;
    // Never overlap an SSL shutdown with a pending SSL read. If the client
    // half-closed first, all of the upstream reply has now been drained.
    timeout(5s);
    if (reading_tls) client.next_layer().cancel(ec);
    if (upload_done) co_await shutdown_tls();
}

awaitable<void> Session::shutdown_tls() {
    timeout(5s);
    Error ec;
    co_await client.async_shutdown(asio::redirect_error(use_awaitable, ec));
    close();
}

bool Session::permit() {
    std::lock_guard lock(server->mutex);
    auto& group = server->groups.at(device->id);
    auto now = Clock::now();
    if (now - group.window >= 1s) {
        group.window = now;
        group.packets = 0;
    }
    if (group.packets >= cfg.udp_rate) return false;
    ++group.packets;
    return true;
}

uint64_t peer_key(const udp::endpoint& ep) {
    return (uint64_t(ep.address().to_v4().to_uint()) << 16) | ep.port();
}

void Session::remove(const std::shared_ptr<Peer>& peer) {
    // An expired peer may still have a receive/send completion in flight.
    auto it = peers.find(peer_key(peer->endpoint));
    if (it == peers.end() || it->second != peer) return;
    peer->close();
    peers.erase(it);
    std::lock_guard lock(server->mutex);
    --server->groups.at(device->id).peers;
    --server->peer_count;
}

awaitable<void> Session::expire(std::shared_ptr<Peer> peer) {
    while (live() && peer->socket.is_open()) {
        peer->expiry.expires_at(peer->deadline);
        Error ec;
        co_await peer->expiry.async_wait(asio::redirect_error(use_awaitable, ec));
        if (ec || !live()) co_return;
        if (Clock::now() >= peer->deadline) co_return remove(peer);
    }
}

awaitable<void> Session::frames() {
    const auto lifetime = std::chrono::seconds(cfg.udp_timeout);
    Bytes body;
    for (;;) {
        auto target = co_await read_target(true);
        if (target.length > cfg.udp_size) throw std::runtime_error("datagram size");
        body.resize(target.length);
        co_await read_exact(body.data(), body.size());
        if (!permit()) throw std::runtime_error("datagram rate");
        timeout(lifetime);
        if (target.type == 4 || !relay_policy::udp_port(target.port, cfg)) continue;
        auto ip = co_await resolve(target.host);
        if (!ip) continue;
        check();
        udp::endpoint endpoint(*ip, target.port);
        auto key = peer_key(endpoint);
        auto it = peers.find(key);
        Error ec;
        std::shared_ptr<Peer> peer;
        if (it != peers.end()) {
            peer = it->second;
            peer->deadline = Clock::now() + lifetime;
        } else {
            peer = std::make_shared<Peer>(ex, endpoint);
            peer->deadline = Clock::now() + lifetime;
            {
                std::lock_guard lock(server->mutex);
                auto& group = server->groups.at(device->id);
                if (server->peer_count >= 2048 || group.peers >= cfg.udp_max)
                    throw std::runtime_error("datagram socket limit");
                peers.emplace(key, peer);
                ++group.peers;
                ++server->peer_count;
            }
            // A connected socket only receives from the pinned IP and port.
            co_await peer->socket.async_connect(endpoint, asio::redirect_error(use_awaitable, ec));
            check();
            if (ec) { remove(peer); continue; }
            spawn(expire(peer));
            spawn(receive(peer));
        }
        // Wait before reading another frame. The payload is owned by this
        // coroutine until the kernel accepts it, including empty datagrams.
        size_t sent = co_await peer->socket.async_send(asio::buffer(body), asio::redirect_error(use_awaitable, ec));
        check();
        if (ec) remove(peer);
        else count(true, sent);
    }
}

awaitable<void> Session::receive(std::shared_ptr<Peer> peer) {
    const auto lifetime = std::chrono::seconds(cfg.udp_timeout);
    // One byte of slack detects oversized datagrams even if recv truncates.
    Bytes payload(size_t(cfg.udp_size) + 1);
    while (live() && peer->socket.is_open()) {
        Error ec;
        size_t n = co_await peer->socket.async_receive(asio::buffer(payload), asio::redirect_error(use_awaitable, ec));
        if (!live() || !peer->socket.is_open()) co_return;
        if (ec == asio::error::message_size) continue;
        if (ec) co_return remove(peer);
        if (n > size_t(cfg.udp_size) || queued + n + 11 > 262144 || !permit()) continue;
        peer->deadline = Clock::now() + lifetime;
        const bool start_writer = replies.empty();
        auto& packet = replies.emplace_back(n + 11);
        packet[0] = 1;
        auto ip = peer->endpoint.address().to_v4().to_bytes();
        std::copy(ip.begin(), ip.end(), packet.begin() + 1);
        put16(packet.data() + 5, peer->endpoint.port());
        put16(packet.data() + 7, static_cast<uint16_t>(n));
        put16(packet.data() + 9, 0x0d0a);
        std::copy_n(payload.begin(), n, packet.begin() + 11);
        queued += packet.size();
        if (start_writer) spawn(write_replies());
    }
}

awaitable<void> Session::write_replies() {
    while (!replies.empty()) {
        check();
        const auto& packet = replies.front();
        co_await asio::async_write(client, asio::buffer(packet), use_awaitable);
        check();
        count(false, packet.size() - 11);
        timeout(std::chrono::seconds(cfg.udp_timeout));
        queued -= packet.size();
        replies.pop_front();
    }
}

} // namespace

std::shared_ptr<Relay> start_relay(asio::io_context& io, asio::ssl::context& tls, State& state) {
    auto server = std::make_shared<Server>(io, tls, state);
    server->accept();
    return server;
}
