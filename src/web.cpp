#include "core.hpp"
#include "monitor.hpp"
#include <httplib.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <fstream>
#include <iterator>
#include <latch>
#include <map>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <unordered_map>

namespace {
using httplib::Request;
using httplib::Response;
using nlohmann::json;
using namespace std::chrono_literals;
constexpr size_t max_body = 4096;
constexpr size_t max_upload = 8 * 1024 * 1024;
constexpr size_t max_download_mb = 64;
constexpr int max_speedtest_streams = 4;

struct HttpError {
    int status;
    const char* message;
};

struct StreamSlot {
    std::atomic<int>& counter;
    explicit StreamSlot(std::atomic<int>& c) : counter(c) {
        int current = counter.load(std::memory_order_relaxed);
        while (current < max_speedtest_streams) {
            if (counter.compare_exchange_weak(current, current + 1, std::memory_order_acq_rel)) return;
        }
        throw HttpError{429, "测速连接数已达上限，请稍后重试"};
    }
    ~StreamSlot() { counter.fetch_sub(1, std::memory_order_acq_rel); }
    StreamSlot(const StreamSlot&) = delete;
    StreamSlot& operator=(const StreamSlot&) = delete;
};

void check(bool ok, int status = 400, const char* message = "请求参数错误") {
    if (!ok) throw HttpError{status, message};
}

void send(Response& res, const json& data, int status = 200) {
    res.status = status;
    res.set_content(data.dump(), "application/json; charset=utf-8");
}

std::string client_ip(const Request& req) {
    return req.remote_addr.starts_with("::ffff:") ? req.remote_addr.substr(7) : req.remote_addr;
}

std::string lower(std::string text) {
    for (auto& c : text) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return text;
}

std::string asset(const char* path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("无法读取网页文件");
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

void replace_all(std::string& text, std::string_view tag, const std::string& value) {
    size_t at = 0;
    while ((at = text.find(tag, at)) != std::string::npos) {
        text.replace(at, tag.size(), value);
        at += value.size();
    }
}

std::string field(const json& body, const char* key) {
    auto it = body.find(key);
    return it != body.end() && it->is_string() ? it->get<std::string>() : "";
}

std::string device_name(const json& body) {
    const auto name = field(body, "name");
    constexpr auto error = "设备名称需要 1 至 40 个字符";
    // JSON parsing validated UTF-8. Match JS trim() and the form's UTF-16 maxlength.
    constexpr std::string_view spaces = " \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006"
                                       "\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff";
    size_t first = std::string::npos, last = 0, count = 0, length = 0;
    for (size_t i = 0; i < name.size();) {
        const unsigned char c = name[i];
        check(c >= 0x20, 400, error);
        const size_t bytes = c < 0x80 ? 1 : c < 0xe0 ? 2 : c < 0xf0 ? 3 : 4;
        bool space = spaces.find(std::string_view(name).substr(i, bytes)) != std::string_view::npos;
        if (!space && first == std::string::npos) first = i;
        if (first != std::string::npos) count += bytes == 4 ? 2 : 1;
        i += bytes;
        if (!space) { last = i; length = count; }
    }
    check(length > 0 && length <= 40, 400, error);
    return name.substr(first, last - first);
}

std::string base64(std::string_view bytes) {
    std::string encoded(4 * ((bytes.size() + 2) / 3) + 1, '\0');
    const auto n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(encoded.data()),
                                   reinterpret_cast<const unsigned char*>(bytes.data()),
                                   static_cast<int>(bytes.size()));
    if (n < 0) throw std::runtime_error("Base64 编码失败");
    encoded.resize(n);
    return encoded;
}

std::string token() {
    std::array<unsigned char, 32> bytes;
    if (RAND_bytes(bytes.data(), bytes.size()) != 1) throw std::runtime_error("生成会话失败");
    auto value = base64({reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    value.pop_back(); // 32 bytes have one padding character.
    std::replace(value.begin(), value.end(), '+', '-');
    std::replace(value.begin(), value.end(), '/', '_');
    return value;
}

using LoginKey = std::array<unsigned char, SHA256_DIGEST_LENGTH>;
LoginKey login_key(const std::string& username, const std::string& password) {
    const auto data = json::array({username, password}).dump();
    LoginKey key;
    if (!SHA256(reinterpret_cast<const unsigned char*>(data.data()), data.size(), key.data()))
        throw std::runtime_error("登录校验失败");
    return key;
}

std::string session_id(const Request& req) {
    constexpr std::string_view key = "__Host-session=";
    const auto cookies = req.get_header_value("Cookie");
    std::string_view rest(cookies);
    while (!rest.empty()) {
        auto pos = rest.find(';');
        auto part = rest.substr(0, pos);
        while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) part.remove_prefix(1);
        if (part.starts_with(key)) return std::string(part.substr(key.size()));
        if (pos == rest.npos) break;
        rest.remove_prefix(pos + 1);
    }
    return {};
}

class Sessions {
    using Clock = std::chrono::steady_clock;
    struct Attempts { Clock::time_point until; int count; };
    static constexpr auto ttl = 12h;
    const LoginKey admin;
    std::mutex mutex;
    std::unordered_map<std::string, Clock::time_point> sessions;
    std::unordered_map<std::string, Attempts> attempts;

    static void cookie(Response& res, const std::string& id) {
        const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(ttl).count();
        res.set_header("Set-Cookie", "__Host-session=" + id +
            "; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=" + std::to_string(id.empty() ? 0 : seconds));
    }

public:
    explicit Sessions(const Config& cfg) : admin(login_key(cfg.username, cfg.password)) {}

    void login(const std::string& ip, const std::string& old, const json& body, Response& res) {
        std::lock_guard lock(mutex);
        const auto now = Clock::now();
        std::erase_if(attempts, [now](const auto& a) { return a.second.until <= now; });
        std::erase_if(sessions, [now](const auto& s) { return s.second <= now; });
        constexpr auto limited = "尝试次数过多，请稍后重试";
        check(attempts.size() < 2000 || attempts.contains(ip), 429, limited);
        auto& attempt = attempts.try_emplace(ip, Attempts{now + 5min, 0}).first->second;
        check(attempt.count < 10, 429, limited);
        ++attempt.count;
        const auto supplied = login_key(field(body, "username"), field(body, "password"));
        check(CRYPTO_memcmp(admin.data(), supplied.data(), admin.size()) == 0, 401, "用户名或密码不正确");
        const auto id = token();
        attempts.erase(ip);
        sessions.erase(old);
        sessions.emplace(id, now + ttl);
        cookie(res, id);
    }

    void authorize(const std::string& id, bool logout, Response& res) {
        std::lock_guard lock(mutex);
        auto it = sessions.find(id);
        check(it != sessions.end() && it->second > Clock::now(), 401, "请先登录");
        if (logout) {
            sessions.erase(it);
            cookie(res, "");
        }
    }
};

std::string subscription(const Config& cfg, const json& device, const std::string& format) {
    const auto& host = cfg.host;
    const auto port = std::to_string(cfg.port);
    const auto secret = device.at("secret").get<std::string>();
    const bool udp = cfg.udp_enabled && device.at("udpEnabled").get<bool>();
    if (format == "shadowrocket") {
        return base64("trojan://" + secret + "@" + host + ":" + port + "?security=tls&sni=" + host +
                      "&allowInsecure=0&udp=" + (udp ? "1" : "0") + "#Zifeng");
    }
    return "mode: rule\n"
           "proxies:\n"
           "  - name: Zifeng\n"
           "    type: trojan\n"
           "    server: " + host + "\n"
           "    port: " + port + "\n"
           "    password: \"" + secret + "\"\n"
           "    sni: " + host + "\n"
           "    skip-cert-verify: false\n"
           "    udp: " + (udp ? "true" : "false") + "\n"
           "proxy-groups:\n"
           "  - name: Proxy\n"
           "    type: select\n"
           "    proxies: [Zifeng, DIRECT]\n"
           "rules:\n"
           "  - DOMAIN," + host + ",DIRECT\n"
           "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n"
           "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n"
           "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n"
           "  - MATCH,Proxy\n";
}

json read_json(const Request& req, const httplib::ContentReader& reader, const Config& cfg) {
    const auto type = lower(req.get_header_value("Content-Type"));
    check(req.get_header_value_count("Content-Type") == 1 &&
          (type == "application/json" || type.starts_with("application/json;")), 415);
    check(!req.has_header("Origin") || (req.get_header_value_count("Origin") == 1 &&
          req.get_header_value("Origin") == cfg.origin), 403);
    check(!req.has_header("Content-Encoding"), 415);
    if (req.has_header("Content-Length")) {
        check(req.get_header_value_count("Content-Length") == 1 && !req.has_header("Transfer-Encoding"));
        const auto len = req.get_header_value("Content-Length");
        size_t n = 0;
        const auto [p, ec] = std::from_chars(len.data(), len.data() + len.size(), n);
        check(ec == std::errc{} && p == len.data() + len.size());
        check(n <= max_body, 413);
    } else {
        check(req.get_header_value_count("Transfer-Encoding") == 1 &&
              lower(req.get_header_value("Transfer-Encoding")) == "chunked");
    }
    // cpp-httplib's payload_max_length alone doesn't cover chunked requests.
    std::string bytes;
    const bool ok = reader([&](const char* data, size_t size) {
        check(size <= max_body - bytes.size(), 413);
        bytes.append(data, size);
        return true;
    });
    check(ok);
    auto body = json::parse(bytes, nullptr, false);
    check(body.is_object());
    return body;
}

class Panel final : public Web {
    State& state;
    Relay& relay;
    const Config& cfg;
    Sessions sessions;
    Monitor monitor;
    std::mutex changes;
    std::atomic<int> speedtest_streams{0};
    std::array<char, 256 * 1024> random_chunk;
    std::string page = asset("public/index.html");
    const std::string css = asset("public/style.css"), script = asset("public/app.js");
    httplib::SSLServer server;
    std::latch ready{1};
    std::thread listener;

    void subscribe(const Request& req, Response& res) {
        const auto ua = lower(req.get_header_value("User-Agent"));
        const bool rocket = ua.find("shadowrocket") != ua.npos;
        const bool clash = ua.find("clash") != ua.npos || ua.find("mihomo") != ua.npos;
        const auto client = rocket ? "Shadowrocket" : clash ? "Clash" : "未知";
        auto format = req.get_param_value("format");
        if (format.empty()) format = rocket ? "shadowrocket" : "clash";
        check(format == "clash" || format == "shadowrocket");
        const auto device = state.storage.subscription(req.path.substr(5), client);
        check(!device.is_null(), 404, "不存在");
        res.set_header("Subscription-Userinfo", "upload=" + device.at("up").dump() +
                       "; download=" + device.at("down").dump());
        res.set_content(subscription(cfg, device, format), "text/plain; charset=utf-8");
        state.log("access", "更新订阅", client_ip(req), device.at("id").get<int64_t>(), format);
    }

    json overview() {
        auto devices = state.storage.devices();
        uint64_t up = 0, down = 0, udp_up = 0, udp_down = 0;
        for (auto& d : devices) {
            d["url"] = cfg.origin + "/sub/" + d.at("link").get<std::string>();
            d.erase("link");
            up += d.at("up").get<uint64_t>();
            down += d.at("down").get<uint64_t>();
            udp_up += d.at("udpUp").get<uint64_t>();
            udp_down += d.at("udpDown").get<uint64_t>();
        }
        json data = {{"up", up}, {"down", down}, {"udpEnabled", cfg.udp_enabled},
                     {"udpUp", udp_up}, {"udpDown", udp_down}};
        data["server"] = monitor.snapshot();
        data["devices"] = std::move(devices);
        return data;
    }

    void speedtest_download(const Request& req, Response& res) {
        size_t mb = 8;
        if (req.has_param("mb")) {
            const auto raw = req.get_param_value("mb");
            const auto [p, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), mb);
            check(ec == std::errc{} && p == raw.data() + raw.size() && mb >= 1 && mb <= max_download_mb);
        }
        auto slot = std::make_shared<StreamSlot>(speedtest_streams);
        const size_t total = mb * 1024 * 1024;
        res.set_header("Cache-Control", "no-store, no-transform");
        res.set_content_provider(
            total, "application/octet-stream",
            [this](size_t offset, size_t length, httplib::DataSink& sink) {
                const size_t pos = offset % random_chunk.size();
                const size_t n = std::min({length, random_chunk.size() - pos, size_t(65536)});
                return sink.write(random_chunk.data() + pos, n);
            },
            [slot](bool) {});
    }

    void speedtest_upload(const Request& req, Response& res, const httplib::ContentReader& reader) {
        check(!req.has_header("Origin") || (req.get_header_value_count("Origin") == 1 &&
              req.get_header_value("Origin") == cfg.origin), 403);
        sessions.authorize(session_id(req), false, res);
        check(!req.has_header("Content-Encoding"), 415);
        if (req.has_header("Content-Length")) {
            check(req.get_header_value_count("Content-Length") == 1 && !req.has_header("Transfer-Encoding"));
            const auto len = req.get_header_value("Content-Length");
            size_t n = 0;
            const auto [p, ec] = std::from_chars(len.data(), len.data() + len.size(), n);
            check(ec == std::errc{} && p == len.data() + len.size());
            check(n <= max_upload, 413);
        } else {
            check(req.get_header_value_count("Transfer-Encoding") == 1 &&
                  lower(req.get_header_value("Transfer-Encoding")) == "chunked");
        }
        StreamSlot slot(speedtest_streams);
        size_t received = 0;
        const bool ok = reader([&](const char*, size_t size) {
            check(size <= max_upload - received, 413);
            received += size;
            return true;
        });
        check(ok);
        send(res, {{"ok", true}, {"bytes", received}});
    }

    void get(const Request& req, Response& res, std::string_view path) {
        if (path.empty() || path == "/") {
            state.log("access", "访问管理页", client_ip(req));
            res.set_content(page, "text/html; charset=utf-8");
        } else if (path == "/style.css") {
            res.set_content(css, "text/css; charset=utf-8");
        } else if (path == "/app.js") {
            res.set_content(script, "text/javascript; charset=utf-8");
        } else {
            check(path.starts_with("/api/"), 404, "不存在");
            sessions.authorize(session_id(req), false, res);
            if (path == "/api/me") return send(res, overview());
            if (path == "/api/speedtest/ping") return send(res, {{"ok", true}});
            if (path == "/api/speedtest/download") return speedtest_download(req, res);
            check(path == "/api/logs", 405);
            try {
                send(res, state.logs.query({req.params.begin(), req.params.end()}));
            } catch (const std::invalid_argument&) {
                throw HttpError{400, "日志筛选参数无效"};
            }
        }
    }

    void mutate(const std::string& ip, const json& body, bool add) {
        // Serialize the state change, revocation and audit event, not the HTTP I/O.
        std::lock_guard lock(changes);
        if (add) {
            const auto id = state.storage.add(device_name(body));
            state.log("access", "添加设备", ip, id);
            return;
        }
        check(body.contains("id") && body.at("id").is_number());
        const double number = body.at("id").get<double>();
        check(std::abs(number) <= 9007199254740991.0 && std::trunc(number) == number);
        const auto id = static_cast<int64_t>(number);
        const auto action = field(body, "action");
        std::string name, event;
        bool enabled = false;
        if (action == "udp") {
            check(cfg.udp_enabled && body.contains("enabled") && body.at("enabled").is_boolean());
            enabled = body.at("enabled").get<bool>();
            event = enabled ? "启用 UDP" : "禁用 UDP";
        } else if (action == "rename") {
            name = device_name(body);
            event = "重命名设备";
        } else if (action == "rotate") {
            event = "重置订阅";
        } else {
            check(action == "toggle");
            for (const auto& d : state.storage.devices()) {
                if (d.at("id") == id) {
                    event = d.at("enabled").get<bool>() ? "禁用设备" : "启用设备";
                    break;
                }
            }
        }
        state.storage.change(id, action, name, enabled);
        if (action == "udp" && !enabled) relay.disconnect(id, true);
        if (action == "toggle" || action == "rotate") relay.disconnect(id);
        state.log("access", event, ip, id);
    }

    void post(const Request& req, Response& res, const httplib::ContentReader& reader) {
        const auto path = std::string_view(req.path).substr(cfg.prefix.size());
        if (path == "/api/speedtest/upload") return speedtest_upload(req, res, reader);
        const auto ip = client_ip(req);
        const auto id = session_id(req);
        const auto body = read_json(req, reader, cfg);
        if (path == "/api/login") {
            try {
                sessions.login(ip, id, body, res);
            } catch (const HttpError& e) {
                state.log("access", e.status == 429 ? "登录请求过于频繁" : "登录失败", ip, 0, {}, "warn");
                throw;
            }
            state.log("access", "登录成功", ip);
        } else {
            sessions.authorize(id, path == "/api/logout", res);
            if (path == "/api/logout") {
                state.log("access", "退出登录", ip);
            } else if (path == "/api/logs/clear") {
                check(body.contains("confirm") && body.at("confirm") == true);
                try { state.logs.clear(ip); }
                catch (const std::invalid_argument&) { throw HttpError{400, "日志已关闭"}; }
            } else {
                check(path == "/api/devices" || path == "/api/device", 404, "不存在");
                try { mutate(ip, body, path == "/api/devices"); }
                catch (const std::invalid_argument&) { throw HttpError{409, "设备名称已存在"}; }
                catch (const std::out_of_range&) { throw HttpError{404, "设备不存在"}; }
            }
        }
        send(res, {{"ok", true}});
    }

    void configure() {
        server.set_default_headers({
            {"Cache-Control", "no-store"}, {"X-Content-Type-Options", "nosniff"},
            {"Referrer-Policy", "no-referrer"},
            {"Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; "
                                        "frame-ancestors 'none'; form-action 'self'"}
        });
        server.set_read_timeout(30).set_write_timeout(30).set_payload_max_length(max_upload);
        // Early rejections may leave a request body unread. Never reuse that connection.
        server.set_keep_alive_max_count(1);
        server.set_pre_routing_handler([this](const Request& req, Response& res) {
            using Result = httplib::Server::HandlerResponse;
            if (req.has_header("Range")) {
                res.status = 416;
                return Result::Handled;
            }
            if (req.method == "GET" && req.path.starts_with("/sub/")) {
                subscribe(req, res);
                return Result::Handled;
            }
            std::string_view path(req.path);
            check(path.starts_with(cfg.prefix), 404, "不存在");
            path.remove_prefix(cfg.prefix.size());
            if (req.method == "GET") {
                get(req, res, path);
                return Result::Handled;
            }
            check(path.starts_with("/api/"), 404, "不存在");
            check(req.method == "POST", 415);
            // Don't let unmatched POSTs fall back to the library's buffered body reader.
            check(path == "/api/login" || path == "/api/logout" || path == "/api/devices" ||
                  path == "/api/device" || path == "/api/logs/clear" || path == "/api/speedtest/upload", 404, "不存在");
            return Result::Unhandled;
        });
        server.Post(cfg.prefix + "/api/[a-z/]{1,32}",
            [this](const Request& req, Response& res, const httplib::ContentReader& reader) {
                post(req, res, reader);
            });
        server.set_exception_handler([this](const Request& req, Response& res, std::exception_ptr ep) {
            try { std::rethrow_exception(ep); }
            catch (const HttpError& e) { send(res, {{"error", e.message}}, e.status); }
            catch (...) {
                state.log("error", "网页服务异常", client_ip(req), 0, {}, "error");
                send(res, {{"error", "服务异常"}}, 500);
            }
        });
        server.set_error_handler([](const Request&, Response& res) {
            if (res.body.empty() && res.status != 416)
                send(res, {{"error", res.status == 404 ? "不存在" : "请求参数错误"}}, res.status);
        });
    }

public:
    Panel(State& s, Relay& r) : state(s), relay(r), cfg(s.cfg), sessions(cfg),
                              server(cfg.cert.c_str(), cfg.key.c_str()) {
        if (!server.is_valid() || !SSL_CTX_set_min_proto_version(server.ssl_context(), TLS1_2_VERSION) ||
            SSL_CTX_check_private_key(server.ssl_context()) != 1) throw std::runtime_error("HTTPS 证书或私钥无效");
        if (RAND_bytes(reinterpret_cast<unsigned char*>(random_chunk.data()),
                       static_cast<int>(random_chunk.size())) != 1) throw std::runtime_error("初始化测速缓冲区失败");
        replace_all(page, "{{ORIGIN}}", cfg.origin);
        replace_all(page, "{{PREFIX}}", cfg.prefix);
        configure();
        // Do not share the listening port with another process via SO_REUSEPORT.
        server.set_socket_options([](socket_t fd) {
            int yes = 1;
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        });
        // listen_after_bind marks the server running before constructing its pool.
        // Wait for that point so an immediate stop() cannot miss the listener.
        server.new_task_queue = [this] {
            auto* pool = new httplib::ThreadPool(8);
            ready.count_down();
            return pool;
        };
    }

    void start() {
        const bool bound = cfg.test_loopback ? server.bind_to_port("127.0.0.1", cfg.web_port) :
            server.bind_to_port("::", cfg.web_port) || server.bind_to_port("0.0.0.0", cfg.web_port);
        if (!bound) {
            state.log("error", "HTTPS 监听异常", {}, 0, {}, "error");
            throw std::runtime_error("HTTPS 端口绑定失败");
        }
        listener = std::thread([this] {
            try { if (server.listen_after_bind()) return; }
            catch (...) { /* Don't disclose internal exception messages. */ }
            if (!ready.try_wait()) ready.count_down();
            state.log("error", "HTTPS 监听异常", {}, 0, {}, "error");
        });
        ready.wait();
        if (!server.is_running()) throw std::runtime_error("HTTPS 监听失败");
    }

    void stop() override {
        if (listener.joinable()) {
            server.stop();
            listener.join();
        }
    }
    ~Panel() override { stop(); }
};
} // namespace

std::shared_ptr<Web> start_web(State& state, Relay& relay) {
    auto web = std::make_shared<Panel>(state, relay);
    web->start();
    return web;
}
