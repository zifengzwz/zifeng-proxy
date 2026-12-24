#include "logs.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <limits>
#include <mutex>
#include <regex>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {
namespace fs = std::filesystem;
using json = nlohmann::json;
using namespace std::chrono;
using namespace std::string_view_literals;

constexpr std::array types = {"system"sv, "access"sv, "proxy"sv, "error"sv};
constexpr std::array levels = {"info"sv, "warn"sv, "error"sv};
constexpr int64_t max_timestamp = 8640000000000000LL;
constexpr int64_t last_utc_day_ms = 253402300799999LL; // 9999-12-31T23:59:59.999Z
constexpr size_t max_line = 8192, batch_size = 256, queue_limit = 2048;

int64_t now_ms() {
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::string utc_day(int64_t ms) {
    const year_month_day d{floor<days>(sys_time<milliseconds>{milliseconds{ms}})};
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04d-%02u-%02u", int(d.year()), unsigned(d.month()), unsigned(d.day()));
    return buf;
}

struct File {
    fs::path path;
    std::string type, date;
    uint64_t part = 0;
};

// Only files owned by this naming scheme participate in cleanup or rotation.
template<class Visit>
void each_file(const fs::path& dir, Visit visit) {
    static const std::regex pattern(R"(^(system|access|proxy|error)-(\d{4}-\d\d-\d\d)(?:\.(\d+))?\.log$)");
    for (const auto& entry : fs::directory_iterator(dir)) {
        const auto name = entry.path().filename().string();
        std::smatch m;
        if (!std::regex_match(name, m, pattern) || !fs::is_regular_file(entry.symlink_status())) continue;
        const auto part = m[3].str();
        uint64_t number = 0;
        if (!part.empty() && std::from_chars(part.data(), part.data() + part.size(), number).ec != std::errc{}) continue;
        visit(File{entry.path(), m[1].str(), m[2].str(), number});
    }
}

uintmax_t existing_size(const fs::path& path) {
    const auto status = fs::symlink_status(path);
    if (!fs::exists(status)) return 0;
    if (!fs::is_regular_file(status) || fs::hard_link_count(path) != 1)
        throw std::runtime_error("日志文件类型无效");
    return fs::file_size(path);
}

void append(const fs::path& path, std::string& data) {
    if (data.empty()) return;
    std::ofstream out;
    out.exceptions(std::ios::failbit | std::ios::badbit);
    out.open(path, std::ios::binary | std::ios::app);
    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write);
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    out.close();
    data.clear();
}

struct Record {
    int64_t time, id;
    std::string event, ip, device, detail, level;
};

std::string encode(std::string_view type, const Record& r) {
    json row = {{"time", r.time}, {"type", type}, {"level", r.level}, {"event", r.event}};
    if (!r.ip.empty()) row["ip"] = r.ip;
    if (r.id > 0) row["deviceId"] = r.id;
    if (!r.device.empty()) row["device"] = r.device;
    if (!r.detail.empty()) row["detail"] = r.detail;
    auto line = row.dump(-1, ' ', false, json::error_handler_t::replace);
    if (line.size() > max_line) { // JSON control-character escaping can expand a field sixfold.
        row.erase("detail");
        row["event"] = r.event.substr(0, 256);
        line = row.dump(-1, ' ', false, json::error_handler_t::replace);
    }
    line += '\n';
    return line;
}

// Reassemble bytes before decoding UTF-8. Discard an entire oversized line,
// including any fragments that cross a block boundary.
template<class Visit>
void reverse_lines(const fs::path& path, const std::atomic<uint64_t>& generation, uint64_t version, Visit visit) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in && !fs::exists(path)) return;
    in.exceptions(std::ios::failbit | std::ios::badbit);
    std::streamoff end = in.tellg();
    std::array<char, 65536> block;
    std::string tail;
    bool oversize = false;
    while (end > 0 && generation == version) {
        const auto size = std::min<std::streamoff>(end, block.size());
        end -= size;
        in.seekg(end);
        in.read(block.data(), size);
        std::string_view chunk(block.data(), static_cast<size_t>(size));
        while (!chunk.empty()) {
            const auto newline = chunk.rfind('\n');
            const auto bytes = chunk.substr(newline == chunk.npos ? 0 : newline + 1);
            if (bytes.size() + tail.size() > max_line) oversize = true;
            if (!oversize) tail.insert(0, bytes);
            if (newline == chunk.npos) break;
            if (!oversize && !tail.empty() && !visit(tail)) return;
            oversize = false;
            tail.clear();
            chunk = chunk.substr(0, newline);
        }
    }
    if (!oversize && !tail.empty() && generation == version) visit(tail);
}

std::string lower(std::string text) {
    for (char& c : text) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return text;
}

[[noreturn]] void bad_filter() { throw std::invalid_argument("日志筛选参数无效"); }

int64_t timestamp(std::string_view value, int64_t fallback) {
    if (value.empty()) return fallback;
    int64_t n = 0;
    const auto end = value.data() + value.size();
    const auto result = std::from_chars(value.data(), end, n);
    if (result.ec != std::errc{} || result.ptr != end || n < 0 || n > max_timestamp) bad_filter();
    return n;
}

struct Filter {
    std::string type, device, ip;
    int64_t from, to;

    explicit Filter(const std::map<std::string, std::string>& params) {
        auto get = [&](const char* key) {
            auto it = params.find(key);
            return it == params.end() ? std::string{} : it->second;
        };
        type = get("type");
        if (!type.empty() && std::find(types.begin(), types.end(), type) == types.end()) bad_filter();
        device = lower(get("device"));
        ip = get("ip");
        from = timestamp(get("from"), 0);
        to = timestamp(get("to"), max_timestamp);
        if (from > to) bad_filter();
    }

    bool matches(const json& row, std::string_view category) const {
        if (!row.is_object() || !row.contains("type") || row.at("type") != category ||
            !row.contains("time") || !row.at("time").is_number()) return false;
        const double time = row.at("time").get<double>();
        if (time < from || time > to) return false;
        if (!ip.empty() && (!row.contains("ip") || !row.at("ip").is_string() ||
            row.at("ip").get_ref<const std::string&>().find(ip) == std::string::npos)) return false;
        if (device.empty()) return true;
        if (row.contains("deviceId") && row.at("deviceId").is_number_integer() && row.at("deviceId").dump() == device)
            return true;
        return row.contains("device") && row.at("device").is_string() &&
            lower(row.at("device").get<std::string>()).find(device) != std::string::npos;
    }
};
} // namespace

struct Logs::Impl {
    const LogConfig config;
    const int threshold;
    const fs::path dir;
    using Pending = std::array<std::vector<Record>, types.size()>;
    Pending pending;
    size_t count = 0;
    bool stop = false;
    std::mutex queue_mutex, disk_mutex;
    std::condition_variable ready, space;
    std::array<File, types.size()> current;
    std::atomic<uint64_t> generation{0};
    steady_clock::time_point last_warning{};
    std::thread worker;

    explicit Impl(const LogConfig& cfg)
        : config(cfg), threshold(static_cast<int>(std::find(levels.begin(), levels.end(), cfg.level) - levels.begin())),
          dir(cfg.enabled && !cfg.dir.empty() ? fs::absolute(cfg.dir) : fs::path{}) {
        if (threshold == int(levels.size()) || cfg.dir.find_first_not_of(" \t\r\n") == std::string::npos)
            throw std::invalid_argument("检查 LOG_ENABLED、LOG_DIR、LOG_LEVEL 配置");
        if (cfg.retention < 1 || cfg.retention > 365) throw std::invalid_argument("LOG_RETENTION_DAYS 必须为 1–365 的整数");
        if (cfg.max_mb < 1 || cfg.max_mb > 512) throw std::invalid_argument("LOG_MAX_SIZE_MB 必须为 1–512 的整数");
        if (!cfg.enabled) return;
        if (fs::create_directories(dir)) fs::permissions(dir, fs::perms::owner_all);
        prune();
        worker = std::thread([this] { run(); });
    }

    ~Impl() {
        if (!worker.joinable()) return;
        {
            std::lock_guard lock(queue_mutex);
            stop = true;
        }
        ready.notify_one();
        worker.join();
    }

    void prune() const {
        const auto first = utc_day(now_ms() - (config.retention - 1) * 86400000LL);
        each_file(dir, [&](const File& file) { if (file.date < first) fs::remove(file.path); });
    }

    File latest(std::string_view type, const std::string& date) const {
        const std::string prefix = std::string(type) + '-' + date;
        File last{dir / (prefix + ".log"), std::string(type), date};
        each_file(dir, [&](const File& f) {
            if (f.type == type && f.date == date && f.part > last.part) last = f;
        });
        return last;
    }

    void write_batch(size_t index, const std::vector<Record>& records) {
        const uintmax_t limit = uintmax_t(config.max_mb) * 1024 * 1024;
        auto& file = current[index];
        std::string batch;
        uintmax_t size = 0;
        for (const auto& record : records) {
            auto line = encode(types[index], record);
            const auto date = utc_day(record.time);
            if (file.date != date) {
                append(file.path, batch);
                file = latest(types[index], date);
            }
            if (batch.empty()) size = existing_size(file.path);
            if (size + line.size() > limit) {
                append(file.path, batch);
                if (file.part == std::numeric_limits<uint64_t>::max()) throw std::runtime_error("日志分卷已满");
                file.path = dir / (file.type + '-' + date + '.' + std::to_string(++file.part) + ".log");
                if (existing_size(file.path)) throw std::runtime_error("日志分卷冲突");
                size = 0;
            }
            batch += line;
            size += line.size();
        }
        append(file.path, batch);
    }

    // Lock order is disk -> queue. Producers never hold the disk lock; swap
    // out a bounded batch so that slow writes do not monopolize the queue.
    void drain_locked() {
        Pending batch;
        {
            std::lock_guard lock(queue_mutex);
            if (!count) return;
            batch.swap(pending);
            count = 0;
        }
        space.notify_all();
        for (size_t i = 0; i < batch.size(); ++i) {
            if (batch[i].empty()) continue;
            try { write_batch(i, batch[i]); }
            catch (const std::exception&) {
                current[i] = {};
                auto now = steady_clock::now();
                if (last_warning == steady_clock::time_point{} || now - last_warning >= minutes(1)) {
                    std::fputs("日志写入失败\n", stderr);
                    last_warning = now;
                }
            }
        }
    }

    void run() {
        auto cleanup = steady_clock::now() + hours(1);
        for (;;) {
            bool quitting;
            {
                std::unique_lock lock(queue_mutex);
                ready.wait_for(lock, milliseconds(500), [&] { return stop || count >= batch_size; });
                quitting = stop;
            }
            std::lock_guard lock(disk_mutex);
            drain_locked();
            if (quitting) return;
            if (steady_clock::now() >= cleanup) {
                try { prune(); }
                catch (const std::exception&) { std::fputs("日志清理失败\n", stderr); }
                cleanup = steady_clock::now() + hours(1);
            }
        }
    }
};

Logs::Logs(const LogConfig& config) : impl_(std::make_unique<Impl>(config)) {}
Logs::~Logs() = default;

void Logs::write(std::string type, std::string event, std::string ip, int64_t id,
                 std::string device, std::string detail, std::string level) {
    auto& s = *impl_;
    if (!s.config.enabled) return;
    const auto category = std::find(types.begin(), types.end(), type);
    const auto severity = std::find(levels.begin(), levels.end(), level);
    if (category == types.end() || severity == levels.end() || severity - levels.begin() < s.threshold) return;
    Record r{0, id, event.substr(0, 1024), ip.substr(0, 64), device.substr(0, 256), detail.substr(0, 4096), level};
    for (auto* field : {&r.event, &r.detail, &r.device}) {
        if (field->find("://") != std::string::npos || field->find("/sub/") != std::string::npos)
            *field = "[已隐藏]";
    }
    std::unique_lock lock(s.queue_mutex);
    s.space.wait(lock, [&] { return s.count < queue_limit; });
    r.time = now_ms();
    s.pending[category - types.begin()].push_back(std::move(r));
    if (++s.count == batch_size) s.ready.notify_one();
}

void Logs::flush() {
    auto& s = *impl_;
    if (!s.config.enabled) return;
    std::lock_guard lock(s.disk_mutex);
    s.drain_locked();
}

void Logs::clear(const std::string& ip) {
    auto& s = *impl_;
    if (!s.config.enabled) throw std::invalid_argument("日志已关闭");
    std::lock_guard lock(s.disk_mutex);
    {
        std::lock_guard queue(s.queue_mutex);
        ++s.generation;
        s.pending = {};
        s.count = 0;
    }
    s.space.notify_all();
    s.current = {};
    each_file(s.dir, [](const File& file) { fs::remove(file.path); });
    // Synchronous, independent of the configured log level.
    s.write_batch(0, {{now_ms(), 0, "管理员清空日志", ip.substr(0, 64), {}, {}, "warn"}});
}

json Logs::query(const std::map<std::string, std::string>& params) {
    auto& s = *impl_;
    Filter filter(params);
    json result = {{"enabled", s.config.enabled}, {"retention", s.config.retention}, {"entries", json::array()}};
    if (!s.config.enabled || filter.from > last_utc_day_ms) return result;
    const auto first = utc_day(filter.from), last = utc_day(std::min(filter.to, last_utc_day_ms));
    uint64_t version;
    std::vector<File> files;
    {
        std::lock_guard lock(s.disk_mutex);
        s.drain_locked();
        version = s.generation;
        each_file(s.dir, [&](File file) {
            if (file.date >= first && file.date <= last && (filter.type.empty() || file.type == filter.type))
                files.push_back(std::move(file));
        });
    }
    std::sort(files.begin(), files.end(), [](const File& a, const File& b) {
        return a.date != b.date ? a.date > b.date : a.part > b.part;
    });
    // Query without holding the I/O lock. A concurrent clear invalidates even
    // rows already read through an open descriptor for an unlinked file.
    json::array_t rows;
    for (auto type : types) {
        size_t found = 0;
        for (const auto& file : files) {
            if (version != s.generation) return result;
            if (file.type != type) continue;
            reverse_lines(file.path, s.generation, version, [&](const std::string& line) {
                auto row = json::parse(line, nullptr, false);
                if (filter.matches(row, type)) {
                    rows.push_back(std::move(row));
                    ++found;
                }
                return found < 200;
            });
            if (found >= 200) break;
        }
    }
    std::stable_sort(rows.begin(), rows.end(), [](const json& a, const json& b) { return a.at("time") > b.at("time"); });
    if (rows.size() > 200) rows.resize(200);
    if (version == s.generation) result["entries"] = std::move(rows);
    return result;
}
