#include "storage.hpp"

#include <algorithm>
#include <chrono>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>
#include <utility>
#include <vector>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sqlite3.h>

namespace {
using nlohmann::json;

void check(sqlite3* db, int result) {
    if (result != SQLITE_OK) throw std::runtime_error(sqlite3_errmsg(db));
}

void exec(sqlite3* db, const char* sql) {
    check(db, sqlite3_exec(db, sql, nullptr, nullptr, nullptr));
}

struct Transaction {
    sqlite3* db;
    bool active = true;
    explicit Transaction(sqlite3* db) : db(db) { exec(db, "BEGIN IMMEDIATE"); }
    void commit() {
        exec(db, "COMMIT");
        active = false;
    }
    ~Transaction() {
        if (active) sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
    }
};

class Statement {
    sqlite3* db_;
    sqlite3_stmt* stmt_ = nullptr;

public:
    Statement(sqlite3* db, const char* sql) : db_(db) {
        check(db, sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr));
    }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    ~Statement() { sqlite3_finalize(stmt_); }

    void bind(int i, const std::string& value) {
        check(db_, sqlite3_bind_text64(stmt_, i, value.data(), value.size(), SQLITE_TRANSIENT, SQLITE_UTF8));
    }
    void bind(int i, int64_t value) { check(db_, sqlite3_bind_int64(stmt_, i, value)); }
    bool step() {
        int rc = sqlite3_step(stmt_);
        if (rc == SQLITE_ROW) return true;
        if (rc != SQLITE_DONE) throw std::runtime_error(sqlite3_errmsg(db_));
        return false;
    }
    void reset() { check(db_, sqlite3_reset(stmt_)); }
    int64_t number(int i) const { return sqlite3_column_int64(stmt_, i); }
    std::string text(int i) const {
        auto* p = reinterpret_cast<const char*>(sqlite3_column_text(stmt_, i));
        return p ? std::string(p, sqlite3_column_bytes(stmt_, i)) : std::string();
    }
};

std::string token() {
    unsigned char bytes[32], encoded[45];
    if (RAND_bytes(bytes, sizeof(bytes)) != 1 || EVP_EncodeBlock(encoded, bytes, sizeof(bytes)) != 44)
        throw std::runtime_error("生成设备密钥失败");
    std::string result(reinterpret_cast<char*>(encoded), 43); // base64url without '='
    std::replace(result.begin(), result.end(), '+', '-');
    std::replace(result.begin(), result.end(), '/', '_');
    return result;
}

std::string digest(const std::string& secret) {
    unsigned char bytes[EVP_MAX_MD_SIZE];
    unsigned int size = 0;
    if (EVP_Digest(secret.data(), secret.size(), bytes, &size, EVP_sha224(), nullptr) != 1 || size != 28)
        throw std::runtime_error("生成设备凭据失败");
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(56);
    for (unsigned i = 0; i < size; ++i) {
        result += hex[bytes[i] >> 4];
        result += hex[bytes[i] & 15];
    }
    return result;
}

struct Credentials {
    std::string link = token(), secret = token(), credential = digest(secret);
    void bind(Statement& sql, int first) const {
        sql.bind(first, link);
        sql.bind(first + 1, secret);
        sql.bind(first + 2, credential);
    }
};

bool hasColumn(sqlite3* db, const char* pragma, const char* name) {
    Statement columns(db, pragma);
    while (columns.step()) if (columns.text(1) == name) return true;
    return false;
}

void initialize(sqlite3* db) {
    exec(db, "PRAGMA journal_mode=WAL");
    Transaction tx(db);
    bool legacy = hasColumn(db, "PRAGMA table_info(settings)", "link");
    if (legacy) exec(db, "ALTER TABLE devices RENAME TO legacy_ips;"
                         "ALTER TABLE settings RENAME TO legacy_settings");
    exec(db, R"(
        CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1),hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE COLLATE NOCASE,
            link TEXT UNIQUE NOT NULL,secret TEXT NOT NULL,credential TEXT UNIQUE NOT NULL,
            enabled INTEGER DEFAULT 1,ip TEXT DEFAULT '',client TEXT DEFAULT '',
            up INTEGER DEFAULT 0,down INTEGER DEFAULT 0,last INTEGER DEFAULT 0);
    )");
    for (const char* col : {"udpEnabled", "udpUp", "udpDown"}) {
        if (hasColumn(db, "PRAGMA table_info(devices)", col)) continue;
        auto sql = std::string("ALTER TABLE devices ADD COLUMN ") + col + " INTEGER NOT NULL DEFAULT "
                   + (std::string_view(col) == "udpEnabled" ? "1" : "0");
        exec(db, sql.c_str());
    }
    if (legacy) {
        exec(db, "INSERT INTO settings SELECT id,hash FROM legacy_settings; DROP TABLE legacy_settings");
        Statement sql(db, R"(
            INSERT INTO devices(name,link,secret,credential,enabled,up,down,last)
            SELECT '旧版共享流量',?,?,?,0,SUM(up),SUM(down),COALESCE(MAX(last),0)
            FROM legacy_ips HAVING COUNT(*)>0
        )");
        Credentials{}.bind(sql, 1);
        sql.step();
    }
    tx.commit();
}

struct Snapshot {
    int64_t tcpUp = 0, tcpDown = 0, udpUp = 0, udpDown = 0, last = 0;
    std::string ip;
    bool operator==(const Snapshot&) const = default;
};
} // namespace

// All credential generations for an id feed the same monotonic counters. Keep
// TCP and UDP separate so a concurrent snapshot always includes UDP in totals.
struct Device::Usage {
    std::atomic<int64_t> tcpUp{0}, tcpDown{0}, udpUp{0}, udpDown{0}, last{0};
    std::mutex mutex;
    std::string ip;

    void touch() {
        using namespace std::chrono;
        auto now = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
        int64_t old = last.load(std::memory_order_relaxed);
        while (old < now && !last.compare_exchange_weak(old, now, std::memory_order_relaxed)) {}
    }
    Snapshot snapshot() {
        std::lock_guard lock(mutex);
        return {tcpUp.load(), tcpDown.load(), udpUp.load(), udpDown.load(), last.load(), ip};
    }
};

Device::Device(int64_t id, bool enabled, bool udpEnabled)
    : id(id), enabled(enabled), udpEnabled(udpEnabled), usage_(std::make_shared<Usage>()) {}

void Device::seen(std::string ip) {
    std::lock_guard lock(usage_->mutex);
    usage_->ip = std::move(ip);
    usage_->touch();
}

void Device::count(bool udp, bool upload, size_t n) {
    auto& u = *usage_;
    auto& counter = udp ? (upload ? u.udpUp : u.udpDown) : (upload ? u.tcpUp : u.tcpDown);
    counter.fetch_add(static_cast<int64_t>(n), std::memory_order_relaxed);
    u.touch();
}

struct Storage::Impl {
    struct Entry {
        std::string name, credential;
        std::shared_ptr<Device> device;
        Snapshot saved;
    };

    // Management operations serialize on dbMutex. Index writers also lock
    // indexMutex, but never across SQLite I/O: the relay only needs this lock.
    std::mutex dbMutex;
    std::shared_mutex indexMutex;
    std::map<int64_t, Entry> entries;
    std::map<std::string, std::shared_ptr<Device>, std::less<>> auth;
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db{nullptr, sqlite3_close};

    explicit Impl(const std::string& file) {
        sqlite3* conn = nullptr;
        int rc = sqlite3_open(file.c_str(), &conn);
        db.reset(conn);
        check(conn, rc);
        check(conn, sqlite3_busy_timeout(conn, 5000));
        initialize(conn);
        Statement rows(conn, "SELECT id,name,credential,enabled,udpEnabled FROM devices");
        while (rows.step()) {
            auto dev = std::make_shared<Device>(rows.number(0), rows.number(3) == 1, rows.number(4) != 0);
            insert(rows.text(1), rows.text(2), dev);
        }
    }

    void insert(const std::string& name, const std::string& credential, const std::shared_ptr<Device>& dev) {
        entries.emplace(dev->id, Entry{name, credential, dev, {}});
        auth.emplace(credential, dev);
    }

    Entry& lookup(int64_t id) {
        auto it = entries.find(id);
        if (it == entries.end()) throw std::out_of_range("设备不存在");
        return it->second;
    }

    void flushLocked() {
        std::vector<std::pair<Entry*, Snapshot>> pending;
        for (auto& [id, entry] : entries) {
            auto current = entry.device->usage_->snapshot();
            if (current != entry.saved) pending.emplace_back(&entry, std::move(current));
        }
        if (pending.empty()) return;

        Transaction tx(db.get());
        Statement sql(db.get(), R"(
            UPDATE devices SET up=up+?,down=down+?,udpUp=udpUp+?,udpDown=udpDown+?,
                last=max(last,?),ip=coalesce(nullif(?,''),ip) WHERE id=?
        )");
        for (auto& [entry, current] : pending) {
            const Snapshot& old = entry->saved;
            auto udpUp = current.udpUp - old.udpUp, udpDown = current.udpDown - old.udpDown;
            sql.bind(1, current.tcpUp - old.tcpUp + udpUp);
            sql.bind(2, current.tcpDown - old.tcpDown + udpDown);
            sql.bind(3, udpUp);
            sql.bind(4, udpDown);
            sql.bind(5, current.last);
            sql.bind(6, current.ip);
            sql.bind(7, entry->device->id);
            sql.step();
            sql.reset();
        }
        tx.commit();
        // Only advance the watermark on commit; failures and racing increments
        // remain available to the next flush without draining atomic counters.
        for (auto& [entry, current] : pending) entry->saved = std::move(current);
    }
};

Storage::Storage(const std::string& file) : impl_(std::make_unique<Impl>(file)) {}
Storage::~Storage() {
    try { flush(); } catch (...) {} // Shutdown callers can explicitly flush to report errors.
}

std::shared_ptr<Device> Storage::authenticate(std::string_view hex_sha224, bool udp) {
    if (hex_sha224.size() != 56) return {};
    std::shared_lock lock(impl_->indexMutex);
    auto it = impl_->auth.find(hex_sha224);
    if (it == impl_->auth.end()) return {};
    const auto& dev = it->second;
    if (!dev->enabled || (udp && !dev->udpEnabled)) return {};
    return dev;
}

std::string Storage::name(int64_t id) {
    std::shared_lock lock(impl_->indexMutex);
    return impl_->lookup(id).name;
}

void Storage::flush() {
    std::lock_guard lock(impl_->dbMutex);
    impl_->flushLocked();
}

json Storage::devices() {
    std::lock_guard lock(impl_->dbMutex);
    impl_->flushLocked();
    Statement rows(impl_->db.get(), R"(
        SELECT id,name,ip,client,enabled,up,down,udpEnabled,udpUp,udpDown,last,link
        FROM devices ORDER BY id DESC
    )");
    json result = json::array();
    while (rows.step()) {
        auto id = rows.number(0);
        const auto& dev = impl_->lookup(id).device;
        result.push_back({{"id", id}, {"name", rows.text(1)}, {"ip", rows.text(2)},
                          {"client", rows.text(3)}, {"enabled", rows.number(4) != 0},
                          {"up", rows.number(5)}, {"down", rows.number(6)},
                          {"udpEnabled", rows.number(7) != 0}, {"udpUp", rows.number(8)},
                          {"udpDown", rows.number(9)}, {"last", rows.number(10)}, {"link", rows.text(11)},
                          {"online", dev->online.load()}, {"udpOnline", dev->udpOnline.load()}});
    }
    return result;
}

json Storage::subscription(const std::string& link, const std::string& client) {
    std::lock_guard lock(impl_->dbMutex);
    auto db = impl_->db.get();
    Statement update(db, "UPDATE devices SET client=? WHERE link=? AND enabled=1");
    update.bind(1, client);
    update.bind(2, link);
    update.step();
    if (!sqlite3_changes(db)) return nullptr;
    impl_->flushLocked();
    Statement row(db, "SELECT id,name,secret,udpEnabled,up,down FROM devices WHERE link=? AND enabled=1");
    row.bind(1, link);
    if (!row.step()) return nullptr;
    return {{"id", row.number(0)}, {"name", row.text(1)}, {"secret", row.text(2)},
            {"udpEnabled", row.number(3) != 0}, {"up", row.number(4)}, {"down", row.number(5)}};
}

int64_t Storage::add(const std::string& name) {
    Credentials keys;
    std::lock_guard lock(impl_->dbMutex);
    auto db = impl_->db.get();
    Statement sql(db, "INSERT INTO devices(name,link,secret,credential) VALUES(?,?,?,?) ON CONFLICT(name) DO NOTHING");
    sql.bind(1, name);
    keys.bind(sql, 2);
    sql.step();
    if (!sqlite3_changes(db)) throw std::invalid_argument("设备名称已存在");
    int64_t id = sqlite3_last_insert_rowid(db);
    std::unique_lock publish(impl_->indexMutex);
    impl_->insert(name, keys.credential, std::make_shared<Device>(id, true, true));
    return id;
}

void Storage::change(int64_t id, const std::string& action, const std::string& name, bool enabled) {
    std::lock_guard lock(impl_->dbMutex);
    auto db = impl_->db.get();
    auto& entry = impl_->lookup(id);
    auto dev = entry.device;
    if (action == "rename") {
        Statement sql(db, "UPDATE OR IGNORE devices SET name=? WHERE id=?");
        sql.bind(1, name);
        sql.bind(2, id);
        sql.step();
        if (!sqlite3_changes(db)) throw std::invalid_argument("设备名称已存在");
        std::unique_lock publish(impl_->indexMutex);
        entry.name = name;
    } else if (action == "udp") {
        Statement sql(db, "UPDATE devices SET udpEnabled=? WHERE id=?");
        sql.bind(1, enabled);
        sql.bind(2, id);
        sql.step();
        dev->udpEnabled = enabled;
    } else if (action == "toggle") {
        Statement sql(db, "UPDATE devices SET enabled=1-enabled WHERE id=?");
        sql.bind(1, id);
        sql.step();
        dev->enabled = !dev->enabled;
    } else if (action == "rotate") {
        Credentials keys;
        auto next = std::make_shared<Device>(id, dev->enabled.load(), dev->udpEnabled.load());
        next->usage_ = dev->usage_;
        Statement sql(db, "UPDATE devices SET link=?,secret=?,credential=?,client='' WHERE id=?");
        keys.bind(sql, 1);
        sql.bind(4, id);
        sql.step();
        std::unique_lock publish(impl_->indexMutex);
        impl_->auth.emplace(keys.credential, next);
        dev->enabled = false;
        impl_->auth.erase(entry.credential);
        entry.credential = std::move(keys.credential);
        entry.device = std::move(next);
    } else {
        throw std::runtime_error("未知设备操作");
    }
}
