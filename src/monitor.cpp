#include "monitor.hpp"
#include <algorithm>
#include <ctime>
#include <fstream>
#include <sstream>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <unistd.h>

namespace {
using json = nlohmann::json;
struct Cpu {
    uint64_t total = 0, idle = 0;
    double process = -1;
    std::chrono::steady_clock::time_point time = std::chrono::steady_clock::now();
    Cpu() {
        timespec ts{};
        if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) == 0)
            process = ts.tv_sec + ts.tv_nsec / 1e9;
        std::ifstream file("/proc/stat");
        std::string label;
        uint64_t user, nice, system, wait, irq, softirq, steal;
        // Linux counts guest time inside user/nice already.
        if ((file >> label >> user >> nice >> system >> idle >> wait >> irq >> softirq >> steal) && label == "cpu") {
            idle += wait;
            total = user + nice + system + idle + irq + softirq + steal;
        }
    }
};
}

Monitor::Monitor() : worker_([this](std::stop_token stop){sample(stop);}) {}

void Monitor::sample(std::stop_token stop) {
    Cpu prev;
    std::unique_lock lock(mutex_);
    while (!stop.stop_requested()) {
        wake_.wait_for(lock, stop, std::chrono::seconds(2), []{return false;});
        if (stop.stop_requested()) break;
        lock.unlock();
        Cpu now;
        const double elapsed = std::chrono::duration<double>(now.time-prev.time).count();
        const auto cores = sysconf(_SC_NPROCESSORS_ONLN);
        lock.lock();
        host_cpu_ = process_cpu_ = nullptr;
        if (prev.total && now.total > prev.total && now.idle >= prev.idle)
            host_cpu_ = std::clamp(100.0 - 100.0*(now.idle-prev.idle)/(now.total-prev.total), 0.0, 100.0);
        if (prev.process >= 0 && now.process >= prev.process && elapsed > 0 && cores > 0)
            process_cpu_ = std::clamp(100.0*(now.process-prev.process)/(elapsed*cores), 0.0, 100.0);
        prev = now;
    }
}

json Monitor::snapshot() {
    struct utsname os{};
    uname(&os);
    json data = {{"version",ZIFENG_VERSION},{"runtime","C++20"},{"build",ZIFENG_BUILD},
                 {"platform",std::string(os.sysname)+" "+os.machine},
                 {"serviceSeconds",std::chrono::duration_cast<std::chrono::seconds>(Clock::now()-start_).count()},
                 {"uptimeSeconds",nullptr},{"memoryTotal",nullptr},{"memoryUsed",nullptr},{"rss",nullptr}};
    {
        std::lock_guard lock(mutex_);
        data["cpuPercent"] = host_cpu_;
        data["processCpuPercent"] = process_cpu_;
    }
    struct sysinfo info{};
    if (sysinfo(&info)==0) data["uptimeSeconds"]=info.uptime;
    std::ifstream mem("/proc/meminfo");
    std::string line;
    uint64_t total=0, available=0;
    bool valid=false;
    while (std::getline(mem,line)) {
        std::istringstream row(line);
        std::string key;
        row>>key;
        if(key=="MemTotal:") row>>total;
        if(key=="MemAvailable:") valid=bool(row>>available);
        if(total && valid) break;
    }
    if(total && valid && total>=available) {
        data["memoryTotal"]=total*1024;
        data["memoryUsed"]=(total-available)*1024;
    }
    std::ifstream status("/proc/self/status");
    while(std::getline(status,line)) if(line.starts_with("VmRSS:")) {
        uint64_t kb;
        if(std::istringstream(line.substr(6))>>kb) data["rss"]=kb*1024;
        break;
    }
    return data;
}
