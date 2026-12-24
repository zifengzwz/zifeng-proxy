#include "core.hpp"
#include <asio/executor_work_guard.hpp>
#include <openssl/ssl.h>
#include <csignal>
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <filesystem>
#include <iostream>
#include <thread>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>

namespace {
// Only one writer may own the cached device index and traffic watermarks.
class InstanceLock {
    int fd_;
public:
    InstanceLock() : fd_(open("data/.service.lock",O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600)) {
        if(fd_<0) throw std::runtime_error("无法创建数据目录锁，请检查权限");
        if(flock(fd_,LOCK_EX|LOCK_NB)!=0) {
            close(fd_);
            throw std::runtime_error("另一个实例正在使用此数据目录");
        }
    }
    ~InstanceLock(){close(fd_);}
    InstanceLock(const InstanceLock&)=delete;
    InstanceLock& operator=(const InstanceLock&)=delete;
};
void serve(Config config, asio::ssl::context& tls, const sigset_t& signals) {
    std::filesystem::create_directories("data");
    InstanceLock lock;
    State state(std::move(config));
    asio::io_context io(state.cfg.workers);
    auto work=asio::make_work_guard(io);
    auto relay=start_relay(io,tls,state);
    auto web=start_web(state,*relay);
    std::vector<std::jthread> threads;
    try {
        for(int i=0;i<state.cfg.workers;++i) threads.emplace_back([&]{
            for(;;) {
                try { io.run(); break; }
                catch (...) {state.log("error","网络回调异常",{},0,{},"error");}
            }
        });
        state.log("system","HTTPS 服务启动",{},0,"端口 "+std::to_string(state.cfg.web_port));
        state.log("system","代理服务启动",{},0,"端口 "+std::to_string(state.cfg.port));
        std::cout<<"HTTPS: "<<state.cfg.origin<<"; Trojan TCP: "<<state.cfg.port
                 <<"; workers: "<<threads.size()<<std::endl;
        const timespec timeout{state.cfg.flush_seconds,0};
        for (;;) {
            int s=sigtimedwait(&signals,nullptr,&timeout);
            if(s==SIGINT||s==SIGTERM)break;
            if(s<0&&errno==EINTR)continue;
            if(s<0&&errno!=EAGAIN)throw std::runtime_error("signal wait failed");
            try { state.storage.flush(); }
            catch (...) { state.log("error","流量落盘失败",{},0,{},"error"); }
        }
        web->stop();
        relay->stop();
        work.reset();
        threads.clear();
        state.storage.flush();
        state.log("system","服务停止");
        state.logs.flush();
    } catch (...) {
        io.stop();
        throw;
    }
}
}

int main(int argc,char** argv) {
    umask(0077);
    signal(SIGPIPE,SIG_IGN);
    sigset_t signals;
    sigemptyset(&signals);sigaddset(&signals,SIGINT);sigaddset(&signals,SIGTERM);
    if(pthread_sigmask(SIG_BLOCK,&signals,nullptr)!=0)return 1;
    try {
        auto cfg=load_config(".env");
#ifdef ZIFENG_LOOPBACK_TEST
        cfg.test_loopback=true;
#endif
        asio::ssl::context tls(asio::ssl::context::tls_server);
        if(!SSL_CTX_set_min_proto_version(tls.native_handle(),TLS1_2_VERSION))throw std::runtime_error("TLS initialization failed");
        tls.set_password_callback([](std::size_t,asio::ssl::context::password_purpose){return std::string{};});
        tls.use_certificate_chain_file(cfg.cert);
        tls.use_private_key_file(cfg.key,asio::ssl::context::pem);
        if(SSL_CTX_check_private_key(tls.native_handle())!=1)throw std::runtime_error("证书与私钥不匹配");
        for(auto path:{"public/app.js","public/index.html","public/style.css"})
            if(access(path,R_OK)!=0)throw std::runtime_error("缺少网页文件，请检查工作目录");
        if(argc==2&&std::string_view(argv[1])=="--check"){std::cout<<"配置、证书和静态文件校验通过\n";return 0;}
        if(argc!=1)throw std::runtime_error("usage: zifeng-proxy [--check]");
        serve(std::move(cfg),tls,signals);
    } catch (const std::exception& e) {
        std::cerr<<"zifeng-proxy: "<<e.what()<<'\n';
        return 1;
    }
}
