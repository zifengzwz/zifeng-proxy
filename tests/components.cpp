#include "logs.hpp"
#include "storage.hpp"
#include "relay_policy.hpp"
#include <sqlite3.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>
#include <unistd.h>

namespace fs=std::filesystem;
void require(bool ok) { if(!ok)throw std::runtime_error("component check failed"); }

void policy_test() {
    using namespace relay_policy;
    for(auto ip:{"127.0.0.1","10.1.2.3","169.254.169.254","168.63.129.16","192.168.1.1","224.0.0.1","172.31.1.1","100.64.0.1"})
        require(!public_ip(asio::ip::make_address_v4(ip)));
    require(public_ip(asio::ip::make_address_v4("1.1.1.1")));
    require(domain("example.org")&&!domain("localhost")&&!domain("bad..example")&&!domain("127.0.0.1"));
    Config cfg{};
    for(auto port:{0,53,123,443,1900,11211})require(!udp_port(port,cfg));
    cfg.udp_dns=cfg.udp_quic=true;
    require(udp_port(53,cfg)&&udp_port(443,cfg));
}

void storage_test(const std::string& file) {
    sqlite3* db=nullptr;
    require(sqlite3_open(file.c_str(),&db)==SQLITE_OK);
    require(sqlite3_exec(db,R"(
        CREATE TABLE settings(id,hash,link,secret,enabled);
        INSERT INTO settings VALUES(1,'old','old','old',1);
        CREATE TABLE devices(id,ip,up,down,last);
        INSERT INTO devices VALUES(1,'a',3,4,10),(2,'b',4,6,15);
    )",nullptr,nullptr,nullptr)==SQLITE_OK);
    sqlite3_close(db);
    {
        Storage s(file);
        auto d=s.devices().at(0);
        require(!d.at("enabled").get<bool>()&&d["up"]==7&&d["down"]==10);
        require(s.subscription("old","test").is_null());
        s.add("Phone");
        bool conflict=false;
        try {s.add("phone");}catch(const std::invalid_argument&){conflict=true;}
        require(conflict);
    }
    Storage reopened(file);
    require(reopened.devices().size()==2);
}

void logging_test(const fs::path& dir) {
    fs::create_directory(dir);
    auto old=dir/"proxy-2001-02-03.log";
    std::ofstream(old)<<"expired";
    std::ofstream(dir/"other.log")<<"keep";
    LogConfig cfg;cfg.dir=dir;cfg.max_mb=1;
    Logs logs(cfg);
    require(!fs::exists(old));
    {
        std::vector<std::jthread> writers;
        for(int n=0;n<4;n++)writers.emplace_back([&,n]{
            for(int i=0;i<1200;i++)logs.write("proxy","测试","127.0.0.1",n+1,"手机",std::string(250,'a'),"info");
        });
    }
    logs.flush();
    size_t parts=0,lines=0;
    for(auto& file:fs::directory_iterator(dir))if(file.path().filename().string().starts_with("proxy-")){
        ++parts;require(file.file_size()<=1024*1024);
        std::ifstream in(file.path());std::string line;
        while(std::getline(in,line))++lines;
    }
    require(parts>=2&&lines==4800);
    require(logs.query({{"device","手机"}})["entries"].size()==200);
    require(logs.query({{"ip","192.0.2.1"}})["entries"].empty());
    logs.clear("127.0.0.1");
    require(fs::exists(dir/"other.log")&&logs.query({})["entries"].size()==1);
}

int main(){
    char path[]="/tmp/zifeng-test-XXXXXX";
    if(!mkdtemp(path)) return 1;
    try {
        policy_test();
        storage_test(std::string(path)+"/panel.db");
        logging_test(fs::path(path)/"logs");
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';fs::remove_all(path);return 1;}
    fs::remove_all(path);
}
