#include "core.hpp"
#include <algorithm>
#include <charconv>
#include <fstream>
#include <map>
#include <regex>
#include <thread>
#include <stdexcept>

namespace {
std::string trim(const std::string& s) {
    auto pos=s.find_first_not_of(" \t\r\n");
    return pos==std::string::npos ? "" : s.substr(pos,s.find_last_not_of(" \t\r\n")-pos+1);
}
// Single-line dotenv values only. Never expand variables or execute shell code.
std::map<std::string,std::string> read_env(const std::string& filename) {
    std::ifstream in(filename);
    if(!in) throw std::runtime_error("无法读取 .env");
    std::map<std::string,std::string> values;
    std::string line;
    for(int n=1;std::getline(in,line);++n) {
        if(n==1 && line.starts_with("\xef\xbb\xbf")) line.erase(0,3);
        line=trim(line);
        if(line.empty()||line[0]=='#') continue;
        if(line.starts_with("export ")) line=trim(line.substr(7));
        auto eq=line.find('=');
        auto invalid=[&]{throw std::runtime_error(".env 第 "+std::to_string(n)+" 行格式错误");};
        if(eq==std::string::npos) invalid();
        auto key=trim(line.substr(0,eq)),value=trim(line.substr(eq+1));
        if(key.empty()) invalid();
        if(!value.empty() && (value[0]=='\''||value[0]=='"'||value[0]=='`')) {
            auto end=value.find(value[0],1);
            if(end==std::string::npos) invalid();
            auto rest=trim(value.substr(end+1));
            if(!rest.empty()&&rest[0]!='#') invalid();
            value=value.substr(1,end-1);
        } else value=trim(value.substr(0,value.find('#')));
        values[key]=value;
    }
    return values;
}
size_t utf16_length(const std::string& value) {
    size_t count=0;
    for(unsigned char ch:value) if((ch&0xc0)!=0x80) count+=ch>=0xf0?2:1;
    return count;
}
}
Config load_config(const std::string& filename) {
    auto env=read_env(filename);
    auto text=[&](const std::string& name,std::string fallback="") {
        return env.contains(name)?env.at(name):fallback;
    };
    auto number=[&](const std::string& key,int fallback,int low,int high) {
        auto value=text(key,std::to_string(fallback));
        int result=0;
        auto [ptr,err]=std::from_chars(value.data(),value.data()+value.size(),result);
        if(err!=std::errc()||ptr!=value.data()+value.size()||result<low||result>high)
            throw std::runtime_error(key+" 需要整数 "+std::to_string(low)+"–"+std::to_string(high));
        return result;
    };
    auto flag=[&](const std::string& key){
        auto s=text(key,"true");
        if(s!="true"&&s!="false") throw std::runtime_error(key+" 需要 true 或 false");
        return s=="true";
    };
    Config c{};
    c.host=text("DOMAIN");
    std::transform(c.host.begin(),c.host.end(),c.host.begin(),[](unsigned char ch){return std::tolower(ch);});
    if(c.host.size()>253||!std::regex_match(c.host,std::regex(R"((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})")))
        throw std::runtime_error("DOMAIN 需要有效域名");
    c.web_port=number("WEB_PORT",0,1,65535); c.port=number("PROXY_PORT",0,1,65535);
    if(c.web_port==c.port) throw std::runtime_error("WEB_PORT 和 PROXY_PORT 不能相同");
    c.origin="https://"+c.host+(c.web_port==443?"":":"+std::to_string(c.web_port));
    auto slug=text("ADMIN_PATH");
    if(!std::regex_match(slug,std::regex("[A-Za-z0-9_-]{8,128}"))) throw std::runtime_error("ADMIN_PATH 无效");
    c.prefix="/"+slug;
    c.username=text("ADMIN_USERNAME"); c.password=text("ADMIN_PASSWORD");
    if(c.username.empty()||c.username!=trim(c.username)||utf16_length(c.username)>64) throw std::runtime_error("ADMIN_USERNAME 无效");
    if(trim(c.password).empty()||utf16_length(c.password)<12||utf16_length(c.password)>128)throw std::runtime_error("ADMIN_PASSWORD 需要 12–128 个字符");
    c.cert=text("TLS_CERT","certs/fullchain.pem"); c.key=text("TLS_KEY","certs/privkey.pem");
    c.workers=number("WORKER_THREADS",0,0,128);
    if(!c.workers)c.workers=std::clamp(std::thread::hardware_concurrency(),2u,16u);
    c.max_connections=number("MAX_CONNECTIONS",4096,1,1000000);
    c.max_device_connections=number("MAX_DEVICE_CONNECTIONS",256,1,100000);
    c.flush_seconds=number("TRAFFIC_FLUSH_INTERVAL",2,1,300);
    c.udp_enabled=flag("UDP_ENABLED"); c.udp_dns=flag("UDP_ALLOW_DNS"); c.udp_quic=flag("UDP_ALLOW_QUIC");
    c.udp_timeout=number("UDP_TIMEOUT",60,1,3600);c.udp_max=number("UDP_MAX_SESSIONS",128,1,256);
    c.udp_size=number("UDP_MAX_PACKET_SIZE",8192,1,65507);c.udp_rate=number("UDP_MAX_PPS",500,1,10000);
    c.logging.enabled=flag("LOG_ENABLED"); c.logging.dir=text("LOG_DIR","logs");c.logging.level=text("LOG_LEVEL","info");
    if(trim(c.logging.dir).empty()||(c.logging.level!="info"&&c.logging.level!="warn"&&c.logging.level!="error"))
        throw std::runtime_error("LOG_DIR 或 LOG_LEVEL 无效");
    c.logging.retention=number("LOG_RETENTION_DAYS",7,1,365);c.logging.max_mb=number("LOG_MAX_SIZE_MB",20,1,512);
    return c;
}
