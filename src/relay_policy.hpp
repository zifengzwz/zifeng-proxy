#pragma once
#include "core.hpp"
#include <asio/ip/address_v4.hpp>
#include <algorithm>
#include <string_view>

namespace relay_policy {

// Match the original IPv4 deny list, including shared address space, cloud
// metadata, documentation networks, multicast and reserved destinations.
inline bool public_ip(asio::ip::address_v4 ip) {
    const auto [a,b,c,d] = ip.to_bytes();
    if (a == 0 || a == 10 || a == 127 || a >= 224) return false;
    if (a == 100 && b >= 64 && b <= 127) return false;
    if (a == 169 && b == 254) return false;
    if (a == 172 && b >= 16 && b <= 31) return false;
    if (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99))) return false;
    if (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) return false;
    if (a == 203 && b == 0 && c == 113) return false;
    return !(a == 168 && b == 63 && c == 129 && d == 16);
}

inline bool domain(std::string_view name) {
    if (name.size() > 253 || name.find('.') == name.npos) return false;
    auto letter = [](char ch) { return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z'); };
    for (;;) {
        const auto dot = name.find('.');
        auto label = name.substr(0, dot);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return false;
        if (dot == name.npos) return label.size() >= 2 && std::all_of(label.begin(), label.end(), letter);
        for (char ch : label) if (!letter(ch) && !(ch >= '0' && ch <= '9') && ch != '-') return false;
        name.remove_prefix(dot + 1);
    }
}

inline bool udp_port(uint16_t port, const Config& cfg) {
    switch (port) {
    case 0: case 7: case 13: case 17: case 19: case 69: case 111: case 123:
    case 137: case 138: case 161: case 162: case 389: case 520: case 1900:
    case 3702: case 5353: case 11211: return false;
    case 53: return cfg.udp_dns;
    case 443: return cfg.udp_quic;
    default: return true;
    }
}

} // namespace relay_policy
