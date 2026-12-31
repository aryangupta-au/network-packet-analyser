#pragma once
#include "npa/types.hpp"
#include "npa/flow.hpp"
#include <string>
#include <vector>

namespace npa {

struct Filter {
    std::string protocol;   // tcp|udp|icmp|dns|http|tls|ipv4|ipv6 (empty = all)
    std::string host;       // src or dst IP (empty = all)
    int port = -1;          // src or dst port (-1 = all)
    bool matches(const Packet& p) const;
};

std::vector<Packet> apply_filter(const std::vector<Packet>& packets, const Filter& f);

std::string json_escape(const std::string& s);

std::string render_text_report(const std::vector<Packet>& packets,
                               const std::vector<Flow>& flows,
                               const ProtocolStats& stats,
                               const std::vector<Talker>& talkers,
                               const std::vector<Finding>& findings,
                               size_t top_n);
std::string render_json_report(const std::vector<Packet>& packets,
                               const std::vector<Flow>& flows,
                               const ProtocolStats& stats,
                               const std::vector<Talker>& talkers,
                               const std::vector<Finding>& findings,
                               size_t top_n);

}  // namespace npa
