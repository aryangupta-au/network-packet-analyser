#include "npa/flow.hpp"
#include <algorithm>
#include <map>

namespace npa {
namespace {
std::string endpoint(const Packet& p, bool src) {
    std::string ip = src ? p.ip->src : p.ip->dst;
    uint16_t port = 0;
    if (p.tcp) port = src ? p.tcp->src_port : p.tcp->dst_port;
    if (p.udp) port = src ? p.udp->src_port : p.udp->dst_port;
    if (p.ip->version == 6) return "[" + ip + "]:" + std::to_string(port);
    return ip + ":" + std::to_string(port);
}
std::string flow_protocol(const Packet& p) {
    if (p.tcp) return "TCP";
    if (p.udp) return "UDP";
    if (p.icmp) return "ICMP";
    return "IP-" + std::to_string(p.ip->protocol);
}
}  // namespace

std::vector<Flow> build_flows(const std::vector<Packet>& packets) {
    std::map<std::string, Flow> by_key;
    for (const Packet& p : packets) {
        if (!p.ip) continue;
        std::string src = endpoint(p, true);
        std::string dst = endpoint(p, false);
        std::string a = std::min(src, dst), b = std::max(src, dst);
        std::string key = flow_protocol(p) + "|" + a + "|" + b;
        auto it = by_key.find(key);
        if (it == by_key.end()) {
            Flow f;
            f.protocol = flow_protocol(p);
            f.endpoint_a = a;
            f.endpoint_b = b;
            f.initiator = src;
            f.first_seen = f.last_seen = p.timestamp;
            it = by_key.emplace(key, f).first;
        }
        Flow& f = it->second;
        f.first_seen = std::min(f.first_seen, p.timestamp);
        f.last_seen = std::max(f.last_seen, p.timestamp);
        if (src == a) { f.packets_a_to_b++; f.bytes_a_to_b += p.raw.size(); }
        else { f.packets_b_to_a++; f.bytes_b_to_a += p.raw.size(); }
        if (p.tcp) {
            if (p.tcp->syn && !p.tcp->ack_flag) f.saw_syn = true;
            if (p.tcp->syn && p.tcp->ack_flag) f.saw_syn_ack = true;
            if (p.tcp->fin) f.saw_fin = true;
            if (p.tcp->rst) f.saw_rst = true;
        }
    }
    std::vector<Flow> flows;
    for (auto& [key, f] : by_key) {
        if (f.protocol == "TCP") {
            if (f.saw_rst) f.tcp_state = "RESET";
            else if (f.saw_fin) f.tcp_state = "CLOSED";
            else if (f.saw_syn && f.saw_syn_ack) f.tcp_state = "ESTABLISHED";
            else if (f.saw_syn) f.tcp_state = "SYN-SENT (no reply)";
            else f.tcp_state = "MID-STREAM";
        }
        flows.push_back(f);
    }
    std::sort(flows.begin(), flows.end(),
              [](const Flow& x, const Flow& y) { return x.total_bytes() > y.total_bytes(); });
    return flows;
}

ProtocolStats protocol_statistics(const std::vector<Packet>& packets) {
    ProtocolStats stats;
    bool first = true;
    for (const Packet& p : packets) {
        std::string proto = p.summary_protocol();
        stats.packets_by_protocol[proto]++;
        stats.bytes_by_protocol[proto] += p.raw.size();
        stats.total_packets++;
        stats.total_bytes += p.raw.size();
        if (first) {
            stats.first_timestamp = stats.last_timestamp = p.timestamp;
            first = false;
        } else {
            stats.first_timestamp = std::min(stats.first_timestamp, p.timestamp);
            stats.last_timestamp = std::max(stats.last_timestamp, p.timestamp);
        }
    }
    return stats;
}

std::vector<Talker> top_talkers(const std::vector<Packet>& packets, size_t limit) {
    std::map<std::string, Talker> by_host;
    for (const Packet& p : packets) {
        if (!p.ip) continue;
        Talker& s = by_host[p.ip->src];
        s.host = p.ip->src;
        s.packets_sent++;
        s.bytes_sent += p.raw.size();
        Talker& d = by_host[p.ip->dst];
        d.host = p.ip->dst;
        d.packets_received++;
        d.bytes_received += p.raw.size();
    }
    std::vector<Talker> talkers;
    for (auto& [host, t] : by_host) talkers.push_back(t);
    std::sort(talkers.begin(), talkers.end(),
              [](const Talker& x, const Talker& y) { return x.total_bytes() > y.total_bytes(); });
    if (talkers.size() > limit) talkers.resize(limit);
    return talkers;
}

}  // namespace npa
