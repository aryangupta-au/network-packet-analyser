#pragma once
#include "npa/types.hpp"
#include <map>
#include <string>
#include <vector>

namespace npa {

struct Flow {
    std::string protocol;            // TCP | UDP | ICMP | other
    std::string endpoint_a;          // "ip:port" (canonical, lower first)
    std::string endpoint_b;
    std::string initiator;           // endpoint that sent the first packet
    size_t packets_a_to_b = 0;
    size_t packets_b_to_a = 0;
    size_t bytes_a_to_b = 0;
    size_t bytes_b_to_a = 0;
    double first_seen = 0.0;
    double last_seen = 0.0;
    std::string tcp_state = "n/a";   // SYN-SENT, ESTABLISHED, CLOSED, RESET...
    bool saw_syn = false, saw_syn_ack = false, saw_fin = false, saw_rst = false;
    size_t total_packets() const { return packets_a_to_b + packets_b_to_a; }
    size_t total_bytes() const { return bytes_a_to_b + bytes_b_to_a; }
    double duration() const { return last_seen - first_seen; }
};

std::vector<Flow> build_flows(const std::vector<Packet>& packets);

struct ProtocolStats {
    std::map<std::string, size_t> packets_by_protocol;
    std::map<std::string, size_t> bytes_by_protocol;
    size_t total_packets = 0;
    size_t total_bytes = 0;
    double first_timestamp = 0.0;
    double last_timestamp = 0.0;
};
ProtocolStats protocol_statistics(const std::vector<Packet>& packets);

struct Talker {
    std::string host;
    size_t packets_sent = 0;
    size_t bytes_sent = 0;
    size_t packets_received = 0;
    size_t bytes_received = 0;
    size_t total_bytes() const { return bytes_sent + bytes_received; }
};
// Sorted by total bytes, descending; at most `limit` entries.
std::vector<Talker> top_talkers(const std::vector<Packet>& packets, size_t limit);

}  // namespace npa
