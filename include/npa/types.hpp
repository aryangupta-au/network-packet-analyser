#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <optional>

namespace npa {

struct EthernetInfo {
    std::string dst_mac;
    std::string src_mac;
    uint16_t ethertype = 0;
    std::optional<uint16_t> vlan_id;
    size_t header_len = 14;
};

struct IpInfo {
    int version = 0;                 // 4 or 6
    std::string src;
    std::string dst;
    int ttl_or_hop_limit = 0;
    int protocol = 0;                // next-header / protocol number
    size_t header_len = 0;
    size_t total_length = 0;
    uint16_t identification = 0;     // IPv4 only
    bool dont_fragment = false;      // IPv4 only
    bool more_fragments = false;     // IPv4 only
    uint16_t fragment_offset = 0;    // IPv4 only
    std::optional<bool> checksum_valid;  // IPv4 only
    int traffic_class = 0;           // IPv6 only
    uint32_t flow_label = 0;         // IPv6 only
};

struct TcpInfo {
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint32_t seq = 0;
    uint32_t ack = 0;
    bool fin = false, syn = false, rst = false, psh = false;
    bool ack_flag = false, urg = false, ece = false, cwr = false;
    uint16_t window = 0;
    size_t header_len = 0;
    std::string flags_string() const;
};

struct UdpInfo {
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint16_t length = 0;
};

struct IcmpInfo {
    int type = 0;
    int code = 0;
    std::string type_name() const;
};

struct DnsInfo {
    uint16_t transaction_id = 0;
    bool is_response = false;
    std::string qname;
    int qtype = 0;
    std::string qtype_name() const;
    size_t longest_label = 0;
};

struct HttpInfo {
    std::string method;
    std::string path;
    std::string version;
    std::optional<std::string> host;
};

struct Packet {
    size_t index = 0;                // 1-based position in capture
    double timestamp = 0.0;          // seconds (relative, from capture file)
    std::vector<uint8_t> raw;
    EthernetInfo eth;
    std::optional<IpInfo> ip;
    std::optional<TcpInfo> tcp;
    std::optional<UdpInfo> udp;
    std::optional<IcmpInfo> icmp;
    std::optional<DnsInfo> dns;
    std::optional<HttpInfo> http;
    std::optional<std::string> tls_sni;
    size_t payload_offset = 0;       // start of transport payload in raw
    size_t payload_len = 0;
    std::string summary_protocol() const;
    std::string payload_as_string() const;
};

struct Finding {
    std::string rule_id;
    std::string severity;            // critical | high | medium | low | info
    std::string title;
    std::string detail;
    std::string source;              // host the finding is about (may be empty)
    std::vector<size_t> packet_indexes;
};

}  // namespace npa
