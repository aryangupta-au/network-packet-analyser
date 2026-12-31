#include "npa/types.hpp"

namespace npa {

std::string TcpInfo::flags_string() const {
    std::string s;
    if (syn) s += "SYN";
    if (ack_flag) { if (!s.empty()) s += "+"; s += "ACK"; }
    if (fin) { if (!s.empty()) s += "+"; s += "FIN"; }
    if (rst) { if (!s.empty()) s += "+"; s += "RST"; }
    if (psh) { if (!s.empty()) s += "+"; s += "PSH"; }
    if (urg) { if (!s.empty()) s += "+"; s += "URG"; }
    if (ece) { if (!s.empty()) s += "+"; s += "ECE"; }
    if (cwr) { if (!s.empty()) s += "+"; s += "CWR"; }
    return s.empty() ? "none" : s;
}

std::string IcmpInfo::type_name() const {
    switch (type) {
        case 0: return "Echo Reply";
        case 3: return "Destination Unreachable";
        case 5: return "Redirect";
        case 8: return "Echo Request";
        case 11: return "Time Exceeded";
        default: return "Type " + std::to_string(type);
    }
}

std::string DnsInfo::qtype_name() const {
    switch (qtype) {
        case 1: return "A";
        case 2: return "NS";
        case 5: return "CNAME";
        case 15: return "MX";
        case 16: return "TXT";
        case 28: return "AAAA";
        default: return "TYPE" + std::to_string(qtype);
    }
}

std::string Packet::summary_protocol() const {
    if (http) return "HTTP";
    if (tls_sni) return "TLS";
    if (dns) return "DNS";
    if (tcp) return "TCP";
    if (udp) return "UDP";
    if (icmp) return "ICMP";
    if (ip) return ip->version == 6 ? "IPv6" : "IPv4";
    return "Ethernet";
}

std::string Packet::payload_as_string() const {
    if (payload_offset + payload_len > raw.size()) return "";
    return std::string(reinterpret_cast<const char*>(raw.data() + payload_offset),
                       payload_len);
}

}  // namespace npa
