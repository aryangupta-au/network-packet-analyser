#include "npa/report.hpp"
#include "npa/protocols.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <sstream>

namespace npa {
namespace {
std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return s;
}
std::string fmt(double v, int places = 2) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.*f", places, v);
    return buf;
}
std::string packet_line(const Packet& p) {
    std::ostringstream ss;
    ss << "#" << p.index << "  t=" << fmt(p.timestamp) << "s  " << p.summary_protocol()
       << "  " << p.raw.size() << " bytes";
    if (p.ip) ss << "  " << p.ip->src << " -> " << p.ip->dst;
    if (p.tcp)
        ss << "  " << p.tcp->src_port << " -> " << p.tcp->dst_port << " [" +
                      p.tcp->flags_string() + "] seq=" << p.tcp->seq
           << " ack=" << p.tcp->ack;
    if (p.udp) ss << "  " << p.udp->src_port << " -> " << p.udp->dst_port;
    if (p.icmp) ss << "  " << p.icmp->type_name() << " code " << p.icmp->code;
    if (p.dns)
        ss << "  " << (p.dns->is_response ? "response " : "query ") << p.dns->qname
           << " " << p.dns->qtype_name();
    if (p.http) ss << "  " << p.http->method << " " << p.http->path << " " << p.http->version;
    if (p.tls_sni) ss << "  ClientHello SNI=" << *p.tls_sni;
    return ss.str();
}
}  // namespace

bool Filter::matches(const Packet& p) const {
    if (!protocol.empty()) {
        std::string want = lower(protocol);
        bool ok = false;
        if (want == "tcp") ok = p.tcp.has_value();
        else if (want == "udp") ok = p.udp.has_value();
        else if (want == "icmp") ok = p.icmp.has_value();
        else if (want == "dns") ok = p.dns.has_value();
        else if (want == "http") ok = p.http.has_value();
        else if (want == "tls") ok = p.tls_sni.has_value();
        else if (want == "ipv4") ok = p.ip && p.ip->version == 4;
        else if (want == "ipv6") ok = p.ip && p.ip->version == 6;
        else ok = lower(p.summary_protocol()) == want;
        if (!ok) return false;
    }
    if (!host.empty()) {
        if (!p.ip || (p.ip->src != host && p.ip->dst != host)) return false;
    }
    if (port >= 0) {
        bool ok = (p.tcp && (p.tcp->src_port == port || p.tcp->dst_port == port)) ||
                  (p.udp && (p.udp->src_port == port || p.udp->dst_port == port));
        if (!ok) return false;
    }
    return true;
}

std::vector<Packet> apply_filter(const std::vector<Packet>& packets, const Filter& f) {
    std::vector<Packet> out;
    for (const Packet& p : packets) if (f.matches(p)) out.push_back(p);
    return out;
}

std::string json_escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else out += c;
        }
    }
    return out;
}

std::string render_text_report(const std::vector<Packet>& packets,
                               const std::vector<Flow>& flows,
                               const ProtocolStats& stats,
                               const std::vector<Talker>& talkers,
                               const std::vector<Finding>& findings,
                               size_t top_n) {
    std::ostringstream ss;
    ss << "Network Packet Analyser — capture report\n";
    ss << "========================================\n";
    ss << "Packets: " << stats.total_packets << "  Bytes: " << stats.total_bytes
       << "  Duration: " << fmt(stats.last_timestamp - stats.first_timestamp) << "s\n\n";

    ss << "Protocol breakdown\n------------------\n";
    for (auto& [proto, count] : stats.packets_by_protocol)
        ss << "  " << proto << ": " << count << " packets, "
           << stats.bytes_by_protocol.at(proto) << " bytes\n";

    ss << "\nPackets\n-------\n";
    for (const Packet& p : packets) ss << "  " << packet_line(p) << "\n";

    ss << "\nFlows (top " << std::min(top_n, flows.size()) << " of " << flows.size()
       << " by bytes)\n-----\n";
    for (size_t i = 0; i < flows.size() && i < top_n; ++i) {
        const Flow& f = flows[i];
        ss << "  " << f.protocol << " " << f.endpoint_a << " <-> " << f.endpoint_b
           << "  " << f.total_packets() << " packets, " << f.total_bytes()
           << " bytes, " << fmt(f.duration()) << "s, state=" << f.tcp_state
           << ", initiator=" << f.initiator << "\n";
    }

    ss << "\nTop talkers\n-----------\n";
    for (const Talker& t : talkers)
        ss << "  " << t.host << ": sent " << t.bytes_sent << " bytes (" << t.packets_sent
           << " pkts), received " << t.bytes_received << " bytes ("
           << t.packets_received << " pkts)\n";

    ss << "\nFindings (" << findings.size() << ")\n--------\n";
    if (findings.empty()) ss << "  None.\n";
    for (const Finding& f : findings) {
        ss << "  [" << f.severity << "] " << f.title << " (" << f.rule_id << "): "
           << f.detail << "  packets:";
        for (size_t idx : f.packet_indexes) ss << " #" << idx;
        ss << "\n";
    }
    return ss.str();
}

std::string render_json_report(const std::vector<Packet>& packets,
                               const std::vector<Flow>& flows,
                               const ProtocolStats& stats,
                               const std::vector<Talker>& talkers,
                               const std::vector<Finding>& findings,
                               size_t top_n) {
    std::ostringstream ss;
    ss << "{\n  \"summary\": {\"packets\": " << stats.total_packets
       << ", \"bytes\": " << stats.total_bytes
       << ", \"duration_seconds\": " << fmt(stats.last_timestamp - stats.first_timestamp)
       << "},\n  \"protocols\": {";
    bool first = true;
    for (auto& [proto, count] : stats.packets_by_protocol) {
        if (!first) ss << ", ";
        first = false;
        ss << "\"" << proto << "\": {\"packets\": " << count
           << ", \"bytes\": " << stats.bytes_by_protocol.at(proto) << "}";
    }
    ss << "},\n  \"packets\": [";
    for (size_t i = 0; i < packets.size(); ++i) {
        const Packet& p = packets[i];
        if (i) ss << ",";
        ss << "\n    {\"index\": " << p.index << ", \"timestamp\": " << fmt(p.timestamp, 3)
           << ", \"protocol\": \"" << p.summary_protocol() << "\", \"bytes\": " << p.raw.size();
        if (p.ip)
            ss << ", \"src\": \"" << json_escape(p.ip->src) << "\", \"dst\": \""
               << json_escape(p.ip->dst) << "\", \"ip_version\": " << p.ip->version;
        if (p.tcp)
            ss << ", \"src_port\": " << p.tcp->src_port << ", \"dst_port\": " << p.tcp->dst_port
               << ", \"tcp_flags\": \"" << p.tcp->flags_string() << "\"";
        if (p.udp)
            ss << ", \"src_port\": " << p.udp->src_port << ", \"dst_port\": " << p.udp->dst_port;
        if (p.dns)
            ss << ", \"dns_qname\": \"" << json_escape(p.dns->qname)
               << "\", \"dns_qtype\": \"" << p.dns->qtype_name() << "\"";
        if (p.http)
            ss << ", \"http_method\": \"" << p.http->method << "\", \"http_path\": \""
               << json_escape(p.http->path) << "\"";
        if (p.tls_sni) ss << ", \"tls_sni\": \"" << json_escape(*p.tls_sni) << "\"";
        ss << "}";
    }
    ss << "\n  ],\n  \"flows\": [";
    for (size_t i = 0; i < flows.size() && i < top_n; ++i) {
        const Flow& f = flows[i];
        if (i) ss << ",";
        ss << "\n    {\"protocol\": \"" << f.protocol << "\", \"endpoint_a\": \""
           << json_escape(f.endpoint_a) << "\", \"endpoint_b\": \""
           << json_escape(f.endpoint_b) << "\", \"packets\": " << f.total_packets()
           << ", \"bytes\": " << f.total_bytes() << ", \"duration_seconds\": "
           << fmt(f.duration(), 3) << ", \"tcp_state\": \"" << f.tcp_state << "\"}";
    }
    ss << "\n  ],\n  \"top_talkers\": [";
    for (size_t i = 0; i < talkers.size(); ++i) {
        const Talker& t = talkers[i];
        if (i) ss << ",";
        ss << "\n    {\"host\": \"" << json_escape(t.host) << "\", \"bytes_sent\": "
           << t.bytes_sent << ", \"bytes_received\": " << t.bytes_received << "}";
    }
    ss << "\n  ],\n  \"findings\": [";
    for (size_t i = 0; i < findings.size(); ++i) {
        const Finding& f = findings[i];
        if (i) ss << ",";
        ss << "\n    {\"rule_id\": \"" << f.rule_id << "\", \"severity\": \"" << f.severity
           << "\", \"title\": \"" << json_escape(f.title) << "\", \"detail\": \""
           << json_escape(f.detail) << "\", \"source\": \"" << json_escape(f.source)
           << "\", \"packets\": [";
        for (size_t j = 0; j < f.packet_indexes.size(); ++j) {
            if (j) ss << ", ";
            ss << f.packet_indexes[j];
        }
        ss << "]}";
    }
    ss << "\n  ]\n}\n";
    return ss.str();
}

}  // namespace npa
