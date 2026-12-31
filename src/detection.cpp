#include "npa/detection.hpp"
#include "npa/protocols.hpp"
#include <algorithm>
#include <map>
#include <set>

namespace npa {
namespace {
int severity_rank(const std::string& s) {
    if (s == "critical") return 0;
    if (s == "high") return 1;
    if (s == "medium") return 2;
    if (s == "low") return 3;
    return 4;
}
}  // namespace

std::vector<Finding> detect(const std::vector<Packet>& packets,
                            const DetectionConfig& cfg) {
    std::vector<Finding> findings;

    // Rule 1: port scan — one source touching many destination ports on
    // one destination inside the window.
    {
        std::map<std::string, std::vector<const Packet*>> groups;  // src>dst
        for (const Packet& p : packets)
            if (p.ip && (p.tcp || p.udp))
                groups[p.ip->src + ">" + p.ip->dst].push_back(&p);
        for (auto& [key, group] : groups) {
            std::sort(group.begin(), group.end(),
                      [](const Packet* a, const Packet* b) { return a->timestamp < b->timestamp; });
            for (size_t i = 0; i < group.size(); ++i) {
                std::set<uint16_t> ports;
                std::vector<size_t> indexes;
                for (size_t j = i; j < group.size() &&
                     group[j]->timestamp - group[i]->timestamp <= cfg.port_scan_window_seconds;
                     ++j) {
                    ports.insert(group[j]->tcp ? group[j]->tcp->dst_port
                                                : group[j]->udp->dst_port);
                    indexes.push_back(group[j]->index);
                }
                if (ports.size() >= cfg.port_scan_distinct_ports) {
                    Finding f;
                    f.rule_id = "port-scan";
                    f.severity = "high";
                    f.title = "Possible port scan";
                    f.source = group[i]->ip->src;
                    f.detail = group[i]->ip->src + " contacted " +
                               std::to_string(ports.size()) + " distinct ports on " +
                               group[i]->ip->dst + " within " +
                               std::to_string(static_cast<int>(cfg.port_scan_window_seconds)) +
                               " seconds";
                    f.packet_indexes = indexes;
                    findings.push_back(f);
                    break;  // one finding per src>dst pair
                }
            }
        }
    }

    // Rule 2: SYN flood — many bare SYNs from one source to one dst:port.
    {
        std::map<std::string, std::vector<const Packet*>> groups;
        for (const Packet& p : packets)
            if (p.ip && p.tcp && p.tcp->syn && !p.tcp->ack_flag)
                groups[p.ip->src + ">" + p.ip->dst + ":" +
                       std::to_string(p.tcp->dst_port)].push_back(&p);
        for (auto& [key, group] : groups) {
            std::sort(group.begin(), group.end(),
                      [](const Packet* a, const Packet* b) { return a->timestamp < b->timestamp; });
            for (size_t i = 0; i < group.size(); ++i) {
                size_t count = 0;
                std::vector<size_t> indexes;
                for (size_t j = i; j < group.size() &&
                     group[j]->timestamp - group[i]->timestamp <= cfg.syn_flood_window_seconds;
                     ++j) {
                    ++count;
                    indexes.push_back(group[j]->index);
                }
                if (count >= cfg.syn_flood_syn_count) {
                    Finding f;
                    f.rule_id = "syn-flood";
                    f.severity = "critical";
                    f.title = "Possible SYN flood";
                    f.source = group[i]->ip->src;
                    f.detail = std::to_string(count) + " SYN packets from " +
                               group[i]->ip->src + " to " + group[i]->ip->dst + ":" +
                               std::to_string(group[i]->tcp->dst_port) + " within " +
                               std::to_string(static_cast<int>(cfg.syn_flood_window_seconds)) +
                               " seconds";
                    f.packet_indexes = indexes;
                    findings.push_back(f);
                    break;
                }
            }
        }
    }

    // Rule 3: cleartext credential keywords in HTTP payloads.
    for (const Packet& p : packets) {
        if (!p.http) continue;
        std::string payload = p.payload_as_string();
        static const char* kKeywords[] = {"password=", "passwd=", "api_key=",
                                          "apikey=", "secret=", "token="};
        for (const char* kw : kKeywords) {
            if (contains_case_insensitive(payload, kw)) {
                Finding f;
                f.rule_id = "cleartext-credentials";
                f.severity = "high";
                f.title = "Cleartext credential material over HTTP";
                f.source = p.ip ? p.ip->src : "";
                f.detail = "HTTP " + p.http->method + " " + p.http->path +
                           " payload contains '" + kw + "' (value not shown)";
                f.packet_indexes = {p.index};
                findings.push_back(f);
                break;
            }
        }
    }

    // Rule 4: DNS tunnelling heuristics — long labels/names, high rate.
    {
        std::map<std::string, std::vector<const Packet*>> queries_by_src;
        for (const Packet& p : packets) {
            if (!p.dns || p.dns->is_response) continue;
            queries_by_src[p.ip->src].push_back(&p);
            if (p.dns->longest_label >= cfg.dns_long_label ||
                p.dns->qname.size() >= cfg.dns_long_name) {
                Finding f;
                f.rule_id = "dns-tunnelling";
                f.severity = "medium";
                f.title = "Suspiciously long DNS query name";
                f.source = p.ip->src;
                f.detail = "Query for " + p.dns->qname + " (" +
                           std::to_string(p.dns->qname.size()) +
                           " chars, longest label " +
                           std::to_string(p.dns->longest_label) +
                           ") — possible data exfiltration over DNS";
                f.packet_indexes = {p.index};
                findings.push_back(f);
            }
        }
        for (auto& [src, group] : queries_by_src) {
            std::sort(group.begin(), group.end(),
                      [](const Packet* a, const Packet* b) { return a->timestamp < b->timestamp; });
            for (size_t i = 0; i < group.size(); ++i) {
                size_t count = 0;
                std::vector<size_t> indexes;
                for (size_t j = i; j < group.size() &&
                     group[j]->timestamp - group[i]->timestamp <= cfg.dns_rate_window_seconds;
                     ++j) {
                    ++count;
                    indexes.push_back(group[j]->index);
                }
                if (count >= cfg.dns_query_rate) {
                    Finding f;
                    f.rule_id = "dns-high-rate";
                    f.severity = "medium";
                    f.title = "High DNS query rate";
                    f.source = src;
                    f.detail = std::to_string(count) + " DNS queries from " + src +
                               " within " +
                               std::to_string(static_cast<int>(cfg.dns_rate_window_seconds)) +
                               " seconds";
                    f.packet_indexes = indexes;
                    findings.push_back(f);
                    break;
                }
            }
        }
    }

    // Rule 5: oversized ICMP payload.
    for (const Packet& p : packets) {
        if (p.icmp && p.payload_len > cfg.icmp_oversized_payload) {
            Finding f;
            f.rule_id = "icmp-oversized";
            f.severity = "low";
            f.title = "Oversized ICMP payload";
            f.source = p.ip ? p.ip->src : "";
            f.detail = p.icmp->type_name() + " with " +
                       std::to_string(p.payload_len) +
                       " bytes of payload (threshold " +
                       std::to_string(cfg.icmp_oversized_payload) + ")";
            f.packet_indexes = {p.index};
            findings.push_back(f);
        }
    }

    // Rule 6: invalid IPv4 header checksum.
    for (const Packet& p : packets) {
        if (p.ip && p.ip->checksum_valid.has_value() && !*p.ip->checksum_valid) {
            Finding f;
            f.rule_id = "bad-ipv4-checksum";
            f.severity = "low";
            f.title = "Invalid IPv4 header checksum";
            f.source = p.ip->src;
            f.detail = "Packet from " + p.ip->src + " to " + p.ip->dst +
                       " fails IPv4 header checksum verification";
            f.packet_indexes = {p.index};
            findings.push_back(f);
        }
    }

    std::sort(findings.begin(), findings.end(), [](const Finding& a, const Finding& b) {
        if (severity_rank(a.severity) != severity_rank(b.severity))
            return severity_rank(a.severity) < severity_rank(b.severity);
        if (a.rule_id != b.rule_id) return a.rule_id < b.rule_id;
        return a.source < b.source;
    });
    return findings;
}

}  // namespace npa
