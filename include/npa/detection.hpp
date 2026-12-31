#pragma once
#include "npa/types.hpp"
#include <vector>

namespace npa {

struct DetectionConfig {
    size_t port_scan_distinct_ports = 10;  // distinct dst ports, one src->dst
    double port_scan_window_seconds = 60.0;
    size_t syn_flood_syn_count = 15;       // SYNs from one src to one dst:port
    double syn_flood_window_seconds = 10.0;
    size_t dns_long_label = 40;            // single label length heuristic
    size_t dns_long_name = 80;             // full qname length heuristic
    size_t dns_query_rate = 20;            // queries per src per window
    double dns_rate_window_seconds = 60.0;
    size_t icmp_oversized_payload = 512;   // bytes of ICMP payload
};

// Heuristic detection rules (see docs/detection-rules.md). Findings are
// sorted by severity (critical first), then rule id, then source.
std::vector<Finding> detect(const std::vector<Packet>& packets,
                            const DetectionConfig& config = DetectionConfig{});

}  // namespace npa
