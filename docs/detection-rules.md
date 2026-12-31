# Detection rules

All rules are transparent heuristics with configurable thresholds
(`DetectionConfig` in `include/npa/detection.hpp`). They are teaching
approximations of ideas used in real network detection, not a substitute
for an IDS. Findings carry severity, the host involved, a plain-English
detail and the packet indexes that triggered them, sorted critical-first.

| Rule id | Severity | Logic (defaults) |
|---|---|---|
| `syn-flood` | critical | ≥15 bare SYNs (SYN without ACK) from one source to one destination port within 10 s |
| `port-scan` | high | ≥10 distinct destination ports from one source to one destination within 60 s |
| `cleartext-credentials` | high | HTTP payload contains `password=`, `passwd=`, `api_key=`, `apikey=`, `secret=` or `token=` (the value is never printed) |
| `dns-tunnelling` | medium | DNS query with a single label ≥40 chars or a full name ≥80 chars |
| `dns-high-rate` | medium | ≥20 DNS queries from one source within 60 s |
| `icmp-oversized` | low | ICMP payload larger than 512 bytes |
| `bad-ipv4-checksum` | low | IPv4 header fails one's-complement checksum verification |

## Known false-positive shapes

- A legitimate client opening many short connections (for example a
  health checker) can look like a port scan to the distinct-ports rule.
- CDN or telemetry hostnames can contain long labels and trip the DNS
  length heuristic.
- The SYN-flood rule counts retransmissions and does not check whether
  handshakes complete, so a lossy link can inflate the count.

Tuning thresholds per environment, and correlating with completed
handshakes, would be the next step in a production version.
