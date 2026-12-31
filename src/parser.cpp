#include "npa/parser.hpp"
#include "npa/protocols.hpp"
#include <cctype>
#include <cstdio>
#include <fstream>
#include <sstream>

namespace npa {
namespace {
uint16_t be16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
uint32_t be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
std::string trim(const std::string& s) {
    size_t b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return "";
    size_t e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}
}  // namespace

bool decode_hex(const std::string& text, std::vector<uint8_t>& out, std::string& error) {
    out.clear();
    std::string digits;
    for (size_t i = 0; i < text.size(); ++i) {
        char c = text[i];
        if (std::isspace(static_cast<unsigned char>(c)) || c == ':' || c == '-') continue;
        if (c == '0' && i + 1 < text.size() && (text[i + 1] == 'x' || text[i + 1] == 'X')) {
            ++i;
            continue;
        }
        if (hex_val(c) < 0) {
            error = std::string("invalid hex character '") + c + "'";
            return false;
        }
        digits += c;
    }
    if (digits.empty()) { error = "empty hex string"; return false; }
    if (digits.size() % 2 != 0) { error = "odd number of hex digits"; return false; }
    for (size_t i = 0; i < digits.size(); i += 2)
        out.push_back(static_cast<uint8_t>(hex_val(digits[i]) * 16 + hex_val(digits[i + 1])));
    return true;
}

std::string mac_to_string(const uint8_t* p) {
    char buf[18];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  p[0], p[1], p[2], p[3], p[4], p[5]);
    return buf;
}

std::string ipv4_to_string(const uint8_t* p) {
    return std::to_string(p[0]) + "." + std::to_string(p[1]) + "." +
           std::to_string(p[2]) + "." + std::to_string(p[3]);
}

std::string ipv6_to_string(const uint8_t* p) {
    // RFC 5952-style: longest run of zero groups (length >= 2) becomes "::".
    uint16_t g[8];
    for (int i = 0; i < 8; ++i) g[i] = be16(p + 2 * i);
    int best_start = -1, best_len = 0, cur_start = -1, cur_len = 0;
    for (int i = 0; i < 8; ++i) {
        if (g[i] == 0) {
            if (cur_start < 0) { cur_start = i; cur_len = 1; } else ++cur_len;
            if (cur_len > best_len) { best_len = cur_len; best_start = cur_start; }
        } else { cur_start = -1; cur_len = 0; }
    }
    if (best_len < 2) best_start = -1;
    std::string out;
    for (int i = 0; i < 8;) {
        if (i == best_start) {
            if (out.empty() || out.back() != ':') out += ':';
            out += ':';
            i += best_len;
            continue;
        }
        if (!out.empty() && out.back() != ':') out += ':';
        char buf[8];
        std::snprintf(buf, sizeof(buf), "%x", g[i]);
        out += buf;
        ++i;
    }
    if (out.empty()) out = "::";
    return out;
}

uint16_t internet_checksum(const uint8_t* data, size_t len) {
    uint32_t sum = 0;
    size_t i = 0;
    for (; i + 1 < len; i += 2) sum += be16(data + i);
    if (i < len) sum += uint32_t(data[i]) << 8;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<uint16_t>(~sum & 0xFFFF);
}

bool parse_frame(const std::vector<uint8_t>& frame, double timestamp,
                 size_t index, Packet& out, std::string& error) {
    out = Packet{};
    out.index = index;
    out.timestamp = timestamp;
    out.raw = frame;
    if (frame.size() < 14) { error = "frame shorter than Ethernet header"; return false; }
    out.eth.dst_mac = mac_to_string(frame.data());
    out.eth.src_mac = mac_to_string(frame.data() + 6);
    out.eth.ethertype = be16(frame.data() + 12);
    size_t off = 14;
    if (out.eth.ethertype == 0x8100) {  // 802.1Q VLAN tag
        if (frame.size() < 18) { error = "truncated VLAN tag"; return false; }
        out.eth.vlan_id = be16(frame.data() + 14) & 0x0FFF;
        out.eth.ethertype = be16(frame.data() + 16);
        off = 18;
    }
    out.eth.header_len = off;
    out.payload_offset = off;
    out.payload_len = frame.size() - off;

    if (out.eth.ethertype == 0x0800) {  // IPv4
        if (frame.size() < off + 20) { error = "truncated IPv4 header"; return false; }
        const uint8_t* ip = frame.data() + off;
        if ((ip[0] >> 4) != 4) { error = "ethertype IPv4 but version nibble is not 4"; return false; }
        size_t ihl = (ip[0] & 0x0F) * 4;
        if (ihl < 20 || frame.size() < off + ihl) { error = "invalid IPv4 header length"; return false; }
        IpInfo info;
        info.version = 4;
        info.header_len = ihl;
        info.total_length = be16(ip + 2);
        info.identification = be16(ip + 4);
        uint16_t frag = be16(ip + 6);
        info.dont_fragment = (frag & 0x4000) != 0;
        info.more_fragments = (frag & 0x2000) != 0;
        info.fragment_offset = frag & 0x1FFF;
        info.ttl_or_hop_limit = ip[8];
        info.protocol = ip[9];
        info.src = ipv4_to_string(ip + 12);
        info.dst = ipv4_to_string(ip + 16);
        info.checksum_valid = internet_checksum(ip, ihl) == 0;
        out.ip = info;
        off += ihl;
    } else if (out.eth.ethertype == 0x86DD) {  // IPv6
        if (frame.size() < off + 40) { error = "truncated IPv6 header"; return false; }
        const uint8_t* ip = frame.data() + off;
        if ((ip[0] >> 4) != 6) { error = "ethertype IPv6 but version nibble is not 6"; return false; }
        IpInfo info;
        info.version = 6;
        info.header_len = 40;
        info.traffic_class = ((ip[0] & 0x0F) << 4) | (ip[1] >> 4);
        info.flow_label = be32(ip) & 0x000FFFFF;
        info.total_length = 40 + be16(ip + 4);
        info.protocol = ip[6];  // next header; extension headers not walked
        info.ttl_or_hop_limit = ip[7];
        info.src = ipv6_to_string(ip + 8);
        info.dst = ipv6_to_string(ip + 24);
        out.ip = info;
        off += 40;
    } else {
        return true;  // non-IP ethertype: Ethernet info only
    }

    const uint8_t* seg = frame.data() + off;
    size_t seg_len = frame.size() - off;
    int proto = out.ip->protocol;
    size_t transport_header = 0;

    if (proto == 6) {  // TCP
        if (seg_len < 20) { error = "truncated TCP header"; return false; }
        TcpInfo tcp;
        tcp.src_port = be16(seg);
        tcp.dst_port = be16(seg + 2);
        tcp.seq = be32(seg + 4);
        tcp.ack = be32(seg + 8);
        transport_header = (seg[12] >> 4) * 4;
        if (transport_header < 20 || transport_header > seg_len) {
            error = "invalid TCP header length"; return false;
        }
        uint8_t flags = seg[13];
        tcp.fin = flags & 0x01; tcp.syn = flags & 0x02; tcp.rst = flags & 0x04;
        tcp.psh = flags & 0x08; tcp.ack_flag = flags & 0x10; tcp.urg = flags & 0x20;
        tcp.ece = flags & 0x40; tcp.cwr = flags & 0x80;
        tcp.window = be16(seg + 14);
        tcp.header_len = transport_header;
        out.tcp = tcp;
    } else if (proto == 17) {  // UDP
        if (seg_len < 8) { error = "truncated UDP header"; return false; }
        UdpInfo udp;
        udp.src_port = be16(seg);
        udp.dst_port = be16(seg + 2);
        udp.length = be16(seg + 4);
        transport_header = 8;
        out.udp = udp;
    } else if (proto == 1 || proto == 58) {  // ICMP / ICMPv6
        if (seg_len < 4) { error = "truncated ICMP header"; return false; }
        IcmpInfo icmp;
        icmp.type = seg[0];
        icmp.code = seg[1];
        transport_header = 8 <= seg_len ? 8 : seg_len;
        out.icmp = icmp;
    } else {
        out.payload_offset = off;
        out.payload_len = seg_len;
        return true;
    }

    out.payload_offset = off + transport_header;
    out.payload_len = seg_len - transport_header;
    const uint8_t* payload = frame.data() + out.payload_offset;

    uint16_t sport = out.tcp ? out.tcp->src_port : (out.udp ? out.udp->src_port : 0);
    uint16_t dport = out.tcp ? out.tcp->dst_port : (out.udp ? out.udp->dst_port : 0);
    if (out.udp && (sport == 53 || dport == 53))
        out.dns = parse_dns(payload, out.payload_len);
    if (out.tcp && out.payload_len > 0) {
        if (dport == 80 || sport == 80 || dport == 8080)
            out.http = parse_http_request(payload, out.payload_len);
        if (!out.http && (dport == 443 || sport == 443))
            out.tls_sni = parse_tls_sni(payload, out.payload_len);
    }
    return true;
}

CaptureResult parse_capture_text(const std::string& text) {
    CaptureResult result;
    std::istringstream stream(text);
    std::string line;
    size_t line_no = 0;
    double auto_ts = 0.0;
    while (std::getline(stream, line)) {
        ++line_no;
        std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;
        double ts = auto_ts;
        std::string hex = t;
        // Optional leading timestamp: first token parses as a number and
        // the remainder is hex.
        std::istringstream ls(t);
        std::string first, rest;
        ls >> first;
        std::getline(ls, rest);
        rest = trim(rest);
        if (!rest.empty()) {
            try {
                size_t used = 0;
                double value = std::stod(first, &used);
                if (used == first.size()) { ts = value; hex = rest; }
            } catch (...) { /* first token is part of the hex */ }
        }
        std::vector<uint8_t> frame;
        std::string error;
        if (!decode_hex(hex, frame, error)) {
            result.errors.push_back("line " + std::to_string(line_no) + ": " + error);
            continue;
        }
        Packet packet;
        if (!parse_frame(frame, ts, result.packets.size() + 1, packet, error)) {
            result.errors.push_back("line " + std::to_string(line_no) + ": " + error);
            continue;
        }
        result.packets.push_back(packet);
        auto_ts = ts + 1.0;
    }
    return result;
}

bool parse_capture_file(const std::string& path, CaptureResult& out, std::string& error) {
    std::ifstream in(path);
    if (!in) { error = "cannot open input file: " + path; return false; }
    std::ostringstream ss;
    ss << in.rdbuf();
    out = parse_capture_text(ss.str());
    return true;
}

}  // namespace npa
