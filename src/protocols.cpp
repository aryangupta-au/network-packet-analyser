#include "npa/protocols.hpp"
#include <algorithm>
#include <cctype>

namespace npa {
namespace {
uint16_t be16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
}  // namespace

std::optional<DnsInfo> parse_dns(const uint8_t* data, size_t len) {
    if (len < 12) return std::nullopt;
    DnsInfo info;
    info.transaction_id = be16(data);
    uint16_t flags = be16(data + 2);
    info.is_response = (flags & 0x8000) != 0;
    uint16_t qdcount = be16(data + 4);
    if (qdcount < 1) return std::nullopt;
    size_t pos = 12;
    std::string name;
    size_t longest = 0;
    while (true) {
        if (pos >= len) return std::nullopt;
        uint8_t label_len = data[pos];
        if (label_len == 0) { pos += 1; break; }
        if (label_len & 0xC0) return std::nullopt;  // compression not in question
        if (pos + 1 + label_len > len) return std::nullopt;
        if (!name.empty()) name += '.';
        name.append(reinterpret_cast<const char*>(data + pos + 1), label_len);
        longest = std::max(longest, static_cast<size_t>(label_len));
        pos += 1 + label_len;
    }
    if (pos + 4 > len || name.empty()) return std::nullopt;
    info.qname = name;
    info.qtype = be16(data + pos);
    info.longest_label = longest;
    return info;
}

std::optional<HttpInfo> parse_http_request(const uint8_t* data, size_t len) {
    static const char* kMethods[] = {"GET", "POST", "PUT", "DELETE", "HEAD",
                                     "OPTIONS", "PATCH"};
    std::string text(reinterpret_cast<const char*>(data), std::min(len, size_t{4096}));
    size_t line_end = text.find("\r\n");
    if (line_end == std::string::npos) line_end = text.find('\n');
    if (line_end == std::string::npos) return std::nullopt;
    std::string line = text.substr(0, line_end);
    size_t sp1 = line.find(' ');
    if (sp1 == std::string::npos) return std::nullopt;
    std::string method = line.substr(0, sp1);
    bool known = false;
    for (const char* m : kMethods) if (method == m) known = true;
    if (!known) return std::nullopt;
    size_t sp2 = line.find(' ', sp1 + 1);
    if (sp2 == std::string::npos) return std::nullopt;
    std::string version = line.substr(sp2 + 1);
    if (version.rfind("HTTP/", 0) != 0) return std::nullopt;
    HttpInfo info;
    info.method = method;
    info.path = line.substr(sp1 + 1, sp2 - sp1 - 1);
    info.version = version;
    // Host header (case-insensitive), if present.
    std::string lower = text;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    size_t host_pos = lower.find("\nhost:");
    if (host_pos != std::string::npos) {
        size_t start = host_pos + 6;
        while (start < text.size() && text[start] == ' ') ++start;
        size_t end = text.find_first_of("\r\n", start);
        info.host = text.substr(start, end - start);
    }
    return info;
}

std::optional<std::string> parse_tls_sni(const uint8_t* data, size_t len) {
    // TLS record: type(1)=22 handshake, version(2), length(2)
    if (len < 5 || data[0] != 0x16) return std::nullopt;
    size_t record_len = be16(data + 3);
    size_t end = std::min(len, 5 + record_len);
    size_t pos = 5;
    // Handshake: type(1)=1 ClientHello, length(3)
    if (pos + 4 > end || data[pos] != 0x01) return std::nullopt;
    pos += 4;
    // client_version(2) + random(32)
    if (pos + 34 > end) return std::nullopt;
    pos += 34;
    // session_id: length(1) + bytes
    if (pos >= end) return std::nullopt;
    pos += 1 + data[pos];
    // cipher_suites: length(2) + bytes
    if (pos + 2 > end) return std::nullopt;
    pos += 2 + be16(data + pos);
    // compression_methods: length(1) + bytes
    if (pos >= end) return std::nullopt;
    pos += 1 + data[pos];
    // extensions: length(2), then type(2)+length(2)+data each
    if (pos + 2 > end) return std::nullopt;
    size_t ext_end = std::min(end, pos + 2 + be16(data + pos));
    pos += 2;
    while (pos + 4 <= ext_end) {
        uint16_t ext_type = be16(data + pos);
        size_t ext_len = be16(data + pos + 2);
        size_t ext_data = pos + 4;
        if (ext_data + ext_len > ext_end) return std::nullopt;
        if (ext_type == 0x0000 && ext_len >= 5) {  // server_name
            // list length(2), name type(1)=0 host_name, name length(2), name
            size_t p = ext_data + 2;
            if (data[p] != 0) return std::nullopt;
            size_t name_len = be16(data + p + 1);
            if (p + 3 + name_len > ext_data + ext_len) return std::nullopt;
            return std::string(reinterpret_cast<const char*>(data + p + 3), name_len);
        }
        pos = ext_data + ext_len;
    }
    return std::nullopt;
}

std::string service_name(uint16_t port) {
    switch (port) {
        case 22: return "ssh";
        case 25: return "smtp";
        case 53: return "domain";
        case 80: return "http";
        case 443: return "https";
        case 3306: return "mysql";
        case 3389: return "rdp";
        case 5432: return "postgresql";
        case 8080: return "http-alt";
        default: return "";
    }
}

bool contains_case_insensitive(const std::string& haystack, const std::string& needle) {
    if (needle.empty() || needle.size() > haystack.size()) return false;
    auto lower = [](std::string s) {
        std::transform(s.begin(), s.end(), s.begin(),
                       [](unsigned char c) { return std::tolower(c); });
        return s;
    };
    return lower(haystack).find(lower(needle)) != std::string::npos;
}

}  // namespace npa
