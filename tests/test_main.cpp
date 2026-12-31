// Lightweight self-contained test harness (no external framework).
// Build and run with `make test`.
#include "npa/cli.hpp"
#include "npa/detection.hpp"
#include "npa/flow.hpp"
#include "npa/parser.hpp"
#include "npa/protocols.hpp"
#include "npa/report.hpp"
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        ++g_checks;                                                        \
        if (!(cond)) {                                                     \
            ++g_failures;                                                  \
            std::cout << "FAIL " << __FILE__ << ":" << __LINE__ << ": "    \
                      << #cond << "\n";                                    \
        }                                                                  \
    } while (0)

#define CHECK_EQ(a, b)                                                     \
    do {                                                                   \
        ++g_checks;                                                        \
        if (!((a) == (b))) {                                               \
            ++g_failures;                                                  \
            std::cout << "FAIL " << __LINE__ << ": " << #a << " == " << #b \
                      << " (got " << (a) << " vs " << (b) << ")\n";        \
        }                                                                  \
    } while (0)

using Bytes = std::vector<uint8_t>;

static void put16(Bytes& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v & 0xFF));
}
static void put32(Bytes& b, uint32_t v) {
    put16(b, static_cast<uint16_t>(v >> 16));
    put16(b, static_cast<uint16_t>(v & 0xFFFF));
}
static Bytes ip_bytes(const std::string& ip) {
    Bytes b;
    size_t start = 0;
    while (true) {
        size_t dot = ip.find('.', start);
        b.push_back(static_cast<uint8_t>(std::stoi(ip.substr(start, dot - start))));
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    return b;
}
static Bytes ipv4_packet(const std::string& src, const std::string& dst, int proto,
                         const Bytes& payload, bool bad_checksum = false) {
    Bytes h = {0x45, 0};
    put16(h, static_cast<uint16_t>(20 + payload.size()));
    put16(h, 1);
    put16(h, 0x4000);
    h.push_back(64);
    h.push_back(static_cast<uint8_t>(proto));
    put16(h, 0);
    Bytes s = ip_bytes(src), d = ip_bytes(dst);
    h.insert(h.end(), s.begin(), s.end());
    h.insert(h.end(), d.begin(), d.end());
    uint16_t csum = npa::internet_checksum(h.data(), h.size());
    if (bad_checksum) csum ^= 0x00FF;
    h[10] = static_cast<uint8_t>(csum >> 8);
    h[11] = static_cast<uint8_t>(csum & 0xFF);
    h.insert(h.end(), payload.begin(), payload.end());
    return h;
}
static Bytes eth_frame(const Bytes& payload, uint16_t ethertype = 0x0800) {
    Bytes f = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
               0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    put16(f, ethertype);
    f.insert(f.end(), payload.begin(), payload.end());
    return f;
}
static Bytes tcp_segment(uint16_t sport, uint16_t dport, uint8_t flags,
                         const std::string& payload = "", uint32_t seq = 1000,
                         uint32_t ack = 0) {
    Bytes h;
    put16(h, sport);
    put16(h, dport);
    put32(h, seq);
    put32(h, ack);
    h.push_back(5 << 4);
    h.push_back(flags);
    put16(h, 64240);
    put16(h, 0);
    put16(h, 0);
    h.insert(h.end(), payload.begin(), payload.end());
    return h;
}
static Bytes udp_datagram(uint16_t sport, uint16_t dport, const Bytes& payload) {
    Bytes h;
    put16(h, sport);
    put16(h, dport);
    put16(h, static_cast<uint16_t>(8 + payload.size()));
    put16(h, 0);
    h.insert(h.end(), payload.begin(), payload.end());
    return h;
}
static Bytes dns_query(const std::string& name, uint16_t qtype = 1, bool response = false) {
    Bytes m;
    put16(m, 0x1234);
    put16(m, response ? 0x8180 : 0x0100);
    put16(m, 1);
    put16(m, 0);
    put16(m, 0);
    put16(m, 0);
    size_t start = 0;
    while (true) {
        size_t dot = name.find('.', start);
        std::string label = name.substr(start, dot - start);
        m.push_back(static_cast<uint8_t>(label.size()));
        m.insert(m.end(), label.begin(), label.end());
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    m.push_back(0);
    put16(m, qtype);
    put16(m, 1);
    return m;
}
static npa::Packet must_parse(const Bytes& frame, double ts = 0.0, size_t index = 1) {
    npa::Packet p;
    std::string error;
    bool ok = npa::parse_frame(frame, ts, index, p, error);
    CHECK(ok);
    if (!ok) std::cout << "  parse error: " << error << "\n";
    return p;
}
static npa::Packet tcp_packet(const std::string& src, const std::string& dst,
                              uint16_t sport, uint16_t dport, uint8_t flags,
                              double ts, size_t index,
                              const std::string& payload = "") {
    return must_parse(eth_frame(ipv4_packet(
        src, dst, 6, tcp_segment(sport, dport, flags, payload))), ts, index);
}

int main() {
    // --- hex decoding ---
    {
        Bytes out;
        std::string error;
        CHECK(npa::decode_hex("de ad:be:ef", out, error));
        CHECK_EQ(out.size(), size_t{4});
        CHECK_EQ(int(out[0]), 0xDE);
        CHECK(npa::decode_hex("0x01 0x02", out, error));
        CHECK_EQ(out.size(), size_t{2});
        CHECK(!npa::decode_hex("abc", out, error));       // odd length
        CHECK(!npa::decode_hex("zz", out, error));        // non-hex
        CHECK(!npa::decode_hex("", out, error));          // empty
    }

    // --- address formatting ---
    {
        uint8_t mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
        CHECK_EQ(npa::mac_to_string(mac), std::string("aa:bb:cc:dd:ee:ff"));
        uint8_t v4[4] = {192, 168, 1, 10};
        CHECK_EQ(npa::ipv4_to_string(v4), std::string("192.168.1.10"));
        uint8_t v6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};
        CHECK_EQ(npa::ipv6_to_string(v6), std::string("2001:db8::10"));
        uint8_t loop[16] = {0};
        loop[15] = 1;
        CHECK_EQ(npa::ipv6_to_string(loop), std::string("::1"));
    }

    // --- Ethernet + IPv4 + TCP parsing ---
    {
        auto p = tcp_packet("192.168.1.10", "203.0.113.80", 49152, 80, 0x02, 0.0, 1);
        CHECK_EQ(p.eth.src_mac, std::string("aa:bb:cc:dd:ee:ff"));
        CHECK_EQ(p.eth.ethertype, 0x0800);
        CHECK(p.ip.has_value());
        CHECK_EQ(p.ip->version, 4);
        CHECK_EQ(p.ip->src, std::string("192.168.1.10"));
        CHECK_EQ(p.ip->dst, std::string("203.0.113.80"));
        CHECK_EQ(p.ip->ttl_or_hop_limit, 64);
        CHECK(p.ip->dont_fragment);
        CHECK(p.ip->checksum_valid.has_value() && *p.ip->checksum_valid);
        CHECK(p.tcp.has_value());
        CHECK(p.tcp->syn);
        CHECK(!p.tcp->ack_flag);
        CHECK_EQ(p.tcp->flags_string(), std::string("SYN"));
        CHECK_EQ(p.tcp->seq, 1000u);
        CHECK_EQ(p.summary_protocol(), std::string("TCP"));
    }
    {
        // Bad IPv4 checksum is reported, not fatal.
        Bytes frame = eth_frame(ipv4_packet(
            "192.168.1.10", "203.0.113.80", 6,
            tcp_segment(49152, 80, 0x02), /*bad_checksum=*/true));
        auto p = must_parse(frame);
        CHECK(p.ip->checksum_valid.has_value() && !*p.ip->checksum_valid);
    }
    {
        // Truncated and non-IP frames.
        npa::Packet p;
        std::string error;
        CHECK(!npa::parse_frame(Bytes{0x00, 0x01}, 0.0, 1, p, error));
        Bytes arp = eth_frame(Bytes(28, 0), 0x0806);
        CHECK(npa::parse_frame(arp, 0.0, 1, p, error));
        CHECK(!p.ip.has_value());
        CHECK_EQ(p.summary_protocol(), std::string("Ethernet"));
    }
    {
        // VLAN-tagged frame.
        Bytes inner = ipv4_packet("10.0.0.1", "10.0.0.2", 6,
                                  tcp_segment(1234, 22, 0x02));
        Bytes frame = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                       0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
        put16(frame, 0x8100);
        put16(frame, 42);  // VLAN 42
        put16(frame, 0x0800);
        frame.insert(frame.end(), inner.begin(), inner.end());
        auto p = must_parse(frame);
        CHECK(p.eth.vlan_id.has_value());
        CHECK_EQ(*p.eth.vlan_id, 42);
        CHECK(p.tcp.has_value());
    }

    // --- IPv6 header basics ---
    {
        Bytes ip6;
        put32(ip6, 0x60000000);
        Bytes payload = udp_datagram(53200, 53, dns_query("www.example.com.au", 28));
        put16(ip6, static_cast<uint16_t>(payload.size()));
        ip6.push_back(17);
        ip6.push_back(64);
        uint8_t src[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};
        uint8_t dst[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53};
        ip6.insert(ip6.end(), src, src + 16);
        ip6.insert(ip6.end(), dst, dst + 16);
        ip6.insert(ip6.end(), payload.begin(), payload.end());
        auto p = must_parse(eth_frame(ip6, 0x86DD));
        CHECK_EQ(p.ip->version, 6);
        CHECK_EQ(p.ip->src, std::string("2001:db8::10"));
        CHECK_EQ(p.ip->ttl_or_hop_limit, 64);
        CHECK(p.udp.has_value());
        CHECK(p.dns.has_value());
    }

    // --- UDP + DNS ---
    {
        Bytes frame = eth_frame(ipv4_packet(
            "192.168.1.10", "192.168.1.1", 17,
            udp_datagram(53100, 53, dns_query("www.example.com.au"))));
        auto p = must_parse(frame);
        CHECK(p.udp.has_value());
        CHECK_EQ(p.udp->dst_port, 53);
        CHECK(p.dns.has_value());
        CHECK_EQ(p.dns->qname, std::string("www.example.com.au"));
        CHECK_EQ(p.dns->qtype_name(), std::string("A"));
        CHECK(!p.dns->is_response);
        CHECK_EQ(p.dns->longest_label, size_t{7});
        CHECK_EQ(p.summary_protocol(), std::string("DNS"));
        // Response flag + AAAA qtype.
        auto resp = npa::parse_dns(dns_query("x.example.com", 28, true).data(),
                                   dns_query("x.example.com", 28, true).size());
        CHECK(resp.has_value() && resp->is_response);
        CHECK_EQ(resp->qtype_name(), std::string("AAAA"));
        // Garbage is rejected.
        Bytes junk = {0x01, 0x02, 0x03};
        CHECK(!npa::parse_dns(junk.data(), junk.size()).has_value());
    }

    // --- ICMP ---
    {
        Bytes icmp = {8, 0, 0, 0, 0x12, 0x34, 0, 1};
        std::string data = "synthetic-ping";
        icmp.insert(icmp.end(), data.begin(), data.end());
        auto p = must_parse(eth_frame(ipv4_packet("192.168.1.10", "192.168.1.1", 1, icmp)));
        CHECK(p.icmp.has_value());
        CHECK_EQ(p.icmp->type_name(), std::string("Echo Request"));
        CHECK_EQ(p.payload_len, data.size());
    }

    // --- HTTP detection ---
    {
        std::string get = "GET /index.html HTTP/1.1\r\nHost: www.example.com.au\r\n\r\n";
        auto p = tcp_packet("192.168.1.10", "203.0.113.80", 49152, 80, 0x18, 0, 1, get);
        CHECK(p.http.has_value());
        CHECK_EQ(p.http->method, std::string("GET"));
        CHECK_EQ(p.http->path, std::string("/index.html"));
        CHECK(p.http->host.has_value());
        CHECK_EQ(*p.http->host, std::string("www.example.com.au"));
        CHECK_EQ(p.summary_protocol(), std::string("HTTP"));
        // Non-HTTP payload on port 80 does not match.
        auto q = tcp_packet("192.168.1.10", "203.0.113.80", 49152, 80, 0x18, 0, 1,
                            "hello there\r\n\r\n");
        CHECK(!q.http.has_value());
    }

    // --- TLS ClientHello SNI ---
    {
        // Build a minimal ClientHello with SNI portal.example.com.au.
        std::string name = "portal.example.com.au";
        Bytes ext_data;
        put16(ext_data, static_cast<uint16_t>(name.size() + 3));
        ext_data.push_back(0);
        put16(ext_data, static_cast<uint16_t>(name.size()));
        ext_data.insert(ext_data.end(), name.begin(), name.end());
        Bytes ext;
        put16(ext, 0);
        put16(ext, static_cast<uint16_t>(ext_data.size()));
        ext.insert(ext.end(), ext_data.begin(), ext_data.end());
        Bytes body = {0x03, 0x03};
        body.insert(body.end(), 32, 0xAB);          // random
        body.push_back(0);                          // session id length
        put16(body, 2); put16(body, 0x1301);        // cipher suites
        body.push_back(1); body.push_back(0);       // compression
        put16(body, static_cast<uint16_t>(ext.size()));
        body.insert(body.end(), ext.begin(), ext.end());
        Bytes record = {0x16, 0x03, 0x01};
        put16(record, static_cast<uint16_t>(body.size() + 4));
        record.push_back(0x01);
        record.push_back(0);
        put16(record, static_cast<uint16_t>(body.size()));
        record.insert(record.end(), body.begin(), body.end());
        auto sni = npa::parse_tls_sni(record.data(), record.size());
        CHECK(sni.has_value());
        CHECK_EQ(*sni, name);
        // Non-TLS payload returns nullopt.
        Bytes junk = {'G', 'E', 'T', ' ', '/'};
        CHECK(!npa::parse_tls_sni(junk.data(), junk.size()).has_value());
        // Full packet path on port 443.
        std::string payload(record.begin(), record.end());
        auto p = tcp_packet("192.168.1.10", "198.51.100.44", 49200, 443, 0x18, 0, 1, payload);
        CHECK(p.tls_sni.has_value());
        CHECK_EQ(*p.tls_sni, name);
        CHECK_EQ(p.summary_protocol(), std::string("TLS"));
    }

    // --- capture text parsing ---
    {
        Bytes frame = eth_frame(ipv4_packet(
            "192.168.1.10", "203.0.113.80", 6, tcp_segment(49152, 80, 0x02)));
        std::string hex;
        const char* digits = "0123456789abcdef";
        for (uint8_t b : frame) { hex += digits[b >> 4]; hex += digits[b & 0xF]; }
        std::string text = "# comment\n\n0.50 " + hex + "\nnot-hex-at-all\n1.50 " + hex + "\n";
        auto result = npa::parse_capture_text(text);
        CHECK_EQ(result.packets.size(), size_t{2});
        CHECK_EQ(result.errors.size(), size_t{1});
        CHECK_EQ(result.packets[0].timestamp, 0.50);
        CHECK_EQ(result.packets[1].index, size_t{2});
    }

    // --- flows and statistics ---
    {
        std::vector<npa::Packet> packets;
        packets.push_back(tcp_packet("192.168.1.10", "203.0.113.80", 49152, 80, 0x02, 0.0, 1));
        packets.push_back(tcp_packet("203.0.113.80", "192.168.1.10", 80, 49152, 0x12, 0.1, 2));
        packets.push_back(tcp_packet("192.168.1.10", "203.0.113.80", 49152, 80, 0x10, 0.2, 3));
        packets.push_back(tcp_packet("192.168.1.10", "203.0.113.80", 49152, 80, 0x11, 1.0, 4));
        auto flows = npa::build_flows(packets);
        CHECK_EQ(flows.size(), size_t{1});
        CHECK_EQ(flows[0].total_packets(), size_t{4});
        CHECK_EQ(flows[0].tcp_state, std::string("CLOSED"));
        CHECK_EQ(flows[0].initiator, std::string("192.168.1.10:49152"));
        CHECK(flows[0].duration() > 0.99 && flows[0].duration() < 1.01);
        CHECK(flows[0].packets_a_to_b + flows[0].packets_b_to_a == 4);

        // Unanswered SYN stays SYN-SENT.
        std::vector<npa::Packet> lone = {
            tcp_packet("192.168.1.10", "203.0.113.80", 49152, 22, 0x02, 0.0, 1)};
        CHECK_EQ(npa::build_flows(lone)[0].tcp_state, std::string("SYN-SENT (no reply)"));
        // RST marks the flow RESET.
        std::vector<npa::Packet> reset = {
            tcp_packet("192.168.1.10", "203.0.113.80", 49152, 22, 0x02, 0.0, 1),
            tcp_packet("203.0.113.80", "192.168.1.10", 22, 49152, 0x14, 0.1, 2)};
        CHECK_EQ(npa::build_flows(reset)[0].tcp_state, std::string("RESET"));

        auto stats = npa::protocol_statistics(packets);
        CHECK_EQ(stats.total_packets, size_t{4});
        CHECK_EQ(stats.packets_by_protocol["TCP"], size_t{4});
        auto talkers = npa::top_talkers(packets, 5);
        CHECK_EQ(talkers.size(), size_t{2});
        CHECK(talkers[0].total_bytes() >= talkers[1].total_bytes());
        CHECK_EQ(npa::top_talkers(packets, 1).size(), size_t{1});
    }

    // --- detection rules ---
    {
        // Port scan: 12 distinct ports in the window.
        std::vector<npa::Packet> scan;
        uint16_t ports[] = {21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 8080};
        for (int i = 0; i < 12; ++i)
            scan.push_back(tcp_packet("192.168.1.66", "203.0.113.80",
                                      static_cast<uint16_t>(40000 + i), ports[i],
                                      0x02, i * 0.5, static_cast<size_t>(i + 1)));
        auto findings = npa::detect(scan);
        bool saw_scan = false;
        for (auto& f : findings) if (f.rule_id == "port-scan") saw_scan = true;
        CHECK(saw_scan);

        // Below threshold: no finding.
        std::vector<npa::Packet> quiet(scan.begin(), scan.begin() + 5);
        bool quiet_scan = false;
        for (auto& f : npa::detect(quiet)) if (f.rule_id == "port-scan") quiet_scan = true;
        CHECK(!quiet_scan);
    }
    {
        // SYN flood: 18 SYNs to one port inside 10 seconds.
        std::vector<npa::Packet> flood;
        for (int i = 0; i < 18; ++i)
            flood.push_back(tcp_packet("192.168.1.66", "198.51.100.44",
                                       static_cast<uint16_t>(41000 + i), 443,
                                       0x02, i * 0.2, static_cast<size_t>(i + 1)));
        bool saw = false;
        std::string severity;
        for (auto& f : npa::detect(flood))
            if (f.rule_id == "syn-flood") { saw = true; severity = f.severity; }
        CHECK(saw);
        CHECK_EQ(severity, std::string("critical"));
    }
    {
        // Cleartext credentials in an HTTP POST.
        std::string post = "POST /login HTTP/1.1\r\nHost: x.example.com.au\r\n\r\n"
                           "username=demo&password=synthetic";
        std::vector<npa::Packet> pkts = {
            tcp_packet("192.168.1.10", "203.0.113.80", 49300, 80, 0x18, 0, 1, post)};
        bool saw = false;
        for (auto& f : npa::detect(pkts))
            if (f.rule_id == "cleartext-credentials") {
                saw = true;
                CHECK(f.detail.find("synthetic") == std::string::npos);  // value hidden
            }
        CHECK(saw);
    }
    {
        // DNS long label + high rate.
        std::vector<npa::Packet> pkts;
        std::string long_name = std::string(45, 'a') + ".tunnel.example.com.au";
        for (int i = 0; i < 22; ++i) {
            std::string name = i == 0 ? long_name
                                      : "q" + std::to_string(i) + ".example.com.au";
            Bytes frame = eth_frame(ipv4_packet(
                "192.168.1.66", "192.168.1.1", 17,
                udp_datagram(53300, 53, dns_query(name, 16))));
            pkts.push_back(must_parse(frame, i * 1.0, static_cast<size_t>(i + 1)));
        }
        bool saw_tunnel = false, saw_rate = false;
        for (auto& f : npa::detect(pkts)) {
            if (f.rule_id == "dns-tunnelling") saw_tunnel = true;
            if (f.rule_id == "dns-high-rate") saw_rate = true;
        }
        CHECK(saw_tunnel);
        CHECK(saw_rate);
    }
    {
        // Oversized ICMP + bad checksum findings.
        Bytes icmp = {8, 0, 0, 0, 0, 1, 0, 1};
        icmp.insert(icmp.end(), 800, 'X');
        std::vector<npa::Packet> pkts;
        pkts.push_back(must_parse(eth_frame(ipv4_packet(
            "192.168.1.66", "203.0.113.80", 1, icmp)), 0.0, 1));
        pkts.push_back(must_parse(eth_frame(ipv4_packet(
            "192.168.1.10", "203.0.113.80", 6, tcp_segment(49400, 80, 0x02), true)),
            1.0, 2));
        bool saw_icmp = false, saw_csum = false;
        for (auto& f : npa::detect(pkts)) {
            if (f.rule_id == "icmp-oversized") saw_icmp = true;
            if (f.rule_id == "bad-ipv4-checksum") saw_csum = true;
        }
        CHECK(saw_icmp);
        CHECK(saw_csum);
        // Normal traffic produces no findings.
        std::vector<npa::Packet> normal = {
            tcp_packet("192.168.1.10", "203.0.113.80", 49152, 443, 0x02, 0, 1)};
        CHECK(npa::detect(normal).empty());
    }

    // --- filtering, reporting, CLI ---
    {
        std::vector<npa::Packet> pkts;
        pkts.push_back(tcp_packet("192.168.1.10", "203.0.113.80", 49152, 80, 0x02, 0, 1));
        Bytes dns_frame = eth_frame(ipv4_packet(
            "192.168.1.10", "192.168.1.1", 17,
            udp_datagram(53100, 53, dns_query("www.example.com.au"))));
        pkts.push_back(must_parse(dns_frame, 1.0, 2));

        npa::Filter by_proto; by_proto.protocol = "dns";
        CHECK_EQ(npa::apply_filter(pkts, by_proto).size(), size_t{1});
        npa::Filter by_host; by_host.host = "203.0.113.80";
        CHECK_EQ(npa::apply_filter(pkts, by_host).size(), size_t{1});
        npa::Filter by_port; by_port.port = 53;
        CHECK_EQ(npa::apply_filter(pkts, by_port).size(), size_t{1});
        npa::Filter none;
        CHECK_EQ(npa::apply_filter(pkts, none).size(), size_t{2});

        auto flows = npa::build_flows(pkts);
        auto stats = npa::protocol_statistics(pkts);
        auto talkers = npa::top_talkers(pkts, 5);
        std::string text = npa::render_text_report(pkts, flows, stats, talkers, {}, 5);
        CHECK(text.find("Protocol breakdown") != std::string::npos);
        CHECK(text.find("www.example.com.au") != std::string::npos);
        std::string json = npa::render_json_report(pkts, flows, stats, talkers, {}, 5);
        CHECK(json.find("\"dns_qname\": \"www.example.com.au\"") != std::string::npos);
        CHECK_EQ(npa::json_escape("a\"b\\c"), std::string("a\\\"b\\\\c"));
        CHECK_EQ(npa::service_name(443), std::string("https"));
        CHECK(npa::contains_case_insensitive("Password=x", "password="));
    }
    {
        char arg0[] = "packet-analyser";
        char arg1[] = "--format";
        char arg2[] = "json";
        char arg3[] = "--port";
        char arg4[] = "443";
        char arg5[] = "capture.hex";
        char* argv[] = {arg0, arg1, arg2, arg3, arg4, arg5};
        npa::CliOptions options;
        std::string error;
        CHECK(npa::parse_cli(6, argv, options, error));
        CHECK_EQ(options.format, std::string("json"));
        CHECK_EQ(options.port, 443);
        CHECK_EQ(options.input_path, std::string("capture.hex"));
        char bad1[] = "--format";
        char bad2[] = "yaml";
        char* bad_argv[] = {arg0, bad1, bad2};
        CHECK(!npa::parse_cli(3, bad_argv, options, error));
        char unk[] = "--nope";
        char* unk_argv[] = {arg0, unk};
        CHECK(!npa::parse_cli(2, unk_argv, options, error));
    }

    std::cout << (g_failures == 0 ? "ALL PASS" : "FAILURES") << ": "
              << (g_checks - g_failures) << "/" << g_checks << " checks passed\n";
    return g_failures == 0 ? 0 : 1;
}
