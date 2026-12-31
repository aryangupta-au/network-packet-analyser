#!/usr/bin/env python3
"""Generate deterministic SYNTHETIC hex captures for the packet analyser.

All traffic is fictional teaching data: internal hosts use RFC 1918 space
(192.168.1.0/24) and public hosts use the RFC 5737 documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Nothing was captured
from a real network. Output format per line: "<timestamp> <hex frame>".
"""
import os
import struct

CLIENT = "192.168.1.10"
CLIENT2 = "192.168.1.11"
ATTACKER = "192.168.1.66"
DNS_SERVER = "192.168.1.1"
WEB = "203.0.113.80"       # documentation range
TLS_HOST = "198.51.100.44"  # documentation range
MAC_C = bytes.fromhex("aabbccddeeff")
MAC_S = bytes.fromhex("112233445566")


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4(src, dst, proto, payload, ttl=64, ident=1, bad_checksum=False):
    src_b = bytes(int(x) for x in src.split("."))
    dst_b = bytes(int(x) for x in dst.split("."))
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident,
                         0x4000, ttl, proto, 0, src_b, dst_b)
    csum = checksum(header)
    if bad_checksum:
        csum ^= 0x00FF
    header = header[:10] + struct.pack("!H", csum) + header[12:]
    return header + payload


def ipv6(src_groups, dst_groups, next_header, payload, hop=64):
    src_b = b"".join(struct.pack("!H", g) for g in src_groups)
    dst_b = b"".join(struct.pack("!H", g) for g in dst_groups)
    header = struct.pack("!IHBB16s16s", 0x60000000, len(payload),
                         next_header, hop, src_b, dst_b)
    return header + payload


def eth(payload, ethertype=0x0800, src=MAC_C, dst=MAC_S):
    return dst + src + struct.pack("!H", ethertype) + payload


def tcp(src, dst, sport, dport, seq=1000, ack=0, flags=0x02, payload=b""):
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack,
                         5 << 4, flags, 64240, 0, 0)
    pseudo = (bytes(int(x) for x in src.split(".")) +
              bytes(int(x) for x in dst.split(".")) +
              struct.pack("!BBH", 0, 6, len(header) + len(payload)))
    csum = checksum(pseudo + header + payload)
    header = header[:16] + struct.pack("!H", csum) + header[18:]
    return header + payload


def udp(src, dst, sport, dport, payload):
    length = 8 + len(payload)
    header = struct.pack("!HHHH", sport, dport, length, 0)
    pseudo = (bytes(int(x) for x in src.split(".")) +
              bytes(int(x) for x in dst.split(".")) +
              struct.pack("!BBH", 0, 17, length))
    csum = checksum(pseudo + header + payload) or 0xFFFF
    header = struct.pack("!HHHH", sport, dport, length, csum)
    return header + payload


def icmp(type_, code, payload):
    header = struct.pack("!BBHHH", type_, code, 0, 0x1234, 1)
    csum = checksum(header + payload)
    return struct.pack("!BBHHH", type_, code, csum, 0x1234, 1) + payload


def dns_query(name, qtype=1, txid=0x1000):
    qname = b""
    for label in name.split("."):
        qname += bytes([len(label)]) + label.encode()
    qname += b"\x00"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + \
        struct.pack("!HH", qtype, 1)


def dns_response(name, txid=0x1000):
    qname = b""
    for label in name.split("."):
        qname += bytes([len(label)]) + label.encode()
    qname += b"\x00"
    question = qname + struct.pack("!HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([203, 0, 113, 80])
    return struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + question + answer


def tls_client_hello(sni):
    name = sni.encode()
    server_name = struct.pack("!H", len(name) + 3) + b"\x00" + \
        struct.pack("!H", len(name)) + name
    ext = struct.pack("!HH", 0, len(server_name)) + server_name
    body = (b"\x03\x03" + bytes(range(32)) + b"\x00" +
            struct.pack("!H", 4) + b"\x13\x01\x13\x02" +
            b"\x01\x00" + struct.pack("!H", len(ext)) + ext)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def frame_tcp(ts, src, dst, sport, dport, **kw):
    payload = kw.pop("payload", b"")
    segment = tcp(src, dst, sport, dport, payload=payload, **kw)
    macs = (MAC_C, MAC_S) if src.startswith("192.168") else (MAC_S, MAC_C)
    return (ts, eth(ipv4(src, dst, 6, segment), src=macs[0], dst=macs[1]))


def normal_capture():
    pkts = []
    # DNS lookup for example site
    pkts.append((0.00, eth(ipv4(CLIENT, DNS_SERVER, 17,
                 udp(CLIENT, DNS_SERVER, 53100, 53, dns_query("www.example.com.au"))))))
    pkts.append((0.04, eth(ipv4(DNS_SERVER, CLIENT, 17,
                 udp(DNS_SERVER, CLIENT, 53, 53100, dns_response("www.example.com.au"))),
                 src=MAC_S, dst=MAC_C)))
    # HTTP session: handshake, GET, FIN teardown
    pkts.append(frame_tcp(0.10, CLIENT, WEB, 49152, 80, seq=1000, flags=0x02))
    pkts.append(frame_tcp(0.16, WEB, CLIENT, 80, 49152, seq=5000, ack=1001, flags=0x12))
    pkts.append(frame_tcp(0.17, CLIENT, WEB, 49152, 80, seq=1001, ack=5001, flags=0x10))
    get = (b"GET /index.html HTTP/1.1\r\nHost: www.example.com.au\r\n"
           b"User-Agent: SyntheticDemo/1.0\r\n\r\n")
    pkts.append(frame_tcp(0.18, CLIENT, WEB, 49152, 80, seq=1001, ack=5001,
                          flags=0x18, payload=get))
    pkts.append(frame_tcp(0.30, CLIENT, WEB, 49152, 80, seq=1001 + len(get),
                          ack=5001, flags=0x11))
    pkts.append(frame_tcp(0.36, WEB, CLIENT, 80, 49152, seq=5001,
                          ack=1002 + len(get), flags=0x11))
    # HTTPS session with TLS ClientHello SNI
    pkts.append(frame_tcp(1.00, CLIENT2, TLS_HOST, 49200, 443, seq=2000, flags=0x02))
    pkts.append(frame_tcp(1.06, TLS_HOST, CLIENT2, 443, 49200, seq=7000, ack=2001, flags=0x12))
    pkts.append(frame_tcp(1.07, CLIENT2, TLS_HOST, 49200, 443, seq=2001, ack=7001, flags=0x10))
    pkts.append(frame_tcp(1.08, CLIENT2, TLS_HOST, 49200, 443, seq=2001, ack=7001,
                          flags=0x18, payload=tls_client_hello("portal.example.com.au")))
    # ICMP echo request/reply
    pkts.append((2.00, eth(ipv4(CLIENT, DNS_SERVER, 1, icmp(8, 0, b"synthetic-ping-data")))))
    pkts.append((2.02, eth(ipv4(DNS_SERVER, CLIENT, 1, icmp(0, 0, b"synthetic-ping-data")),
                           src=MAC_S, dst=MAC_C)))
    # One IPv6 UDP packet (DNS over IPv6, header-basics coverage)
    dns6 = dns_query("ipv6.example.com.au", qtype=28, txid=0x2000)
    udp6 = struct.pack("!HHHH", 53200, 53, 8 + len(dns6), 0) + dns6
    pkts.append((3.00, eth(ipv6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10],
                                [0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53], 17, udp6),
                           ethertype=0x86DD)))
    return pkts


def suspicious_capture():
    pkts = []
    # Port scan: 12 distinct ports on the web host inside a minute
    for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 8080]):
        pkts.append(frame_tcp(0.5 * i, ATTACKER, WEB, 40000 + i, port,
                              seq=3000 + i, flags=0x02))
    # SYN flood: 18 bare SYNs to port 443 inside 10 seconds
    for i in range(18):
        pkts.append(frame_tcp(10.0 + 0.2 * i, ATTACKER, TLS_HOST, 41000 + i, 443,
                              seq=9000 + i, flags=0x02))
    # Cleartext credential POST over HTTP (fictional value)
    post = (b"POST /login HTTP/1.1\r\nHost: intranet.example.com.au\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
            b"username=demo.user&password=synthetic-demo-value")
    pkts.append(frame_tcp(20.0, CLIENT, WEB, 49300, 80, seq=4000, ack=8000,
                          flags=0x18, payload=post))
    # DNS tunnelling-style long-label queries + high rate (22 queries)
    long_label = "aGVsbG8td29ybGQtdGhpcy1pcy1zeW50aGV0aWM"  # 40 chars, fictional
    for i in range(22):
        name = f"{long_label}{i}.tunnel.example.com.au" if i < 3 else \
            f"q{i}.tunnel.example.com.au"
        pkts.append((30.0 + i, eth(ipv4(ATTACKER, DNS_SERVER, 17,
                     udp(ATTACKER, DNS_SERVER, 53300, 53,
                         dns_query(name, qtype=16, txid=0x3000 + i))))))
    # Oversized ICMP echo (800-byte payload)
    pkts.append((60.0, eth(ipv4(ATTACKER, WEB, 1, icmp(8, 0, b"X" * 800)))))
    # Packet with a deliberately wrong IPv4 header checksum
    seg = tcp(CLIENT, WEB, 49400, 80, seq=6000, flags=0x02)
    pkts.append((61.0, eth(ipv4(CLIENT, WEB, 6, seg, bad_checksum=True))))
    return pkts


def write_capture(path, title, packets):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"# {title}\n")
        fh.write("# SYNTHETIC teaching data generated by "
                 "scripts/generate_samples.py - not a real capture.\n")
        fh.write("# Format: <timestamp_seconds> <hex Ethernet frame>\n")
        for ts, frame in sorted(packets):
            fh.write(f"{ts:.2f} {frame.hex()}\n")
    print(f"wrote {path}: {len(packets)} packets")


if __name__ == "__main__":
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sample-data")
    os.makedirs(here, exist_ok=True)
    normal = normal_capture()
    suspicious = suspicious_capture()
    write_capture(os.path.join(here, "normal-traffic.hex"),
                  "Normal synthetic traffic", normal)
    write_capture(os.path.join(here, "suspicious-traffic.hex"),
                  "Suspicious synthetic traffic", suspicious)
    write_capture(os.path.join(here, "mixed-traffic.hex"),
                  "Mixed synthetic traffic", normal + suspicious)
