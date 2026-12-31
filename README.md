# Network Packet Analyser

![Network Packet Analyser banner](assets/banner.svg)

A defensive network-security portfolio project by **Aryan Gupta**
([github.com/aryangupta-au](https://github.com/aryangupta-au)): a
standard-library-only **C++17** tool that decodes hex-encoded Ethernet
frames layer by layer — Ethernet, IPv4/IPv6, TCP, UDP, ICMP, DNS, HTTP
and TLS ClientHello SNI — builds a bidirectional flow table with TCP
state tracking, and flags suspicious patterns with transparent heuristic
detection rules, reporting in text or JSON.

> **Synthetic data note:** every bundled capture is fictional teaching
> data generated deterministically by `scripts/generate_samples.py`.
> Internal hosts use RFC 1918 space (192.168.1.0/24), public hosts use
> the RFC 5737 documentation ranges (198.51.100.0/24, 203.0.113.0/24)
> and IPv6 uses the 2001:db8::/32 documentation prefix. Nothing was
> captured from a real network, and the tool never opens a socket,
> captures live traffic or sends packets.

![Architecture](assets/architecture.svg)

![Terminal preview](assets/terminal-mockup.svg)

## Features

- **Layered frame decoding** — Ethernet II (including 802.1Q VLAN tags),
  IPv4 with header-checksum verification, fragmentation flags and TTL,
  IPv6 header basics (traffic class, flow label, hop limit, RFC 5952
  address formatting), TCP (ports, sequence/acknowledgement numbers,
  all eight flags, window), UDP and ICMP/ICMPv6 type names.
- **Application-layer decoding** — DNS question name and type extraction
  (queries and responses), HTTP request-line and `Host` header detection
  on port 80/8080 payloads, and TLS ClientHello Server Name Indication
  (SNI) extraction on port 443.
- **Flow table** — bidirectional 5-tuple aggregation with per-direction
  packet/byte counts, duration, initiator and TCP state tracking
  (`SYN-SENT`, `ESTABLISHED`, `CLOSED`, `RESET`, `MID-STREAM`).
- **Statistics** — protocol breakdown by packets and bytes, plus a
  top-talkers table (sent/received per host).
- **Heuristic detection** — port-scan (many distinct destination ports
  in a window), SYN-flood, cleartext credential keywords in HTTP
  payloads (values are never printed), DNS tunnelling (long labels/names
  and high query rate), oversized ICMP payloads and invalid IPv4
  checksums. Findings are severity-ranked and cite the packet numbers
  that triggered them. See [docs/detection-rules.md](docs/detection-rules.md).
- **CLI with filters** — `--format text|json`, `--protocol`, `--host`,
  `--port` and `--top N`. Malformed capture lines are skipped with a
  line-numbered warning instead of aborting the analysis.

The bundled suspicious capture (55 packets) produces **9 findings**:
1 critical (SYN flood), 2 high (cleartext credentials, port scan),
4 medium (DNS rate + 3 long-label queries) and 2 low (bad checksum,
oversized ICMP). The normal capture (15 packets) produces none.

## Architecture

```
sample-data/*.hex ──► parser ──► protocols ──► Packet model
                        │                         │
                        │              ┌──────────┼──────────┐
                        │            flow     detection    report
                        │         (5-tuple,  (6 rules,   (text/JSON,
                        │          TCP state) severity)   filters)
                        └──── cli (flags) ──► main pipeline
```

Headers in `include/npa/`, implementations in `src/`, one module per
concern (`parser`, `protocols`, `flow`, `detection`, `report`, `cli`).
Every decoder is bounds-checked and returns `std::optional`, so truncated
or non-matching payloads are handled explicitly. See
[docs/architecture.md](docs/architecture.md) and
[docs/capture-format.md](docs/capture-format.md).

## Tech stack

| Layer | Technology |
|---|---|
| Core / CLI | C++17, standard library only (no external dependencies) |
| Build | Makefile (g++ `-std=c++17`) and CMake |
| Samples | Python 3 generator script (deterministic, synthetic) |
| Data design | PostgreSQL schema in `sql/schema.sql` (design only, labelled) |
| Packaging | Multi-stage Dockerfile (build + test, then slim runtime) |
| CI | GitHub Actions — Make build/test, demo smoke run, CMake + CTest |

## Build and run

```bash
git clone https://github.com/aryangupta-au/network-packet-analyser.git
cd network-packet-analyser

make build
./build/packet-analyser sample-data/normal-traffic.hex
./build/packet-analyser sample-data/suspicious-traffic.hex
./build/packet-analyser sample-data/mixed-traffic.hex   # or: make demo
```

### Filters and JSON

```bash
./build/packet-analyser --format json --protocol dns sample-data/normal-traffic.hex
./build/packet-analyser --host 192.168.1.66 --top 10 sample-data/suspicious-traffic.hex
./build/packet-analyser --port 443 sample-data/mixed-traffic.hex
./build/packet-analyser --help
```

### Regenerate the synthetic samples

```bash
python3 scripts/generate_samples.py
```

### CMake and Docker

```bash
cmake -S . -B build-cmake && cmake --build build-cmake
ctest --test-dir build-cmake --output-on-failure

docker build -t network-packet-analyser .
docker run --rm network-packet-analyser
```

## Sample output

Real output from `./build/packet-analyser sample-data/normal-traffic.hex`
(packet list trimmed):

```
Network Packet Analyser — capture report
========================================
Packets: 15  Bytes: 1102  Duration: 3.00s

Protocol breakdown
------------------
  DNS: 3 packets, 271 bytes
  HTTP: 1 packets, 139 bytes
  ICMP: 2 packets, 122 bytes
  TCP: 8 packets, 432 bytes
  TLS: 1 packets, 138 bytes

Packets
-------
  #1  t=0.00s  DNS  78 bytes  192.168.1.10 -> 192.168.1.1  53100 -> 53  query www.example.com.au A
  #3  t=0.10s  TCP  54 bytes  192.168.1.10 -> 203.0.113.80  49152 -> 80 [SYN] seq=1000 ack=0
  #6  t=0.18s  HTTP  139 bytes  192.168.1.10 -> 203.0.113.80  49152 -> 80 [ACK+PSH] seq=1001 ack=5001  GET /index.html HTTP/1.1
  #12  t=1.08s  TLS  138 bytes  192.168.1.11 -> 198.51.100.44  49200 -> 443  [ACK+PSH] seq=2001 ack=7001  ClientHello SNI=portal.example.com.au
  #15  t=3.00s  DNS  99 bytes  2001:db8::10 -> 2001:db8::53  53200 -> 53  query ipv6.example.com.au AAAA

Flows (top 5 of 5 by bytes)
-----
  TCP 192.168.1.10:49152 <-> 203.0.113.80:80  6 packets, 409 bytes, 0.26s, state=CLOSED, initiator=192.168.1.10:49152
  TCP 192.168.1.11:49200 <-> 198.51.100.44:443  4 packets, 300 bytes, 0.08s, state=ESTABLISHED, initiator=192.168.1.11:49200

Findings (0)
--------
  None.
```

Findings section from the suspicious capture (trimmed):

```
Findings (9)
--------
  [critical] Possible SYN flood (syn-flood): 18 SYN packets from 192.168.1.66 to 198.51.100.44:443 within 10 seconds
  [high] Cleartext credential material over HTTP (cleartext-credentials): HTTP POST /login payload contains 'password=' (value not shown)
  [high] Possible port scan (port-scan): 192.168.1.66 contacted 12 distinct ports on 203.0.113.80 within 60 seconds
  [medium] High DNS query rate (dns-high-rate): 22 DNS queries from 192.168.1.66 within 60 seconds
  [low] Oversized ICMP payload (icmp-oversized): Echo Request with 800 bytes of payload (threshold 512)
```

## Testing

```bash
make test
```

A self-contained harness in `tests/test_main.cpp` (no external test
framework) runs **185 checks**, covering hex decoding, address
formatting, Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP parsing, checksum
verification, DNS/HTTP/TLS-SNI decoding, capture-file error handling,
flow aggregation and TCP states, every detection rule (including
below-threshold negatives), filtering, text/JSON reporting and CLI
parsing. Test frames are built byte by byte in the test file, so the
suite needs no fixture files.

## Documentation

- [docs/architecture.md](docs/architecture.md) — modules and design decisions
- [docs/detection-rules.md](docs/detection-rules.md) — rule catalogue and false positives
- [docs/capture-format.md](docs/capture-format.md) — hex capture format and why not pcap

## Honest limits

- **Hex-text input, not live capture.** There is no libpcap, raw socket
  or pcap-file support; input is a text file of hex Ethernet frames
  (see [docs/capture-format.md](docs/capture-format.md)). This is a
  portfolio/learning tool, not a Wireshark replacement.
- **Synthetic data only.** Bundled captures are generated teaching data
  using documentation IP ranges; detection thresholds are illustrative
  heuristics with known false-positive shapes, not tuned IDS rules.
- **Protocol coverage is deliberately narrow.** IPv6 extension headers
  are not walked, TCP stream reassembly is not attempted (HTTP/TLS
  decoding assumes the interesting bytes start in one segment), DNS
  name compression in the question section is rejected, and only the
  first TLS record is examined for SNI. Encrypted Client Hello (ECH)
  would hide SNI entirely.
- **No database.** `sql/schema.sql` is a labelled design sketch for
  persisting JSON results; the tool itself only prints reports.

## What I learned

- Writing decoders by hand makes header layouts concrete: IHL and TCP
  data-offset fields, big-endian conversion everywhere, and why the
  IPv4 checksum verifies to zero when summed including itself.
- Bounds checking is the whole game when parsing untrusted bytes —
  every length field (DNS labels, TLS extensions, header lengths) must
  be validated against the actual buffer before it is trusted.
- Flow aggregation needs canonical endpoint ordering for the key but a
  separately remembered initiator, otherwise direction and TCP state
  reasoning get muddled.
- Detection heuristics are easy to write and easy to over-claim;
  documenting thresholds and false-positive shapes is what makes them
  honest engineering rather than magic.
- Keeping the project dependency-free (hand-written JSON, tiny test
  harness) made it build anywhere with one `make` command, at the cost
  of more code than pulling in libraries would have needed.

## Licence

MIT — see [LICENSE](LICENSE).
