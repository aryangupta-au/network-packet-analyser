# Changelog

## 1.0.0 — 2026-12-27

- Initial release: hex-text capture parsing for Ethernet II (with 802.1Q
  VLAN), IPv4 with header-checksum verification, IPv6 header basics,
  TCP, UDP and ICMP.
- Application-layer decoding for DNS questions, HTTP request lines and
  TLS ClientHello SNI.
- Bidirectional 5-tuple flow table with TCP state tracking, protocol
  statistics and top-talker reporting.
- Six heuristic detection rules (port scan, SYN flood, cleartext
  credentials, DNS tunnelling/rate, oversized ICMP, bad IPv4 checksum)
  with severity-ranked findings.
- Text and JSON reports, CLI filters (protocol/host/port) and `--top`.
- Deterministic synthetic sample captures, a self-contained C++ test
  suite, Makefile + CMake builds, Dockerfile and GitHub Actions CI.
