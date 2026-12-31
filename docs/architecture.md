# Architecture

Layered, standard-library-only C++17. Headers live in `include/npa/`,
implementations in `src/`, one module per concern:

| Module | Responsibility |
|---|---|
| `types` | `Packet`, per-layer info structs, `Finding` |
| `parser` | Hex decoding, Ethernet II (+802.1Q VLAN), IPv4 (checksum verification), IPv6 header basics, TCP/UDP/ICMP headers, capture-file reading |
| `protocols` | Application decoders: DNS question, HTTP request line, TLS ClientHello SNI |
| `flow` | Bidirectional 5-tuple flows, TCP state tracking, protocol statistics, top talkers |
| `detection` | Six heuristic rules producing severity-ranked findings |
| `report` | Filters plus text and JSON report rendering |
| `cli` | Flag parsing (`--format`, `--protocol`, `--host`, `--port`, `--top`) |
| `main` | Wires the pipeline: parse → filter → flows/stats → detect → report |

## Design decisions

- **Optional layers.** A `Packet` holds `std::optional` info per layer, so
  an ARP frame or a truncated header is represented honestly instead of
  with sentinel values. Truncated IP/TCP/UDP/ICMP headers are errors for
  that line only; the rest of the capture still parses, and skipped lines
  are reported with line numbers.
- **Bounds-checked parsing.** Every decoder checks lengths before reading.
  Malformed input returns `nullopt`/an error string rather than reading
  past the buffer — important for a tool whose input is untrusted bytes.
- **Bidirectional flows.** Flow keys canonicalise endpoint order, so both
  directions of a conversation aggregate into one flow while the initiator
  (first sender) is remembered separately.
- **No external dependencies.** No libpcap, no JSON library, no test
  framework. The trade-off is hand-written JSON escaping and a small test
  harness; the benefit is that `make build && make test` works anywhere
  with a C++17 compiler, which suits a portfolio reviewer opening it cold.
- **Deterministic samples.** `scripts/generate_samples.py` builds frames
  byte by byte (including real checksums) from fixed values, so the demo
  captures are reproducible and diffable.
