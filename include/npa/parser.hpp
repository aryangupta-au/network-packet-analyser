#pragma once
#include "npa/types.hpp"
#include <string>
#include <vector>

namespace npa {

// Decode a hex string (whitespace, ':' and '0x' prefixes tolerated).
// Returns false and sets `error` on odd length or non-hex characters.
bool decode_hex(const std::string& text, std::vector<uint8_t>& out, std::string& error);

std::string mac_to_string(const uint8_t* p);
std::string ipv4_to_string(const uint8_t* p);
std::string ipv6_to_string(const uint8_t* p);

// One's-complement checksum over `len` bytes (RFC 1071). A header whose
// checksum verifies sums to 0xFFFF, i.e. internet_checksum(...) == 0.
uint16_t internet_checksum(const uint8_t* data, size_t len);

// Parse one Ethernet II frame into a Packet. Returns false with `error`
// for truncated/invalid frames; unsupported ethertypes still parse the
// Ethernet header and leave ip empty.
bool parse_frame(const std::vector<uint8_t>& frame, double timestamp,
                 size_t index, Packet& out, std::string& error);

// Capture file format (text): one packet per line,
//   <timestamp_seconds> <hex frame>
// Blank lines and lines starting with '#' are ignored. A line with only
// hex gets an auto-incremented timestamp. Bad lines are collected in
// `errors` (with line numbers) instead of aborting the whole capture.
struct CaptureResult {
    std::vector<Packet> packets;
    std::vector<std::string> errors;
};
CaptureResult parse_capture_text(const std::string& text);
bool parse_capture_file(const std::string& path, CaptureResult& out, std::string& error);

}  // namespace npa
