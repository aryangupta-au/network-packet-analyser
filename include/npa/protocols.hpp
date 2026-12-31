#pragma once
#include "npa/types.hpp"
#include <cstdint>
#include <cstddef>
#include <optional>
#include <string>

namespace npa {

// Application-layer decoders. Each takes the transport payload and
// returns std::nullopt when the payload does not match the protocol.

std::optional<DnsInfo> parse_dns(const uint8_t* data, size_t len);

// HTTP request-line detection, e.g. "GET /index.html HTTP/1.1".
std::optional<HttpInfo> parse_http_request(const uint8_t* data, size_t len);

// Extract the Server Name Indication from a TLS ClientHello record.
// Returns nullopt for non-ClientHello records or when no SNI extension
// is present. Only the first record in the payload is examined.
std::optional<std::string> parse_tls_sni(const uint8_t* data, size_t len);

std::string service_name(uint16_t port);  // "https", "domain", ... or ""
bool contains_case_insensitive(const std::string& haystack, const std::string& needle);

}  // namespace npa
