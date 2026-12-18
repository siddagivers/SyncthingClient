// Syncthing device ID text format, verified byte-exact against
// `syncthing device-id` (v2.2.0):
//   device ID = SHA-256(certificate DER)
//             -> base32 (RFC 4648, no padding)          = 52 chars
//             -> Luhn-mod-32 checksum appended per 13-char chunk
//             -> grouped into 7-char blocks joined with '-'
#include <cstdint>
#include <string>
#include <vector>

namespace bep {

// Formats a 32-byte SHA-256 digest (of a DER certificate) as the hyphenated
// 56-character device ID string.
std::string DeviceIdString(const std::uint8_t digest[32]);

// Decode a canonical Device ID to its raw SHA-256 digest. Empty on error.
std::string ParseDeviceId(const std::string& id);

// Convenience: SHA-256 over the DER bytes, then format.
std::string DeviceIdFromDer(const std::string& der);
std::string DeviceIdFromDer(const std::vector<std::uint8_t>& der);

// Exposed for unit tests: raw base32 (no padding) of 32 bytes and the Luhn
// expansion of a 52-char base32 string.
std::string Base32NoPad(const std::uint8_t* data, std::size_t len);
std::string LuhnExpand(const std::string& base32_52);

}  // namespace bep
