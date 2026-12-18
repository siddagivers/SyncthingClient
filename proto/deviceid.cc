#include "proto/deviceid.h"

#include "proto/sha256.h"

namespace bep {
namespace {

constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

int CodePoint32(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= '2' && c <= '7') return c + 26 - '2';
  return -1;
}

}  // namespace

std::string Base32NoPad(const std::uint8_t* data, std::size_t len) {
  std::string out;
  out.reserve((len * 8 + 4) / 5);
  std::uint64_t buffer = 0;
  int bits = 0;
  for (std::size_t i = 0; i < len; ++i) {
    buffer = (buffer << 8) | data[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.push_back(kAlphabet[(buffer >> bits) & 0x1F]);
    }
  }
  if (bits > 0) {
    out.push_back(kAlphabet[(buffer << (5 - bits)) & 0x1F]);
  }
  return out;
}

std::string LuhnExpand(const std::string& base32_52) {
  // Mirrors syncthing lib/protocol/luhn.go: checksum char appended after
  // every 13 characters; factor alternates 1,2 starting at 1.
  std::string result;
  result.reserve(base32_52.size() + 4);
  for (int chunk = 0; chunk < 4; ++chunk) {
    std::string part =
        base32_52.substr(static_cast<std::size_t>(chunk) * 13, 13);
    result += part;
    int factor = 1;
    int total = 0;
    for (char c : part) {
      int cp = CodePoint32(c);
      int addend = factor * cp;
      factor = (factor == 1) ? 2 : 1;
      addend = (addend / 32) + (addend % 32);
      total += addend;
    }
    result.push_back(kAlphabet[(32 - total % 32) % 32]);
  }
  return result;
}

std::string DeviceIdString(const std::uint8_t digest[32]) {
  std::string raw = Base32NoPad(digest, 32);
  std::string luhn = LuhnExpand(raw);
  std::string out;
  out.reserve(luhn.size() + 7);
  for (std::size_t i = 0; i + 7 <= luhn.size(); i += 7) {
    if (!out.empty()) out.push_back('-');
    out.append(luhn, i, 7);
  }
  return out;
}

std::string ParseDeviceId(const std::string& id) {
  if (id.size() != 63) return {};
  std::uint8_t digest[32] = {};
  std::uint32_t buffer = 0;
  int bits = 0;
  std::size_t written = 0;
  // Eight groups of seven. Every second group ends in a checksum.
  for (std::size_t i = 0; i < 56; ++i) {
    if (i % 14 == 13) continue;
    int cp = CodePoint32(id[i + i / 7]);
    if (cp < 0) return {};
    buffer = (buffer << 5) | static_cast<unsigned>(cp);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      digest[written++] = static_cast<std::uint8_t>(buffer >> bits);
    }
  }
  // Also checks separators, all four Luhn characters and unused padding bits.
  if (written != sizeof(digest) || DeviceIdString(digest) != id) return {};
  return std::string(reinterpret_cast<const char*>(digest), sizeof(digest));
}

std::string DeviceIdFromDer(const std::string& der) {
  std::uint8_t digest[32];
  Sha256String(der, digest);
  return DeviceIdString(digest);
}

std::string DeviceIdFromDer(const std::vector<std::uint8_t>& der) {
  return DeviceIdFromDer(std::string(der.begin(), der.end()));
}

}  // namespace bep
