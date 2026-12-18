// Compact SHA-256 (FIPS 180-4). Used for Syncthing device IDs (SHA-256 of
// the peer certificate DER) and block hashes in Index/Request messages.
#ifndef SYMBIAN_SYNC_CLIENT_PROTO_SHA256_H_
#define SYMBIAN_SYNC_CLIENT_PROTO_SHA256_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace bep {

class Sha256 {
 public:
  Sha256() { Reset(); }
  void Reset();
  void Update(const std::uint8_t* data, std::size_t len);
  void Update(std::string_view data) {
    Update(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
  }
  // Writes the 32-byte digest; leaves the context usable.
  void Final(std::uint8_t out[32]);

 private:
  std::uint32_t h_[8];
  std::uint64_t bitlen_ = 0;
  std::uint8_t block_[64];
  std::size_t block_len_ = 0;
};

// One-shot helpers.
void Sha256Bytes(const std::uint8_t* data, std::size_t len,
                 std::uint8_t out[32]);
void Sha256String(std::string_view data, std::uint8_t out[32]);
// Hex-encodes 32 bytes into `out` (63 chars + NUL).
void Sha256ToHex(const std::uint8_t digest[32], char out[65]);

}  // namespace bep

#endif  // SYMBIAN_SYNC_CLIENT_PROTO_SHA256_H_
