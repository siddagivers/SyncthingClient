#include "proto/sha256.h"

#include <string_view>

namespace bep {
namespace {

constexpr std::uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

inline std::uint32_t RoR(std::uint32_t x, int n) {
  return (x >> n) | (x << (32 - n));
}

void Transform(std::uint32_t h[8], const std::uint8_t block[64]) {
  std::uint32_t w[64];
  for (int i = 0; i < 16; ++i) {
    w[i] = (static_cast<std::uint32_t>(block[i * 4]) << 24) |
           (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
           (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
           static_cast<std::uint32_t>(block[i * 4 + 3]);
  }
  for (int i = 16; i < 64; ++i) {
    std::uint32_t s0 = RoR(w[i - 15], 7) ^ RoR(w[i - 15], 18) ^ (w[i - 15] >> 3);
    std::uint32_t s1 = RoR(w[i - 2], 17) ^ RoR(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
  std::uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
  for (int i = 0; i < 64; ++i) {
    std::uint32_t S1 = RoR(e, 6) ^ RoR(e, 11) ^ RoR(e, 25);
    std::uint32_t ch = (e & f) ^ (~e & g);
    std::uint32_t temp1 = hh + S1 + ch + K[i] + w[i];
    std::uint32_t S0 = RoR(a, 2) ^ RoR(a, 13) ^ RoR(a, 22);
    std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    std::uint32_t temp2 = S0 + maj;
    hh = g;
    g = f;
    f = e;
    e = d + temp1;
    d = c;
    c = b;
    b = a;
    a = temp1 + temp2;
  }
  h[0] += a;
  h[1] += b;
  h[2] += c;
  h[3] += d;
  h[4] += e;
  h[5] += f;
  h[6] += g;
  h[7] += hh;
}

}  // namespace

void Sha256::Reset() {
  h_[0] = 0x6a09e667;
  h_[1] = 0xbb67ae85;
  h_[2] = 0x3c6ef372;
  h_[3] = 0xa54ff53a;
  h_[4] = 0x510e527f;
  h_[5] = 0x9b05688c;
  h_[6] = 0x1f83d9ab;
  h_[7] = 0x5be0cd19;
  bitlen_ = 0;
  block_len_ = 0;
}

void Sha256::Update(const std::uint8_t* data, std::size_t len) {
  bitlen_ += static_cast<std::uint64_t>(len) * 8;
  while (len > 0) {
    std::size_t take = 64 - block_len_;
    if (take > len) take = len;
    for (std::size_t i = 0; i < take; ++i) {
      block_[block_len_ + i] = data[i];
    }
    block_len_ += take;
    data += take;
    len -= take;
    if (block_len_ == 64) {
      Transform(h_, block_);
      block_len_ = 0;
    }
  }
}

void Sha256::Final(std::uint8_t out[32]) {
  std::uint64_t bits = bitlen_;
  std::uint8_t pad = 0x80;
  Update(&pad, 1);
  bitlen_ = bits;  // Update() added padding bits; restore for the length field
  std::uint8_t zero = 0;
  while (block_len_ != 56) {
    Update(&zero, 1);
  }
  bitlen_ = bits;
  std::uint8_t lenbuf[8];
  for (int i = 0; i < 8; ++i) {
    lenbuf[i] = static_cast<std::uint8_t>(bits >> (56 - 8 * i));
  }
  // Append the 8-byte big-endian length without further padding side effects.
  for (int i = 0; i < 8; ++i) {
    block_[56 + i] = lenbuf[i];
  }
  Transform(h_, block_);
  block_len_ = 0;
  for (int i = 0; i < 8; ++i) {
    out[i * 4] = static_cast<std::uint8_t>(h_[i] >> 24);
    out[i * 4 + 1] = static_cast<std::uint8_t>(h_[i] >> 16);
    out[i * 4 + 2] = static_cast<std::uint8_t>(h_[i] >> 8);
    out[i * 4 + 3] = static_cast<std::uint8_t>(h_[i]);
  }
}

void Sha256Bytes(const std::uint8_t* data, std::size_t len,
                 std::uint8_t out[32]) {
  Sha256 ctx;
  ctx.Update(data, len);
  ctx.Final(out);
}

void Sha256String(std::string_view data, std::uint8_t out[32]) {
  Sha256Bytes(reinterpret_cast<const std::uint8_t*>(data.data()), data.size(),
              out);
}

void Sha256ToHex(const std::uint8_t digest[32], char out[65]) {
  static const char kHex[] = "0123456789abcdef";
  for (int i = 0; i < 32; ++i) {
    out[i * 2] = kHex[digest[i] >> 4];
    out[i * 2 + 1] = kHex[digest[i] & 0xF];
  }
  out[64] = '\0';
}

}  // namespace bep
