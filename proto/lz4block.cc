#include "proto/lz4block.h"

#include <cstring>

namespace bep {

bool Lz4DecodeBlock(const std::uint8_t* src, std::size_t src_size,
                    std::uint8_t* dst, std::size_t dst_capacity,
                    std::size_t* out_size) {
  std::size_t si = 0;  // input position
  std::size_t di = 0;  // output position
  while (si < src_size) {
    std::uint8_t token = src[si++];

    // --- Literals ---
    std::size_t lit_len = token >> 4;
    if (lit_len == 15) {
      for (;;) {
        if (si >= src_size) return false;
        std::uint8_t b = src[si++];
        lit_len += b;
        if (b != 0xFF) break;
        if (lit_len > dst_capacity) return false;  // overflow guard
      }
    }
    if (lit_len > dst_capacity - di || lit_len > src_size - si) return false;
    if (lit_len > 0) {
      std::memcpy(dst + di, src + si, lit_len);
      si += lit_len;
      di += lit_len;
    }

    // --- End of input means the last-literals sequence ---
    if (si == src_size) break;

    // --- Match ---
    if (src_size - si < 2) return false;
    std::size_t offset = static_cast<std::size_t>(src[si]) |
                         (static_cast<std::size_t>(src[si + 1]) << 8);
    si += 2;
    if (offset == 0 || offset > di) return false;

    std::size_t match_len = token & 0x0F;
    if (match_len == 15) {
      for (;;) {
        if (si >= src_size) return false;
        std::uint8_t b = src[si++];
        match_len += b;
        if (b != 0xFF) break;
        if (match_len > dst_capacity) return false;
      }
    }
    match_len += 4;  // minimum match length

    if (di + match_len > dst_capacity) return false;
    // Byte-by-byte copy: a small offset with a long match is an RLE run and
    // must see the bytes just written.
    std::uint8_t* match_at = dst + di - offset;
    for (std::size_t i = 0; i < match_len; ++i) {
      dst[di + i] = match_at[i];
    }
    di += match_len;
  }
  *out_size = di;
  return true;
}

bool Lz4DecodeSyncthingBody(const std::uint8_t* src, std::size_t src_size,
                            std::size_t max_uncompressed, std::string* out) {
  if (src_size < 4) return false;
  std::uint32_t uncompressed =
      (static_cast<std::uint32_t>(src[0]) << 24) |
      (static_cast<std::uint32_t>(src[1]) << 16) |
      (static_cast<std::uint32_t>(src[2]) << 8) |
      static_cast<std::uint32_t>(src[3]);
  if (uncompressed > max_uncompressed) return false;
  std::string buf(uncompressed, '\0');
  std::size_t decoded = 0;
  if (!Lz4DecodeBlock(src + 4, src_size - 4,
                      reinterpret_cast<std::uint8_t*>(&buf[0]),
                      uncompressed ? uncompressed : 1, &decoded)) {
    return false;
  }
  if (decoded != uncompressed) return false;
  out->assign(buf.begin(), buf.end());
  return true;
}

}  // namespace bep
