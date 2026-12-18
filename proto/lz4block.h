// LZ4 block-format decoder (the format Syncthing uses for compressed BEP
// messages: github.com/pierrec/lz4 UncompressBlock, i.e. raw LZ4 blocks with
// no frame header).
//
// Syncthing's wire layout for a compressed message body is:
//   [4 bytes big-endian uncompressed size][LZ4 block]
//
// Block format (verified against pierrec/lz4 block.go):
//   sequence: token byte
//     high nibble = literal length (15 => escape: following bytes sum, each
//                   0xFF continues, last < 0xFF terminates; total = 15 + sum)
//     low nibble  = match length - 4 (same escape rule; total match length =
//                   decoded nibble value + 4)
//   literals (as many bytes as literal length)
//   if input exhausted here: last sequence, stop
//   2-byte little-endian match offset (from current output position)
//   match copy, byte-by-byte (offsets may overlap the output, encoding RLE)
#ifndef SYMBIAN_SYNC_CLIENT_PROTO_LZ4BLOCK_H_
#define SYMBIAN_SYNC_CLIENT_PROTO_LZ4BLOCK_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace bep {

// Decodes an LZ4 block from `src` into `dst`. Returns true on success with
// *out_size set to the number of bytes written. Fails (returns false) on
// malformed input, buffer overflow, or size mismatch.
bool Lz4DecodeBlock(const std::uint8_t* src, std::size_t src_size,
                    std::uint8_t* dst, std::size_t dst_capacity,
                    std::size_t* out_size);

// Decodes Syncthing's compressed message body:
// [4B BE uncompressed size][LZ4 block]. The result is appended to `out`.
// `max_uncompressed` guards against absurd size prefixes (Syncthing allows
// up to MaxMessageLen = 500 MB on the wire).
bool Lz4DecodeSyncthingBody(const std::uint8_t* src, std::size_t src_size,
                            std::size_t max_uncompressed, std::string* out);

}  // namespace bep

#endif  // SYMBIAN_SYNC_CLIENT_PROTO_LZ4BLOCK_H_
