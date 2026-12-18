// Abstract byte stream for BEP sessions. The Symbian app adapts
// symbian::api::connectivity::TlsStream; the host test harness adapts a plain
// TCP socket. Read/Write mirror the SDK's net::ByteStream contract: Read
// returns the number of bytes consumed (zero only on authenticated close),
// Write consumes the whole span.
#ifndef SYMBIAN_SYNC_CLIENT_PROTO_STREAM_H_
#define SYMBIAN_SYNC_CLIENT_PROTO_STREAM_H_

#include <cstddef>
#include <cstdint>
#include <span>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/time/time.h"

namespace bep {

class ByteStream {
 public:
  virtual ~ByteStream() = default;

  // Blocks until at least one byte is available or the deadline passes.
  // Returns the number of bytes read (>= 1, or an error status).
  virtual absl::StatusOr<std::size_t> Read(std::span<std::uint8_t> out,
                                           absl::Time deadline) = 0;

  // Blocks until all bytes are written or the deadline passes.
  virtual absl::Status Write(std::span<const std::uint8_t> data,
                             absl::Time deadline) = 0;
};

}  // namespace bep

#endif  // SYMBIAN_SYNC_CLIENT_PROTO_STREAM_H_
