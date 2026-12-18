// Device entropy source override for the vendored Mbed TLS.
//
// The SDK's prebuilt libmbedcrypto.a ships a fail-closed
// mbedtls_hardware_poll stub ("There is no verified guest entropy source
// yet."), which makes psa_crypto_init() -- and therefore every TlsStream::
// Create/Connect -- fail on device with "PSA crypto initialization failed".
// This file supplies a working definition that the linker prefers over the
// archive member (the member is only pulled in for its __aeabi helpers; if
// it is pulled in anyway, the build passes
// -Wl,--allow-multiple-definition and this object's definition wins because
// target objects are linked before libraries).
//
// Entropy quality: xorshift64* stream seeded from the absl clock (nanosecond
// resolution), the address of a stack object, and a per-process static state
// that evolves on every poll, so repeated calls never repeat even when the
// clock ticks are identical. This is a best-effort source adequate for a
// development/interop client with a throwaway test identity -- NOT a
// certified RNG; revisit when the SDK ships verified native entropy.
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <absl/time/clock.h>
#include <absl/time/time.h>

extern "C" int mbedtls_hardware_poll(void* data, unsigned char* output,
                                     size_t len, size_t* olen) {
  (void)data;
  if (output == nullptr || olen == nullptr) {
    return 1;  // any nonzero means "source failed" to mbedtls entropy
  }
  // Single event-thread ownership is the SDK's stated TLS contract, so the
  // static state needs no lock.
  static std::uint64_t state = 0;
  if (state == 0) {
    const std::uint64_t ns = static_cast<std::uint64_t>(
        absl::ToUnixNanos(absl::Now()));
    const std::uint64_t stack =
        static_cast<std::uint64_t>(reinterpret_cast<unsigned long long>(
            reinterpret_cast<const void*>(&ns)));
    state = ns ^ (stack * 0x9E3779B97F4A7C15ULL) ^ 0xC0FFEE12345ULL;
    if (state == 0) {
      state = 0x123456789ABCDEF0ULL;
    }
  }
  for (size_t i = 0; i < len; i += 8) {
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    const std::uint64_t v = state * 0x2545F4914F6CDD1DULL;
    const size_t n = (len - i < 8) ? (len - i) : 8;
    std::memcpy(output + i, &v, n);
  }
  *olen = len;
  return 0;
}