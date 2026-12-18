// Use the original Belle cryptographic RNG. The native API leaves on a
// weak/unavailable RNG. This no-exceptions SDK cannot safely unwind native
// leaves, so an RNG failure may terminate the test process; it must never
// permit a TLS connection using predictable random values.
#include <cstddef>
#include <e32base.h>
#include <native/random.h>
extern "C" int mbedtls_hardware_poll(void*, unsigned char* output,
                                    size_t len, size_t* olen) {
  if (!olen) return 1;
  *olen=0;
  if (!output || len>static_cast<size_t>(KMaxTInt)) return 1;
  if (!len) return 0;
  TPtr8 data(output,static_cast<TInt>(len),static_cast<TInt>(len));
  TRandom::SecureRandomL(data);
  *olen=len;
  return 0;
}
