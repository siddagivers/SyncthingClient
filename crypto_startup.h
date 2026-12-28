#ifndef SYMBIAN_SYNC_CRYPTO_STARTUP_H_
#define SYMBIAN_SYNC_CRYPTO_STARTUP_H_

#include <string>

#include <mbedtls/entropy.h>
#include <psa/crypto.h>

#include "absl/status/status.h"
#include "proto/session.h"

namespace direct {

// Called once on the TLS worker before opening WLAN. The SDK supplies the
// strong OS source. Probe it separately so the log identifies failures in
// the native provider, even if a native call never returns. PSA does its
// own seeding and owns the generator throughout reconnects.
inline absl::Status StartCrypto(bep::StatusSink& sink) {
  sink.OnLine("TLS: check phone RNG");
  mbedtls_entropy_context probe;
  mbedtls_entropy_init(&probe);
  const int result = mbedtls_entropy_gather(&probe);
  mbedtls_entropy_free(&probe);
  if (result != 0) {
    return absl::UnavailableError("Phone secure RNG unavailable (" +
                                  std::to_string(result) + ")");
  }
  sink.OnLine("TLS: phone RNG OK");
  sink.OnLine("TLS: init PSA");
  const auto status = psa_crypto_init();
  if (status != PSA_SUCCESS) {
    const char* message = status == PSA_ERROR_INSUFFICIENT_ENTROPY
                              ? "PSA entropy unavailable"
                              : "PSA init failed";
    return absl::InternalError(std::string(message) + " (" +
                               std::to_string(status) + ")");
  }
  sink.OnLine("TLS: crypto ready");
  return absl::OkStatus();
}

}  // namespace direct
#endif
