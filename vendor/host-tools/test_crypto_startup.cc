// Host-only startup control flow. This test never loads a key or opens TCP.
#include "crypto_startup.h"

#include <cassert>
#include <iostream>
#include <string>
#include <vector>

namespace {
int gather_result;
psa_status_t psa_result;
int probes_open = 0;
int psa_calls = 0;

struct Log : bep::StatusSink {
  void OnLine(std::string_view line) override { lines.emplace_back(line); }
  std::vector<std::string> lines;
};
}  // namespace

// These stubs are linked only into this standalone test, never into the SIS.
extern "C" void mbedtls_entropy_init(mbedtls_entropy_context*) { ++probes_open; }
extern "C" int mbedtls_entropy_gather(mbedtls_entropy_context*) {
  assert(probes_open == 1);
  return gather_result;
}
extern "C" void mbedtls_entropy_free(mbedtls_entropy_context*) { --probes_open; }
extern "C" psa_status_t psa_crypto_init() {
  assert(probes_open == 0);
  ++psa_calls;
  return psa_result;
}

int main() {
  Log log;
  gather_result = MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
  auto status = direct::StartCrypto(log);
  assert(!status.ok() && probes_open == 0 && psa_calls == 0);
  assert(status.message().find("RNG unavailable") != std::string_view::npos);
  assert(log.lines.size() == 1 && log.lines.back() == "TLS: check phone RNG");

  gather_result = 0;
  for (auto error : {PSA_ERROR_INSUFFICIENT_ENTROPY, PSA_ERROR_HARDWARE_FAILURE}) {
    log.lines.clear();
    psa_result = error;
    status = direct::StartCrypto(log);
    assert(!status.ok() && probes_open == 0);
    assert(status.message().find(std::to_string(error)) != std::string_view::npos);
    assert(log.lines.back() == "TLS: init PSA");
  }
  assert(psa_calls == 2);

  log.lines.clear();
  psa_result = PSA_SUCCESS;
  assert(direct::StartCrypto(log).ok());
  assert(psa_calls == 3 && probes_open == 0);
  assert((log.lines == std::vector<std::string>{
      "TLS: check phone RNG", "TLS: phone RNG OK", "TLS: init PSA", "TLS: crypto ready"}));
  std::cout << "CRYPTO STARTUP TESTS PASSED\n";
}
