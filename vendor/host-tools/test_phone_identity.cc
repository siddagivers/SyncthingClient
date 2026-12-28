#include "phone_identity.h"
#include "crypto_startup.h"

#include <cassert>
#include <iostream>

struct Sink : bep::StatusSink {
  void OnLine(std::string_view) override {}
};

int main() {
  Sink log;
  assert(direct::StartCrypto(log).ok());
  auto first = direct::GenerateIdentity();
  auto second = direct::GenerateIdentity();
  assert(first.ok() && second.ok());
  auto stored = direct::Identity::Decode(first->Encode());
  assert(stored.ok());
  auto id = direct::CheckIdentity(*stored);
  assert(id.ok() && !bep::ParseDeviceId(*id).empty());
  assert(direct::CheckIdentity(*first).value() == *id);
  assert(direct::CheckIdentity(*second).value() != *id);
  second->key = first->key;
  assert(!direct::CheckIdentity(*second).ok());
  assert(!direct::Identity::Decode(first->certificate).ok());
  assert(!direct::Identity::Decode(first->key).ok());
  std::cout << "PHONE IDENTITY TESTS PASSED\n";
}
