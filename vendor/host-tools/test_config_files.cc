// Simulate the N8 file server, including two configurations with different IDs.
#include "config_files.h"

#include <cassert>
#include <iostream>
#include <map>
#include <vector>

namespace {
const std::u16string data = uR"(C:\Data\SyncthingConfig\)";
const std::u16string legacy = uR"(C:\SyncthingConfig\)";
std::map<std::u16string, absl::StatusOr<std::string>> files;
std::vector<std::u16string> reads;

absl::StatusOr<std::string> Read(std::u16string_view path) {
  reads.emplace_back(path);
  const auto it = files.find(reads.back());
  if (it == files.end()) return absl::NotFoundError("missing");
  return it->second;
}
}  // namespace

int main() {
  direct::ConfigFiles config(Read);
  auto settings = config.ReadSettings();
  assert(absl::IsNotFound(settings.status()));
  assert(settings.status().message().find(R"(C:\Data\SyncthingConfig\)") !=
         std::string_view::npos);
  assert((reads == std::vector<std::u16string>{
      data + u"settings.txt", legacy + u"settings.txt"}));

  files[legacy + u"settings.txt"] = "old";
  files[legacy + u"phone.key"] = "old key";
  assert(config.ReadSettings().value() == "old");
  assert(config.directory() == R"(C:\SyncthingConfig\)");
  assert(config.Read(u"phone.key").value() == "old key");

  // A new settings file selects the whole set, even if a key is missing.
  reads.clear();
  files[data + u"settings.txt"] = "current";
  files[data + u"phone.crt"] = "current certificate";
  files[data + u"peer.crt"] = "legacy peer certificate";
  assert(config.ReadSettings().value() == "current");
  assert(config.directory() == R"(C:\Data\SyncthingConfig\)");
  assert(config.Read(u"phone.crt").value() == "current certificate");
  assert(config.Read(u"peer.crt").value() == "legacy peer certificate");
  auto key = config.Read(u"phone.key");
  assert(absl::IsNotFound(key.status()));
  assert(key.status().message().find(R"(C:\Data\SyncthingConfig\phone.key)") !=
         std::string_view::npos);
  files[data + u"phone.key"] = "current key";
  assert(config.Read(u"phone.key").value() == "current key");
  for (const auto& path : reads) assert(path.starts_with(data));

  // Never mask a permissions or data failure with older settings.
  for (const auto& error : {absl::PermissionDeniedError("denied"),
                            absl::InvalidArgumentError("empty"),
                            absl::DataLossError("short read")}) {
    reads.clear();
    files[data + u"settings.txt"] = error;
    assert(config.ReadSettings().status().code() == error.code());
    assert(reads.size() == 1 && reads.front() == data + u"settings.txt");
  }
  std::cout << "CONFIG DIRECTORY TESTS PASSED\n";
}
