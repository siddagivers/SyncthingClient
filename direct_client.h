#ifndef SYMBIAN_SYNC_DIRECT_CLIENT_H_
#define SYMBIAN_SYNC_DIRECT_CLIENT_H_
#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include "absl/status/statusor.h"
#include "proto/session.h"
#include "pair_settings.h"

namespace direct {
enum class Phase {
  kCrypto, kStartupFailed, kWlan, kConnecting, kRetrying, kSyncing, kConnected
};

struct Config {
  std::string directory;  // Selected phone configuration directory for diagnostics.
  std::string host, folder, phone_cert, phone_key, peer_cert;
  std::uint16_t port = 22000;
  std::uint32_t iap = 0;
  std::string local_id, peer_id;  // raw SHA-256 certificate digests
};
// Missing or invalid settings fails closed, without falling back to a test key.
absl::StatusOr<Config> LoadConfig(bool* first_run);
absl::StatusOr<std::string> PreparePhone(bep::StatusSink& sink);
absl::Status SavePairing(const PairSettings& settings, const std::string& local, bool edit);
absl::StatusOr<std::string> LoadSharePath(std::string_view config_dir);
void Run(const Config& cfg, bep::FolderSource& folder, bep::StatusSink& sink,
         const std::atomic<bool>& stop, std::atomic<Phase>& state);
}
#endif
