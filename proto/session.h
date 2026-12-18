// BEP session state machine: hello exchange, index advertisement, request
// serving (blocks out of a local folder), ping/close handling.
//
// Runs synchronously on one thread over a ByteStream (TLS on device, plain
// TCP in the host harness). Phase 2 will add download support (consuming
// peer Index + sending Request + writing Response data); this version is
// send-only toward the peer: it serves files and logs everything received.
#ifndef SYMBIAN_SYNC_CLIENT_PROTO_SESSION_H_
#define SYMBIAN_SYNC_CLIENT_PROTO_SESSION_H_

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/time/time.h"
#include "proto/bep.h"
#include "proto/stream.h"

namespace bep {

struct SessionConfig {
  // Syncthing folder ID this session advertises and serves. Must exist in
  // the peer's configuration and be shared with our device, or the peer
  // rejects our index.
  std::string folder_id = "default";
  // Identity advertised in Hello.
  std::string device_name = "SymbianSync";
  std::string client_name = "symbian-sync-client";
  std::string client_version = "0.1.0";
  // Version-vector counter ID: big-endian uint64 of the first 8 bytes of our
  // device ID (syncthing DeviceID.Short()).
  std::uint64_t version_counter_id = 0;
  // Raw 32-byte device IDs (SHA-256 of the respective TLS certificate DER).
  // Syncthing requires every folder in a non-secondary ClusterConfig to list
  // device info for BOTH endpoints; a missing entry kills the connection
  // (errMissingRemoteInClusterConfig / errMissingLocalInClusterConfig).
  std::string local_device_id;
  std::string peer_device_id;
  // Block size for advertised files; Syncthing requires [128 KiB, 16 MiB].
  std::uint32_t block_size = 16 * 1024;
  // Timeouts.
  absl::Duration handshake_timeout = absl::Minutes(2);
  absl::Duration idle_timeout = absl::Minutes(15);
  absl::Duration ping_interval = absl::Minutes(2);
  // Maximum request payload we are willing to serve (Syncthing blocks are
  // <= 16 MiB; MaxRequestSize is 32 MiB).
  std::uint32_t max_request_size = 32 * 1024 * 1024;
  // POSIX mode advertised for files. Syncthing applies it verbatim on the
  // peer; leaving it 0 makes peers chmod files to 000.
  std::uint32_t permissions = 0644;
};

struct SessionStats {
  int hello_exchanges = 0;
  int files_indexed = 0;
  std::int64_t bytes_indexed = 0;
  int blocks_computed = 0;
  int requests_served = 0;
  std::int64_t bytes_served = 0;
  int messages_received = 0;
  int pings_sent = 0;
  std::string last_error;
};

// Receives human-readable progress lines (shown in the app UI / host log).
class StatusSink {
 public:
  virtual ~StatusSink() = default;
  virtual void OnLine(std::string_view line) = 0;
};

// Supplies the folder contents to serve.
class FolderSource {
 public:
  struct Entry {
    std::string name;  // slash-separated, folder-relative, canonical
    std::int64_t size = 0;
    std::int64_t modified_s = 0;
  };
  virtual ~FolderSource() = default;
  // Lists all files (recursively) in the folder. Directories are implicit in
  // Syncthing and must not be reported.
  virtual absl::Status Scan(std::vector<Entry>* out) = 0;
  // Reads [offset, offset+size) of a file by canonical name.
  virtual absl::StatusOr<std::vector<std::uint8_t>> ReadBlock(
      const std::string& name, std::uint64_t offset, std::uint32_t size) = 0;
};

class Session {
 public:
  Session(ByteStream& io, StatusSink& sink, FolderSource& folder,
          const SessionConfig& config);

  // Runs the full session until the peer closes, an error occurs, or the
  // idle timeout fires. Blocking; call from the owning thread.
  absl::Status Run();

  const SessionStats& stats() const { return stats_; }

 private:
  absl::Status ExchangeHello();
  absl::Status AdvertiseIndex();
  absl::Status HandleRequest(const Request& req);
  absl::Status HandleMessage(int type, const std::string& payload);
  // Rejects path traversal and non-canonical names before touching storage.
  static bool IsValidName(const std::string& name);

  ByteStream& io_;
  StatusSink& sink_;
  FolderSource& folder_;
  SessionConfig config_;
  SessionStats stats_;
  std::map<std::string, FolderSource::Entry> entries_;
};

}  // namespace bep

#endif  // SYMBIAN_SYNC_CLIENT_PROTO_SESSION_H_
