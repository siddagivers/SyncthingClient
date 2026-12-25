// BEP session state machine: hello exchange, index advertisement, request
// serving (blocks out of a local folder), ping/close handling.
//
// Runs synchronously on one worker thread over a ByteStream. A single
// outstanding download request permits serving the peer concurrently.
#ifndef SYMBIAN_SYNC_CLIENT_PROTO_SESSION_H_
#define SYMBIAN_SYNC_CLIENT_PROTO_SESSION_H_

#include <cstdint>
#include <map>
#include <optional>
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
  std::uint32_t block_size = 128 * 1024;
  // Timeouts.
  absl::Duration handshake_timeout = absl::Minutes(2);
  absl::Duration idle_timeout = absl::Minutes(2);
  absl::Duration response_timeout = absl::Seconds(60);
  absl::Duration ping_interval = absl::Seconds(30);
  // Maximum request payload we are willing to serve (Syncthing blocks are
  // <= 16 MiB; MaxRequestSize is 32 MiB).
  std::uint32_t max_request_size = 2 * 1024 * 1024;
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
  int files_received = 0;
  std::int64_t bytes_received = 0;
  std::string last_error;
};

// Receives human-readable progress lines (shown in the app UI / host log).
class StatusSink {
 public:
  virtual ~StatusSink() = default;
  virtual void OnIndexSent() {}
  virtual void OnLine(std::string_view line) = 0;
};

// Supplies the folder contents to serve.
class FolderSource {
 public:
  struct Entry {
    std::string name;  // slash-separated, folder-relative, canonical
    std::int64_t size = 0;
    std::int64_t modified_s = 0;
    bool is_directory = false;
  };
  virtual ~FolderSource() = default;
  // Lists all files and directories recursively.
  virtual absl::Status Scan(std::vector<Entry>* out) = 0;
  // Reads [offset, offset+size) of a file by canonical name.
  virtual absl::StatusOr<std::vector<std::uint8_t>> ReadBlock(
      const std::string& name, std::uint64_t offset, std::uint32_t size) = 0;
  // Version metadata survives reconnects. A source may leave downloads disabled.
  virtual absl::Status LoadState(Index* out) { *out=Index{}; return absl::OkStatus(); }
  virtual absl::Status SaveState(const Index&) { return absl::OkStatus(); }
  virtual bool CanReceive() const { return false; }
  virtual absl::Status EnsureDirectory(const std::string&) {
    return absl::UnimplementedError("directory creation disabled");
  }
  virtual absl::Status BeginReceive(const FileInfo&) { return absl::UnimplementedError("receive disabled"); }
  virtual absl::Status WriteReceive(std::uint64_t, std::string_view) { return absl::UnimplementedError("receive disabled"); }
  virtual absl::Status CommitReceive(const FileInfo&, const FileInfo*) { return absl::UnimplementedError("receive disabled"); }
  virtual void AbortReceive() {}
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
  absl::Status AdvertiseIndex(bool initial=true);
  absl::Status SaveState();
  absl::Status QueueRemote(const std::string& folder, const std::vector<FileInfo>& files);
  absl::Status NextDownload();
  absl::Status RequestBlock();
  absl::Time response_deadline_ = absl::InfiniteFuture();
  absl::Status HandleResponse(const Response&);
  absl::Status CommitDownload();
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
  std::map<std::string, FileInfo> local_;
  std::map<std::string, FileInfo> pending_;
  std::optional<FileInfo> receiving_;
  std::size_t next_block_=0;
  std::int32_t request_id_=0;
  std::int64_t sequence_=0;
  bool peer_closed_=false;
};

}  // namespace bep

#endif  // SYMBIAN_SYNC_CLIENT_PROTO_SESSION_H_

