// Host test harness for the BEP session code.
//
// Runs the exact same proto/ session state machine as the Symbian app, over
// a plain TCP socket. A Python TLS bridge (vendor/host-tools/bridge.py) terminates
// Syncthing's TLS connection and forwards to this harness, so the real
// Syncthing binary can be exercised end-to-end on the development machine
// before shipping the .sis.
//
// Usage: host_main <listen-port> <folder-path> [folder-id] [peer-id-file]
//   e.g.   ./host_main 22001 /tmp/opencode/st-test/phone-shared symbiantest \
//              /tmp/opencode/st-test/peer_id.bin
//
// The peer-id-file holds the peer's raw 32-byte device ID (SHA-256 of its
// TLS certificate DER), written by vendor/host-tools/bridge.py on every new TLS
// connection before it forwards to us. Syncthing requires that ID inside
// our ClusterConfig, and a plain-TCP harness cannot see the certificate
// itself, so the bridge hands it over out-of-band.
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/time/time.h"
#include "embedded/identity.h"
#include "proto/bep.h"
#include "proto/deviceid.h"
#include "proto/session.h"
#include "proto/sha256.h"

namespace {

// ---- Plain TCP stream with deadline support --------------------------------

class TcpStream : public bep::ByteStream {
 public:
  explicit TcpStream(int fd) : fd_(fd) {}
  ~TcpStream() override {
    if (fd_ >= 0) close(fd_);
  }

  absl::StatusOr<std::size_t> Read(std::span<std::uint8_t> out,
                                   absl::Time deadline) override {
    for (;;) {
      struct pollfd pfd {fd_, POLLIN, 0};
      int timeout_ms = DeadlineTimeoutMs(deadline);
      int rc = poll(&pfd, 1, timeout_ms);
      if (rc == 0) {
        return absl::Status(absl::StatusCode::kDeadlineExceeded, "read timeout");
      }
      if (rc < 0) {
        if (errno == EINTR) continue;
        return absl::Status(absl::StatusCode::kInternal,
                            std::string("poll: ") + std::strerror(errno));
      }
      ssize_t n = read(fd_, out.data(), out.size());
      if (n < 0) {
        if (errno == EINTR) continue;
        return absl::Status(absl::StatusCode::kInternal,
                            std::string("read: ") + std::strerror(errno));
      }
      if (n == 0) {
        return absl::Status(absl::StatusCode::kUnavailable, "peer closed (EOF)");
      }
      return static_cast<std::size_t>(n);
    }
  }

  absl::Status Write(std::span<const std::uint8_t> data,
                     absl::Time deadline) override {
    std::size_t sent = 0;
    while (sent < data.size()) {
      struct pollfd pfd {fd_, POLLOUT, 0};
      int timeout_ms = DeadlineTimeoutMs(deadline);
      int rc = poll(&pfd, 1, timeout_ms);
      if (rc == 0) {
        return absl::Status(absl::StatusCode::kDeadlineExceeded,
                            "write timeout");
      }
      if (rc < 0) {
        if (errno == EINTR) continue;
        return absl::Status(absl::StatusCode::kInternal,
                            std::string("poll: ") + std::strerror(errno));
      }
      ssize_t n = write(fd_, data.data() + sent, data.size() - sent);
      if (n < 0) {
        if (errno == EINTR) continue;
        return absl::Status(absl::StatusCode::kInternal,
                            std::string("write: ") + std::strerror(errno));
      }
      sent += static_cast<std::size_t>(n);
    }
    return absl::OkStatus();
  }

 private:
  static int DeadlineTimeoutMs(absl::Time deadline) {
    if (deadline == absl::InfiniteFuture()) return -1;
    absl::Duration d = deadline - absl::Now();
    if (d <= absl::ZeroDuration()) return 0;
    int64_t ms = absl::ToInt64Milliseconds(d);
    return ms > 3600000 ? 3600000 : static_cast<int>(ms);
  }

  int fd_;
};

// ---- Filesystem folder source -----------------------------------------------

class FsFolderSource : public bep::FolderSource {
 public:
  FsFolderSource(std::filesystem::path root) : root_(std::move(root)) {}

  absl::Status Scan(std::vector<Entry>* out) override {
    if (!std::filesystem::exists(root_)) {
      return absl::NotFoundError("folder does not exist: " + root_.string());
    }
    std::error_code ec;
    for (auto& entry : std::filesystem::recursive_directory_iterator(root_, ec)) {
      if (ec) return absl::Status(absl::StatusCode::kInternal, ec.message());
      if (!entry.is_regular_file()) continue;
      Entry e;
      e.name = std::filesystem::relative(entry.path(), root_).generic_string();
      // stat(2) directly, NOT std::filesystem::last_write_time(): that goes
      // through the filesystem clock, which on this host toolchain (GCC 14
      // headers + GCC 13 libstdc++ runtime) is shifted ~-6437664000 s away
      // from Unix time. Syncthing applies our mtime verbatim, so garbage in
      // = files dated 1822 out.
      struct stat st {};
      if (::stat(entry.path().c_str(), &st) != 0) {
        return absl::InternalError("stat failed for " + e.name + ": " +
                                   std::strerror(errno));
      }
      e.size = static_cast<std::int64_t>(st.st_size);
      e.modified_s = static_cast<std::int64_t>(st.st_mtim.tv_sec);
      out->push_back(std::move(e));
    }
    return absl::OkStatus();
  }

  absl::StatusOr<std::vector<std::uint8_t>> ReadBlock(
      const std::string& name, std::uint64_t offset,
      std::uint32_t size) override {
    std::filesystem::path p = root_ / std::filesystem::path(name);
    std::ifstream f(p, std::ios::binary);
    if (!f) {
      return absl::NotFoundError("cannot open " + name);
    }
    f.seekg(static_cast<std::streamoff>(offset));
    if (!f) {
      return absl::InternalError("seek failed in " + name);
    }
    std::vector<std::uint8_t> buf(size);
    f.read(reinterpret_cast<char*>(buf.data()), size);
    std::streamsize got = f.gcount();
    if (got < 0) {
      return absl::InternalError("read failed in " + name);
    }
    buf.resize(static_cast<std::size_t>(got));
    return buf;
  }

 private:
  std::filesystem::path root_;
};

// ---- Status sink --------------------------------------------------------------

class PrintSink : public bep::StatusSink {
 public:
  void OnLine(std::string_view line) override {
    auto now = std::chrono::system_clock::now();
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                  now.time_since_epoch())
                  .count() %
              1000;
    std::tm tm{};
    auto t = std::chrono::system_clock::to_time_t(now);
    localtime_r(&t, &tm);
    char stamp[32];
    std::snprintf(stamp, sizeof(stamp), "%02d:%02d:%02d.%03d ", tm.tm_hour,
                  tm.tm_min, tm.tm_sec, static_cast<int>(ms));
    std::cout << stamp << std::string(line) << "\n" << std::flush;
  }
};

// ---- Identity helpers -----------------------------------------------------------

std::uint64_t VersionCounterId() {
  // DeviceID.Short() = big-endian uint64 of the first 8 DER-digest bytes.
  std::uint8_t digest[32];
  bep::Sha256Bytes(embedded::kPhoneDer, embedded::kPhoneDerLen, digest);
  std::uint64_t id = 0;
  for (int i = 0; i < 8; ++i) {
    id = (id << 8) | digest[i];
  }
  return id;
}

}  // namespace

int main(int argc, char** argv) {
  int port = argc > 1 ? std::atoi(argv[1]) : 22001;
  std::string folder = argc > 2 ? argv[2] : "/tmp/opencode/st-test/phone-shared";
  std::string folder_id = argc > 3 ? argv[3] : "symbiantest";
  std::string peer_id_file =
      argc > 4 ? argv[4] : "/tmp/opencode/st-test/peer_id.bin";

  // Self-check: compute and print our device ID from the embedded DER.
  std::uint8_t digest[32];
  bep::Sha256Bytes(embedded::kPhoneDer, embedded::kPhoneDerLen, digest);
  PrintSink sink;
  sink.OnLine("phone device ID: " + bep::DeviceIdString(digest));
  char hex[65];
  bep::Sha256ToHex(digest, hex);
  sink.OnLine("sha256(der): " + std::string(hex));

  int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
  if (listen_fd < 0) {
    std::perror("socket");
    return 1;
  }
  int opt = 1;
  setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<uint16_t>(port));
  addr.sin_addr.s_addr = inet_addr("127.0.0.1");
  if (bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
      listen(listen_fd, 4) < 0) {
    std::perror("bind/listen");
    return 1;
  }
  sink.OnLine("host session listening on 127.0.0.1:" + std::to_string(port) +
              " (plain TCP; TLS terminated by bridge)");

  bep::SessionConfig config;
  config.folder_id = folder_id;
  config.device_name = "SymbianSyncHost";
  config.client_name = "symbian-sync-client";
  config.client_version = "0.1.0-hosttest";
  config.version_counter_id = VersionCounterId();
  config.local_device_id.assign(reinterpret_cast<const char*>(digest), 32);

  for (;;) {
    sockaddr_in peer{};
    socklen_t peer_len = sizeof(peer);
    int fd = accept(listen_fd, reinterpret_cast<sockaddr*>(&peer), &peer_len);
    if (fd < 0) {
      if (errno == EINTR) continue;
      std::perror("accept");
      return 1;
    }
    sink.OnLine("--- connection accepted ---");

    // The bridge writes the peer's raw device ID here on every TLS connect,
    // just before it dials us, so the file is always fresh for this session.
    std::ifstream pid_file(peer_id_file, std::ios::binary);
    std::string peer_id(32, '\0');
    pid_file.read(peer_id.data(), 32);
    if (!pid_file || pid_file.gcount() != 32) {
      sink.OnLine("ERROR: cannot read 32-byte peer device ID from " +
                  peer_id_file + " - is bridge.py running with the same path?");
      close(fd);
      continue;
    }
    config.peer_device_id = peer_id;
    char peer_hex[65];
    bep::Sha256ToHex(reinterpret_cast<const std::uint8_t*>(peer_id.data()),
                     peer_hex);
    sink.OnLine("peer device ID (raw): " + std::string(peer_hex));

    TcpStream stream(fd);
    FsFolderSource source(folder);
    bep::Session session(stream, sink, source, config);
    absl::Status s = session.Run();
    const bep::SessionStats& st = session.stats();
    sink.OnLine(std::string("session ended: ") + absl::StatusCodeToString(s.code()) +
                " (" + std::string(s.message()) + ") requests=" +
                std::to_string(st.requests_served) + " served=" +
                std::to_string(st.bytes_served) + "B msgs=" +
                std::to_string(st.messages_received));
    close(fd);
  }
  return 0;
}
