#include "proto/session.h"

#include <chrono>
#include <cstring>

#include "proto/deviceid.h"
#include "proto/sha256.h"

namespace bep {
namespace {

std::int64_t NowNanos() {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::int64_t NowSeconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

}  // namespace

Session::Session(ByteStream& io, StatusSink& sink, FolderSource& folder,
                 const SessionConfig& config)
    : io_(io), sink_(sink), folder_(folder), config_(config) {}

bool Session::IsValidName(const std::string& name) {
  if (name.empty() || name == "." || name == "..") return false;
  if (name.front() == '/' || name.front() == '\\') return false;
  if (name.find('\\') != std::string::npos) return false;
  // No "." or ".." path components and no trailing slash.
  std::size_t pos = 0;
  while (pos < name.size()) {
    std::size_t next = name.find('/', pos);
    std::string part = name.substr(
        pos, next == std::string::npos ? std::string::npos : next - pos);
    if (part == "." || part == "..") return false;
    if (part.empty()) return false;  // "//" or trailing "/"
    if (next == std::string::npos) break;
    pos = next + 1;
  }
  return true;
}

absl::Status Session::ExchangeHello() {
  Hello ours;
  ours.device_name = config_.device_name;
  ours.client_name = config_.client_name;
  ours.client_version = config_.client_version;
  ours.num_connections = 1;
  ours.timestamp = NowNanos();

  absl::Status s = SendHello(io_, ours,
                             absl::Now() + config_.handshake_timeout);
  if (!s.ok()) return s;

  Hello theirs;
  s = ReceiveHello(io_, &theirs, absl::Now() + config_.handshake_timeout);
  if (!s.ok()) return s;

  ++stats_.hello_exchanges;
  sink_.OnLine("Hello from peer:");
  sink_.OnLine("  device: " + (theirs.device_name.empty()
                                   ? std::string("(unnamed)")
                                   : theirs.device_name));
  sink_.OnLine("  client: " + theirs.client_name + " " +
               theirs.client_version);
  if (theirs.timestamp != 0) {
    sink_.OnLine("  ts: " + std::to_string(theirs.timestamp));
  }

  // Syncthing's connection state machine starts in stateInitial and only
  // accepts other messages after a ClusterConfig arrives (protocol.go:
  // "invalid state 0" otherwise). It must be a PRIMARY one (secondary is
  // ignored entirely - model.go ClusterConfig), listing every folder we
  // serve together with the device info of both endpoints, or Syncthing
  // rejects it (errMissingRemoteInClusterConfig / errMissingLocalInCluster-
  // Config). Processing our primary ClusterConfig is also what makes
  // Syncthing register an index handler for this connection; without it our
  // Index arrives with "folder is not running" and the connection dies.
  if (config_.local_device_id.size() != 32 ||
      config_.peer_device_id.size() != 32) {
    return absl::InvalidArgumentError(
        "32-byte device IDs (own and peer) required for ClusterConfig");
  }
  ClusterConfig cc;
  ClusterConfigFolder folder;
  folder.id = config_.folder_id;
  folder.device_ids.push_back(config_.peer_device_id);
  folder.device_ids.push_back(config_.local_device_id);
  cc.folders.push_back(std::move(folder));
  ProtoWriter w;
  EncodeClusterConfig(&w, cc);
  s = SendMessage(io_, kMsgClusterConfig, w.data(),
                  absl::Now() + config_.handshake_timeout);
  if (!s.ok()) return s;
  sink_.OnLine("Sent ClusterConfig (primary): folder=" + config_.folder_id);
  return absl::OkStatus();
}

absl::Status Session::AdvertiseIndex() {
  std::vector<FolderSource::Entry> scanned;
  absl::Status s = folder_.Scan(&scanned);
  if (!s.ok()) {
    sink_.OnLine("Folder scan failed: " + std::string(s.message()));
    stats_.last_error = std::string(s.message());
    return s;
  }

  entries_.clear();
  Index idx;
  idx.folder = config_.folder_id;
  std::int64_t sequence = 0;
  for (const FolderSource::Entry& e : scanned) {
    if (!IsValidName(e.name)) {
      sink_.OnLine("Skipping invalid name: " + e.name);
      continue;
    }
    entries_[e.name] = e;

    FileInfo f;
    f.name = e.name;
    f.type = 0;  // file
    f.size = e.size;
    f.modified_s = e.modified_s;
    f.block_size = static_cast<std::int32_t>(config_.block_size);
    f.permissions = config_.permissions;
    f.sequence = ++sequence;
    // Version vector: one counter, our device ID's short form, value seeded
    // with the file mtime so later updates from either side can win.
    Counter c;
    c.id = config_.version_counter_id;
    c.value = static_cast<std::uint64_t>(e.modified_s > 0 ? e.modified_s : 1);
    f.version.counters.push_back(c);

    // Compute block list with SHA-256 hashes.
    for (std::uint64_t offset = 0; offset < static_cast<std::uint64_t>(e.size);) {
      std::uint32_t want = config_.block_size;
      std::uint64_t left = static_cast<std::uint64_t>(e.size) - offset;
      if (left < want) want = static_cast<std::uint32_t>(left);
      absl::StatusOr<std::vector<std::uint8_t>> block =
          folder_.ReadBlock(e.name, offset, want);
      if (!block.ok()) {
        sink_.OnLine("Read failed for " + e.name + ": " +
                     std::string(block.status().message()));
        return block.status();
      }
      BlockInfo bi;
      std::uint8_t digest[32];
      Sha256Bytes(block->data(), block->size(), digest);
      bi.hash.assign(reinterpret_cast<const char*>(digest), 32);
      bi.offset = static_cast<std::int64_t>(offset);
      bi.size = static_cast<std::int32_t>(block->size());
      f.blocks.push_back(bi);
      ++stats_.blocks_computed;
      offset += block->size();
    }

    idx.files.push_back(std::move(f));
    stats_.bytes_indexed += e.size;
  }
  idx.last_sequence = sequence;
  stats_.files_indexed = static_cast<int>(idx.files.size());

  ProtoWriter w;
  EncodeIndex(&w, idx);
  s = SendMessage(io_, kMsgIndex, w.data(), absl::Now() + config_.idle_timeout);
  if (!s.ok()) return s;

  sink_.OnLine("Sent index: folder=" + config_.folder_id + ", " +
               std::to_string(idx.files.size()) + " files, " +
               std::to_string(stats_.blocks_computed) + " blocks, " +
               std::to_string(stats_.bytes_indexed) + " bytes");
  return absl::OkStatus();
}

absl::Status Session::HandleRequest(const Request& req) {
  Response resp;
  resp.id = req.id;

  if (req.folder != config_.folder_id) {
    sink_.OnLine("Request for unknown folder: " + req.folder);
    resp.code = kErrorNoSuchFile;
  } else if (!IsValidName(req.name)) {
    sink_.OnLine("Request with invalid name rejected: " + req.name);
    resp.code = kErrorNoSuchFile;
  } else if (entries_.find(req.name) == entries_.end()) {
    sink_.OnLine("Request for unknown file: " + req.name);
    resp.code = kErrorNoSuchFile;
  } else if (req.size <= 0 ||
             static_cast<std::uint32_t>(req.size) > config_.max_request_size) {
    sink_.OnLine("Request size out of range: " + std::to_string(req.size));
    resp.code = kErrorGeneric;
  } else if (req.offset < 0) {
    resp.code = kErrorGeneric;
  } else {
    absl::StatusOr<std::vector<std::uint8_t>> data = folder_.ReadBlock(
        req.name, static_cast<std::uint64_t>(req.offset),
        static_cast<std::uint32_t>(req.size));
    if (!data.ok()) {
      sink_.OnLine("Read failed for " + req.name + ": " +
                   std::string(data.status().message()));
      resp.code = kErrorGeneric;
    } else if (!req.hash.empty()) {
      std::uint8_t digest[32];
      Sha256Bytes(data->data(), data->size(), digest);
      std::string got(reinterpret_cast<const char*>(digest), 32);
      if (got != req.hash) {
        sink_.OnLine("Hash mismatch for " + req.name + " @" +
                     std::to_string(req.offset) + ": file changed since index");
        resp.code = kErrorInvalidFile;
      } else {
        resp.data.assign(reinterpret_cast<const char*>(data->data()),
                         data->size());
        resp.code = kErrorNoError;
      }
    } else {
      resp.data.assign(reinterpret_cast<const char*>(data->data()),
                       data->size());
      resp.code = kErrorNoError;
    }
  }

  ProtoWriter w;
  EncodeResponse(&w, resp);
  absl::Status s = SendMessage(io_, kMsgResponse, w.data(),
                               absl::Now() + config_.idle_timeout);
  if (!s.ok()) return s;

  ++stats_.requests_served;
  if (resp.code == kErrorNoError) {
    stats_.bytes_served += static_cast<std::int64_t>(resp.data.size());
    sink_.OnLine("Served request #" + std::to_string(req.id) + ": " +
                 req.name + " @" + std::to_string(req.offset) + " + " +
                 std::to_string(resp.data.size()) + " bytes");
  } else {
    sink_.OnLine("Request #" + std::to_string(req.id) + " (" + req.name +
                 ") failed with code " + std::to_string(resp.code));
  }
  return absl::OkStatus();
}

absl::Status Session::HandleMessage(int type, const std::string& payload) {
  ++stats_.messages_received;
  switch (type) {
    case kMsgIndex: {
      ProtoReader r(payload);
      Index idx;
      if (!DecodeIndex(&r, &idx)) {
        return absl::InvalidArgumentError("bad Index message");
      }
      sink_.OnLine("Peer index: folder=" + idx.folder + ", " +
                   std::to_string(idx.files.size()) + " files");
      return absl::OkStatus();
    }
    case kMsgIndexUpdate: {
      ProtoReader r(payload);
      IndexUpdate idx;
      if (!DecodeIndexUpdate(&r, &idx)) {
        return absl::InvalidArgumentError("bad IndexUpdate message");
      }
      sink_.OnLine("Peer index update: folder=" + idx.folder + ", " +
                   std::to_string(idx.files.size()) + " files");
      return absl::OkStatus();
    }
    case kMsgRequest: {
      ProtoReader r(payload);
      Request req;
      if (!DecodeRequest(&r, &req)) {
        return absl::InvalidArgumentError("bad Request message");
      }
      return HandleRequest(req);
    }
    case kMsgResponse: {
      ProtoReader r(payload);
      Response resp;
      if (!DecodeResponse(&r, &resp)) {
        return absl::InvalidArgumentError("bad Response message");
      }
      sink_.OnLine("Peer response #" + std::to_string(resp.id) + ": " +
                   std::to_string(resp.data.size()) + " bytes, code " +
                   std::to_string(resp.code));
      return absl::OkStatus();
    }
    case kMsgPing: {
      ProtoWriter w;  // empty Ping
      return SendMessage(io_, kMsgPing, w.data(),
                         absl::Now() + config_.idle_timeout);
    }
    case kMsgClose: {
      ProtoReader r(payload);
      CloseMessage msg;
      DecodeClose(&r, &msg);  // reason is best-effort
      sink_.OnLine("Peer closed: " +
                   (msg.reason.empty() ? std::string("(no reason)")
                                       : msg.reason));
      return absl::Status(absl::StatusCode::kOk, "peer closed");
    }
    case kMsgClusterConfig:
      sink_.OnLine("Peer sent ClusterConfig (ignored)");
      return absl::OkStatus();
    case kMsgDownloadProgress:
      // Nothing to do without download support.
      return absl::OkStatus();
    default: {
      char buf[32];
      // Unknown message types close the connection, matching Syncthing.
      static const char kHex[] = "0123456789abcdef";
      std::string hex;
      hex.push_back(kHex[(type >> 4) & 0xF]);
      hex.push_back(kHex[type & 0xF]);
      (void)buf;
      return absl::InvalidArgumentError("unknown message type 0x" + hex);
    }
  }
}

absl::Status Session::Run() {
  sink_.OnLine("Session start (folder " + config_.folder_id + ")");
  absl::Status s = ExchangeHello();
  if (!s.ok()) {
    stats_.last_error = std::string(s.message());
    return s;
  }

  // Advertise our folder. A scan failure is not fatal: the peer may still
  // ping/close, and we keep the connection for observability.
  absl::Status index_status = AdvertiseIndex();

  auto last_activity = absl::Now();
  auto next_ping = absl::Now() + config_.ping_interval;

  for (;;) {
    absl::Time now = absl::Now();
    if (absl::Now() - last_activity >= config_.idle_timeout) {
      sink_.OnLine("Idle timeout, closing");
      CloseMessage msg;
      msg.reason = "idle timeout";
      ProtoWriter w;
      EncodeClose(&w, msg);
      absl::Status close_status =
          SendMessage(io_, kMsgClose, w.data(), absl::Now() + absl::Seconds(10));
      (void)close_status;
      return absl::Status(absl::StatusCode::kDeadlineExceeded, "idle timeout");
    }

    absl::Time deadline = next_ping;
    if (deadline - absl::Now() > config_.idle_timeout) {
      deadline = absl::Now() + config_.idle_timeout;
    }

    int type = 0;
    int compression = 0;
    std::string payload;
    s = ReceiveMessage(io_, &type, &compression, &payload, deadline);
    now = absl::Now();

    if (!s.ok()) {
      if (s.code() == absl::StatusCode::kDeadlineExceeded) {
        // Time to ping (or the idle timeout hit inside ReceiveMessage).
        if (now - last_activity >= config_.idle_timeout) {
          sink_.OnLine("Idle timeout, closing");
          return absl::Status(absl::StatusCode::kDeadlineExceeded,
                              "idle timeout");
        }
        ProtoWriter w;  // empty Ping
        absl::Status ps =
            SendMessage(io_, kMsgPing, w.data(), now + absl::Seconds(30));
        ++stats_.pings_sent;
        if (!ps.ok()) {
          stats_.last_error = std::string(ps.message());
          return ps;
        }
        next_ping = now + config_.ping_interval;
        continue;
      }
      stats_.last_error = std::string(s.message());
      sink_.OnLine("Session error: " + std::string(s.message()));
      return s;
    }

    last_activity = now;
    s = HandleMessage(type, payload);
    if (!s.ok()) {
      if (s.code() == absl::StatusCode::kOk &&
          s.message() == "peer closed") {
        sink_.OnLine("Session complete: requests=" +
                     std::to_string(stats_.requests_served) + ", served=" +
                     std::to_string(stats_.bytes_served) + " bytes");
        return absl::OkStatus();
      }
      stats_.last_error = std::string(s.message());
      sink_.OnLine("Session error: " + std::string(s.message()));
      return s;
    }
    // Re-advertise if the folder scan was never successful and files showed
    // up later? Not in phase 1: one index per session keeps things simple.
    (void)index_status;
  }
}

}  // namespace bep
