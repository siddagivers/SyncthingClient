// Syncthing BEP/1.0 protocol codec: message structs, protobuf encode/decode,
// and the wire framing.
//
// Framing (verified against syncthing v2.2.0 lib/protocol):
//
//   Hello (first message on a connection, exchanged by both sides):
//     [4 bytes magic 0x2EA7D90B BE][2 bytes hello size BE][Hello protobuf]
//
//   Every subsequent message:
//     [2 bytes header size BE][Header protobuf]
//     [4 bytes message size BE][message protobuf, possibly LZ4]
//
//   Header = { type: MessageType (varint, field 1),
//              compression: MessageCompression (varint, field 2) }
//   LZ4 body = [4 bytes BE uncompressed size][LZ4 block]
//
// Message type numbers (bep/1.0):
//   0 ClusterConfig, 1 Index, 2 IndexUpdate, 3 Request, 4 Response,
//   5 DownloadProgress, 6 Ping, 7 Close
#ifndef SYMBIAN_SYNC_CLIENT_PROTO_BEP_H_
#define SYMBIAN_SYNC_CLIENT_PROTO_BEP_H_

#include <cstdint>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "absl/time/time.h"
#include "proto/protobuf.h"
#include "proto/stream.h"

namespace bep {

constexpr std::uint32_t kHelloMagic = 0x2EA7D90B;
constexpr std::int32_t kMaxMessageLen = 500 * 1000 * 1000;
constexpr std::int32_t kMaxHelloLen = 32767;

enum MessageType : int {
  kMsgClusterConfig = 0,
  kMsgIndex = 1,
  kMsgIndexUpdate = 2,
  kMsgRequest = 3,
  kMsgResponse = 4,
  kMsgDownloadProgress = 5,
  kMsgPing = 6,
  kMsgClose = 7,
};

enum MessageCompression : int {
  kCompressionNone = 0,
  kCompressionLz4 = 1,
};

enum ErrorCode : int {
  kErrorNoError = 0,
  kErrorGeneric = 1,
  kErrorNoSuchFile = 2,
  kErrorInvalidFile = 3,
};

// ---- Messages -------------------------------------------------------------

struct Hello {
  std::string device_name;
  std::string client_name;
  std::string client_version;
  std::int32_t num_connections = 0;
  std::int64_t timestamp = 0;  // unix nanoseconds
};

struct Counter {
  std::uint64_t id = 0;
  std::uint64_t value = 0;
};

struct VersionVector {
  std::vector<Counter> counters;
};

struct BlockInfo {
  std::string hash;  // 32 bytes (SHA-256) plaintext
  std::int64_t offset = 0;
  std::int32_t size = 0;
};

struct FileInfo {
  std::string name;  // folder-relative, canonical (slash separated)
  int type = 0;      // 0 file, 1 directory, 4 symlink
  std::int64_t size = 0;
  std::int64_t modified_s = 0;
  std::uint64_t modified_by = 0;
  VersionVector version;
  std::int64_t sequence = 0;
  std::vector<BlockInfo> blocks;
  std::string blocks_hash;
  std::int32_t block_size = 0;
  bool deleted = false;
  bool invalid = false;
  bool no_permissions = false;
  std::uint32_t permissions = 0;
  std::int32_t modified_ns = 0;
};

struct Index {
  std::string folder;
  std::vector<FileInfo> files;
  std::int64_t last_sequence = 0;
};

struct IndexUpdate {
  std::string folder;
  std::vector<FileInfo> files;
  std::int64_t last_sequence = 0;
  std::int64_t prev_sequence = 0;
};

struct Request {
  std::int32_t id = 0;
  std::string folder;
  std::string name;
  std::int64_t offset = 0;
  std::int32_t size = 0;
  std::string hash;  // optional, 32 bytes
  bool from_temporary = false;
  std::int32_t block_no = 0;
};

struct Response {
  std::int32_t id = 0;
  std::string data;
  int code = 0;
};

struct CloseMessage {
  std::string reason;
};

// ClusterConfig (field numbers per proto/bep/bep.proto v2.x):
//   ClusterConfig { repeated Folder folders = 1; bool secondary = 2; }
//   Folder        { string id = 1; string label = 2; ... repeated Device
//                   devices = 16; }   // note: 16, fields 4-6 are reserved
//   Device        { bytes id = 1; }   // id is the RAW 32-byte SHA-256 of
//                                     // the device certificate DER
struct ClusterConfigFolder {
  std::string id;
  std::string label;  // optional, cosmetic
  // Raw 32-byte device IDs of every device the folder is shared with.
  // Syncthing requires BOTH endpoints to appear here for every folder in a
  // non-secondary ClusterConfig (model.go: errMissingRemoteInClusterConfig /
  // errMissingLocalInClusterConfig otherwise).
  std::vector<std::string> device_ids;
};

struct ClusterConfig {
  std::vector<ClusterConfigFolder> folders;
  bool secondary = false;
};

// ---- Encoding (we only ever send these) -----------------------------------

void EncodeHeader(ProtoWriter* w, int type, int compression);
void EncodeHello(ProtoWriter* w, const Hello& hello);
void EncodeClusterConfig(ProtoWriter* w, const ClusterConfig& cc);
void EncodeIndex(ProtoWriter* w, const Index& idx);
void EncodeIndexUpdate(ProtoWriter* w, const IndexUpdate& idx);
void EncodeRequest(ProtoWriter* w, const Request& req);
void EncodeResponse(ProtoWriter* w, const Response& resp);
void EncodeClose(ProtoWriter* w, const CloseMessage& msg);

// ---- Decoding (peer messages) ----------------------------------------------

bool DecodeHeader(ProtoReader* r, int* type, int* compression);
bool DecodeHello(ProtoReader* r, Hello* out);
bool DecodeIndex(ProtoReader* r, Index* out);
bool DecodeIndexUpdate(ProtoReader* r, IndexUpdate* out);
bool DecodeRequest(ProtoReader* r, Request* out);
bool DecodeResponse(ProtoReader* r, Response* out);
bool DecodeClose(ProtoReader* r, CloseMessage* out);
// ClusterConfig / DownloadProgress: accepted and skipped without parsing.

// ---- Framing ----------------------------------------------------------------

// Writes one full frame (header + length + payload). Payload must already be
// marshalled; compression is always kCompressionNone from this client.
absl::Status SendMessage(ByteStream& stream, int type,
                         const std::vector<std::uint8_t>& payload,
                         absl::Time deadline);

// Reads one full frame, transparently decompressing LZ4 bodies.
absl::Status ReceiveMessage(ByteStream& stream, int* type, int* compression,
                            std::string* payload, absl::Time deadline);

// Hello exchange: write ours, then read theirs (full duplex; Syncthing does
// the same order, so no deadlock).
absl::Status SendHello(ByteStream& stream, const Hello& hello,
                       absl::Time deadline);
absl::Status ReceiveHello(ByteStream& stream, Hello* out, absl::Time deadline);

// Small helpers shared by the session and the app.
absl::Status ReadExact(ByteStream& stream, std::uint8_t* out,
                       std::size_t count, absl::Time deadline);
void AppendU16(std::vector<std::uint8_t>* out, std::uint16_t v);
void AppendU32(std::vector<std::uint8_t>* out, std::uint32_t v);

}  // namespace bep

#endif  // SYMBIAN_SYNC_CLIENT_PROTO_BEP_H_
