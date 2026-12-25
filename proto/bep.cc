#include "proto/bep.h"

#include <cstring>
#include <algorithm>
#include "absl/time/clock.h"

#include "proto/lz4block.h"

namespace bep {
namespace {

// Bound for a single LZ4-decoded message body (Syncthing allows 500 MB on
// the wire; we cap decompressed allocations far lower for embedded memory).
constexpr std::size_t kMaxDecompressed = 16 * 1024 * 1024;

bool ReadU16BE(const std::uint8_t* p, std::uint16_t* out) {
  *out = static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) |
                                    p[1]);
  return true;
}

}  // namespace

// ---- Encoding ---------------------------------------------------------------

void EncodeHeader(ProtoWriter* w, int type, int compression) {
  w->VarintField(1, static_cast<std::uint64_t>(type));
  w->VarintField(2, static_cast<std::uint64_t>(compression));
}

void EncodeHello(ProtoWriter* w, const Hello& hello) {
  w->BytesField(1, hello.device_name);
  w->BytesField(2, hello.client_name);
  w->BytesField(3, hello.client_version);
  w->VarintField(4, static_cast<std::uint64_t>(hello.num_connections));
  w->VarintField(5, static_cast<std::uint64_t>(hello.timestamp));
}

void EncodeClusterConfig(ProtoWriter* w, const ClusterConfig& cc) {
  for (const ClusterConfigFolder& f : cc.folders) {
    ProtoWriter folder;
    folder.BytesField(1, f.id);
    folder.BytesField(2, f.label);
    for (const std::string& dev_id : f.device_ids) {
      ProtoWriter device;
      device.BytesFieldAlways(1, dev_id);  // Device.id, raw 32 bytes
      const std::vector<std::uint8_t>& dbuf = device.data();
      folder.BytesField(16, std::string_view(
                                reinterpret_cast<const char*>(dbuf.data()),
                                dbuf.size()));
    }
    const std::vector<std::uint8_t>& fbuf = folder.data();
    w->BytesField(1, std::string_view(
                         reinterpret_cast<const char*>(fbuf.data()),
                         fbuf.size()));
  }
  // proto3: false is the default and omitted. A secondary ClusterConfig is
  // ignored entirely by Syncthing (model.go ClusterConfig), so we only ever
  // send the primary form.
  if (cc.secondary) w->VarintField(2, 1);
}

static void EncodeVector(ProtoWriter* w, const VersionVector& v) {
  if (v.counters.empty()) return;
  // FileInfo.version is field 9 (Vector); Vector.counters is field 1
  // (repeated Counter). Both levels must be nested properly.
  ProtoWriter vector;
  for (const Counter& c : v.counters) {
    ProtoWriter counter;
    counter.VarintField(1, c.id);
    counter.VarintField(2, c.value);
    vector.BytesField(1, std::string_view(
                             reinterpret_cast<const char*>(counter.data().data()),
                             counter.data().size()));
  }
  w->BytesField(9, std::string_view(
                       reinterpret_cast<const char*>(vector.data().data()),
                       vector.data().size()));
}

static void EncodeBlocks(ProtoWriter* w, const std::vector<BlockInfo>& blocks) {
  for (const BlockInfo& b : blocks) {
    ProtoWriter block;
    block.VarintField(1, static_cast<std::uint64_t>(b.offset));
    block.VarintField(2, static_cast<std::uint64_t>(b.size));
    block.BytesFieldAlways(3, b.hash);
    w->BytesField(16, std::string_view(
                          reinterpret_cast<const char*>(block.data().data()),
                          block.data().size()));
  }
}

static void EncodeFileInfo(ProtoWriter* w, const FileInfo& f) {
  w->BytesField(1, f.name);
  w->VarintField(2, static_cast<std::uint64_t>(f.type));
  w->VarintField(3, static_cast<std::uint64_t>(f.size));
  w->VarintField(4, f.permissions);
  w->VarintField(5, static_cast<std::uint64_t>(f.modified_s));
  w->VarintField(6, f.deleted ? 1 : 0);
  w->VarintField(7, f.invalid ? 1 : 0);
  w->VarintField(8, f.no_permissions ? 1 : 0);
  EncodeVector(w, f.version);
  w->VarintField(10, static_cast<std::uint64_t>(f.sequence));
  w->VarintField(11, static_cast<std::uint64_t>(f.modified_ns));
  w->VarintField(12, f.modified_by);
  w->VarintField(13, static_cast<std::uint64_t>(f.block_size));
  EncodeBlocks(w, f.blocks);
  w->BytesField(18, f.blocks_hash);
}

void EncodeIndex(ProtoWriter* w, const Index& idx) {
  w->BytesField(1, idx.folder);
  for (const FileInfo& f : idx.files) {
    ProtoWriter file;
    EncodeFileInfo(&file, f);
    w->BytesField(2, std::string_view(
                         reinterpret_cast<const char*>(file.data().data()),
                         file.data().size()));
  }
  w->VarintField(3, static_cast<std::uint64_t>(idx.last_sequence));
}

void EncodeIndexUpdate(ProtoWriter* w, const IndexUpdate& idx) {
  w->BytesField(1, idx.folder);
  for (const FileInfo& f : idx.files) {
    ProtoWriter file;
    EncodeFileInfo(&file, f);
    w->BytesField(2, std::string_view(
                         reinterpret_cast<const char*>(file.data().data()),
                         file.data().size()));
  }
  w->VarintField(3, static_cast<std::uint64_t>(idx.last_sequence));
  w->VarintField(4, static_cast<std::uint64_t>(idx.prev_sequence));
}

void EncodeRequest(ProtoWriter* w, const Request& req) {
  w->VarintField(1, static_cast<std::uint64_t>(req.id));
  w->BytesField(2, req.folder);
  w->BytesField(3, req.name);
  w->VarintField(4, static_cast<std::uint64_t>(req.offset));
  w->VarintField(5, static_cast<std::uint64_t>(req.size));
  w->BytesField(6, req.hash);
  w->VarintField(7, req.from_temporary ? 1 : 0);
  w->VarintField(9, static_cast<std::uint64_t>(req.block_no));
}

void EncodeResponse(ProtoWriter* w, const Response& resp) {
  w->VarintField(1, static_cast<std::uint64_t>(resp.id));
  w->BytesField(2, resp.data);
  w->VarintField(3, static_cast<std::uint64_t>(resp.code));
}

void EncodeClose(ProtoWriter* w, const CloseMessage& msg) {
  w->BytesField(1, msg.reason);
}

// ---- Decoding helpers -------------------------------------------------------

static bool DecodeFileInfo(ProtoReader* r, FileInfo* f) {
  int field = 0;
  int wire = 0;
  while (!r->Done() && r->ReadTag(&field, &wire)) {
    switch (field) {
      case 1:
        if (wire != kWireBytes || !r->ReadBytes(&f->name)) return false;
        break;
      case 2: {
        std::uint64_t v = 0;
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        f->type = static_cast<int>(v);
        break;
      }
      case 3: {
        std::uint64_t v = 0;
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        f->size = static_cast<std::int64_t>(v);
        break;
      }
      case 4: {
        std::uint64_t v = 0;
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        f->permissions = static_cast<std::uint32_t>(v);
        break;
      }
      case 5: {
        std::uint64_t v = 0;
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        f->modified_s = static_cast<std::int64_t>(v);
        break;
      }
      case 6: {
        std::uint64_t v = 0;
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        f->deleted = v != 0;
        break;
      }
      case 7: {
        std::uint64_t v = 0;
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        f->invalid = v != 0;
        break;
      }
      case 8: {
        std::uint64_t v = 0;
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        f->no_permissions = v != 0;
        break;
      }
      case 9: {
        // Vector
        if (wire != kWireBytes) return false;
        std::string sub;
        if (!r->ReadBytes(&sub)) return false;
        ProtoReader vr(sub);
        int vf = 0;
        int vw = 0;
        while (!vr.Done() && vr.ReadTag(&vf, &vw)) {
          if (vf == 1 && vw == kWireBytes) {
            std::string csub;
            if (!vr.ReadBytes(&csub)) return false;
            ProtoReader cr(csub);
            Counter c;
            int cf = 0;
            int cw = 0;
            while (!cr.Done() && cr.ReadTag(&cf, &cw)) {
              std::uint64_t v = 0;
              if (cw != kWireVarint || !cr.ReadVarint(&v)) return false;
              if (cf == 1) c.id = v;
              if (cf == 2) c.value = v;
              // other fields skipped by not reading
            }
            if (!cr.ok()) return false;
            f->version.counters.push_back(c);
          } else if (!vr.SkipField(vw)) {
            return false;
          }
        }
        if (!vr.ok()) return false;
        break;
      }
      case 10: {
        std::uint64_t v = 0;
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        f->sequence = static_cast<std::int64_t>(v);
        break;
      }
      case 11: {
        std::uint64_t v = 0;
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        f->modified_ns = static_cast<std::int32_t>(v);
        break;
      }
      case 12: {
        std::uint64_t v = 0;
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        f->modified_by = v;
        break;
      }
      case 13: {
        std::uint64_t v = 0;
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        f->block_size = static_cast<std::int32_t>(v);
        break;
      }
      case 16: {
        // BlockInfo
        if (wire != kWireBytes) return false;
        std::string sub;
        if (!r->ReadBytes(&sub)) return false;
        ProtoReader br(sub);
        BlockInfo b;
        int bf = 0;
        int bw = 0;
        while (!br.Done() && br.ReadTag(&bf, &bw)) {
          std::uint64_t v = 0;
          if (bw == kWireVarint && br.ReadVarint(&v)) {
            if (bf == 1) b.offset = static_cast<std::int64_t>(v);
            if (bf == 2) b.size = static_cast<std::int32_t>(v);
          } else if (bf == 3 && bw == kWireBytes) {
            if (!br.ReadBytes(&b.hash)) return false;
          } else if (!br.SkipField(bw)) {
            return false;
          }
        }
        if (!br.ok()) return false;
        f->blocks.push_back(b);
        break;
      }
      case 18:
        if (wire != kWireBytes || !r->ReadBytes(&f->blocks_hash)) return false;
        break;
      default:
        if (!r->SkipField(wire)) return false;
        break;
    }
  }
  return r->ok();
}

bool DecodeHeader(ProtoReader* r, int* type, int* compression) {
  *type = kMsgClusterConfig;
  *compression = kCompressionNone;
  int field = 0;
  int wire = 0;
  while (!r->Done() && r->ReadTag(&field, &wire)) {
    std::uint64_t v = 0;
    if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
    if (field == 1) *type = static_cast<int>(v);
    if (field == 2) *compression = static_cast<int>(v);
  }
  return r->ok();
}

bool DecodeHello(ProtoReader* r, Hello* out) {
  int field = 0;
  int wire = 0;
  while (!r->Done() && r->ReadTag(&field, &wire)) {
    std::uint64_t v = 0;
    switch (field) {
      case 1:
        if (wire != kWireBytes || !r->ReadBytes(&out->device_name)) return false;
        break;
      case 2:
        if (wire != kWireBytes || !r->ReadBytes(&out->client_name)) return false;
        break;
      case 3:
        if (wire != kWireBytes || !r->ReadBytes(&out->client_version)) {
          return false;
        }
        break;
      case 4:
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        out->num_connections = static_cast<std::int32_t>(v);
        break;
      case 5:
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        out->timestamp = static_cast<std::int64_t>(v);
        break;
      default:
        if (!r->SkipField(wire)) return false;
        break;
    }
  }
  return r->ok();
}

static bool DecodeFileInfoFromBytes(const std::string& sub, FileInfo* f) {
  ProtoReader r(sub);
  return DecodeFileInfo(&r, f) && r.Done();
}

static bool DecodeIndexBody(ProtoReader* r, std::string* folder,
                            std::vector<FileInfo>* files,
                            std::int64_t* last_sequence,
                            std::int64_t* prev_sequence) {
  int field = 0;
  int wire = 0;
  while (!r->Done() && r->ReadTag(&field, &wire)) {
    std::uint64_t v = 0;
    switch (field) {
      case 1:
        if (wire != kWireBytes || !r->ReadBytes(folder)) return false;
        break;
      case 2: {
        if (wire != kWireBytes) return false;
        std::string sub;
        if (!r->ReadBytes(&sub)) return false;
        FileInfo f;
        if (!DecodeFileInfoFromBytes(sub, &f)) return false;
        files->push_back(std::move(f));
        break;
      }
      case 3:
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        *last_sequence = static_cast<std::int64_t>(v);
        break;
      case 4:
        if (prev_sequence == nullptr) return false;  // not in Index
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        *prev_sequence = static_cast<std::int64_t>(v);
        break;
      default:
        if (!r->SkipField(wire)) return false;
        break;
    }
  }
  return r->ok();
}

bool DecodeIndex(ProtoReader* r, Index* out) {
  return DecodeIndexBody(r, &out->folder, &out->files, &out->last_sequence,
                         nullptr);
}

bool DecodeIndexUpdate(ProtoReader* r, IndexUpdate* out) {
  return DecodeIndexBody(r, &out->folder, &out->files, &out->last_sequence,
                         &out->prev_sequence);
}

bool DecodeRequest(ProtoReader* r, Request* out) {
  int field = 0;
  int wire = 0;
  while (!r->Done() && r->ReadTag(&field, &wire)) {
    std::uint64_t v = 0;
    switch (field) {
      case 1:
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        out->id = static_cast<std::int32_t>(v);
        break;
      case 2:
        if (wire != kWireBytes || !r->ReadBytes(&out->folder)) return false;
        break;
      case 3:
        if (wire != kWireBytes || !r->ReadBytes(&out->name)) return false;
        break;
      case 4:
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        out->offset = static_cast<std::int64_t>(v);
        break;
      case 5:
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        out->size = static_cast<std::int32_t>(v);
        break;
      case 6:
        if (wire != kWireBytes || !r->ReadBytes(&out->hash)) return false;
        break;
      case 7:
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        out->from_temporary = v != 0;
        break;
      case 9:
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        out->block_no = static_cast<std::int32_t>(v);
        break;
      default:
        if (!r->SkipField(wire)) return false;
        break;
    }
  }
  return r->ok();
}

bool DecodeResponse(ProtoReader* r, Response* out) {
  int field = 0;
  int wire = 0;
  while (!r->Done() && r->ReadTag(&field, &wire)) {
    std::uint64_t v = 0;
    switch (field) {
      case 1:
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        out->id = static_cast<std::int32_t>(v);
        break;
      case 2:
        if (wire != kWireBytes || !r->ReadBytes(&out->data)) return false;
        break;
      case 3:
        if (wire != kWireVarint || !r->ReadVarint(&v)) return false;
        out->code = static_cast<int>(v);
        break;
      default:
        if (!r->SkipField(wire)) return false;
        break;
    }
  }
  return r->ok();
}

bool DecodeClose(ProtoReader* r, CloseMessage* out) {
  int field = 0;
  int wire = 0;
  while (!r->Done() && r->ReadTag(&field, &wire)) {
    if (field == 1 && wire == kWireBytes) {
      if (!r->ReadBytes(&out->reason)) return false;
    } else if (!r->SkipField(wire)) {
      return false;
    }
  }
  return r->ok();
}

// ---- Framing ----------------------------------------------------------------

absl::Status ReadExact(ByteStream& stream, std::uint8_t* out,
                       std::size_t count, absl::Time deadline) {
  std::size_t got = 0;
  while (got < count) {
    absl::StatusOr<std::size_t> r = stream.Read(
        std::span<std::uint8_t>(out + got, count - got), deadline);
    if (!r.ok()) {
      if (got && r.status().code()==absl::StatusCode::kDeadlineExceeded)
        return absl::DataLossError("timeout mid-frame");
      return r.status();
    }
    if (*r > count-got) return absl::DataLossError("invalid stream read length");
    if (*r == 0) {
      return absl::Status(absl::StatusCode::kUnavailable,
                          "stream closed by peer");
    }
    got += *r;
  }
  return absl::OkStatus();
}

void AppendU16(std::vector<std::uint8_t>* out, std::uint16_t v) {
  out->push_back(static_cast<std::uint8_t>(v >> 8));
  out->push_back(static_cast<std::uint8_t>(v));
}

void AppendU32(std::vector<std::uint8_t>* out, std::uint32_t v) {
  out->push_back(static_cast<std::uint8_t>(v >> 24));
  out->push_back(static_cast<std::uint8_t>(v >> 16));
  out->push_back(static_cast<std::uint8_t>(v >> 8));
  out->push_back(static_cast<std::uint8_t>(v));
}

absl::Status SendMessage(ByteStream& stream, int type,
                         const std::vector<std::uint8_t>& payload,
                         absl::Time deadline) {
  ProtoWriter header;
  EncodeHeader(&header, type, kCompressionNone);
  if (header.size() > 0xFFFF) {
    return absl::InternalError("header too large");
  }
  if (payload.size()>static_cast<size_t>(kMaxMessageLen)) return absl::ResourceExhaustedError("outbound message too large");
  std::vector<std::uint8_t> frame;
  frame.reserve(6 + header.size() + payload.size());
  AppendU16(&frame, static_cast<std::uint16_t>(header.size()));
  frame.insert(frame.end(), header.data().begin(), header.data().end());
  AppendU32(&frame, static_cast<std::uint32_t>(payload.size()));
  frame.insert(frame.end(), payload.begin(), payload.end());
  return stream.Write(std::span<const std::uint8_t>(frame), deadline);
}

absl::Status ReceiveMessage(ByteStream& stream, int* type, int* compression,
                            std::string* payload, absl::Time deadline) {
  std::uint8_t two[2];
  // A ping or rescan deadline applies only while waiting for the first
  // byte. Once a frame arrives, give it its own bounded transfer window.
  absl::Status s = ReadExact(stream, two, 1, deadline);
  if (!s.ok()) return s;
  deadline = std::max(deadline, absl::Now() + absl::Seconds(60));
  s = ReadExact(stream, two + 1, 1, deadline);
  if (s.code()==absl::StatusCode::kDeadlineExceeded)
    return absl::DataLossError("timeout mid-frame");
  if (!s.ok()) return s;
  std::uint16_t hdr_len = 0;
  ReadU16BE(two, &hdr_len);
  if (hdr_len > 32767) return absl::InvalidArgumentError("invalid BEP header length");

  std::vector<std::uint8_t> hdr_buf(hdr_len);
  if (hdr_len > 0) {
    s = ReadExact(stream, hdr_buf.data(), hdr_len, deadline);
    if (!s.ok()) return s.code()==absl::StatusCode::kDeadlineExceeded ? absl::DataLossError("timeout mid-frame") : s;
  }
  ProtoReader hdr_reader(hdr_buf.data(), hdr_buf.size());
  if (!DecodeHeader(&hdr_reader, type, compression)) {
    return absl::InvalidArgumentError("bad header");
  }

  std::uint8_t four[4];
  s = ReadExact(stream, four, 4, deadline);
  if (!s.ok()) return s.code()==absl::StatusCode::kDeadlineExceeded ? absl::DataLossError("timeout mid-frame") : s;
  std::uint32_t msg_len = (static_cast<std::uint32_t>(four[0]) << 24) |
                          (static_cast<std::uint32_t>(four[1]) << 16) |
                          (static_cast<std::uint32_t>(four[2]) << 8) |
                          static_cast<std::uint32_t>(four[3]);
  if (msg_len > static_cast<std::uint32_t>(kMaxMessageLen)) {
    return absl::InvalidArgumentError("message length exceeds maximum");
  }

  if (*compression == kCompressionNone) {
    payload->resize(msg_len);
    if (!msg_len) return absl::OkStatus();
    s = ReadExact(stream, reinterpret_cast<std::uint8_t*>(payload->data()), msg_len, deadline);
    if (s.code()==absl::StatusCode::kDeadlineExceeded)
      return absl::DataLossError("timeout mid-frame");
    return s;
  }
  std::vector<std::uint8_t> body(msg_len);
  if (msg_len > 0) {
    s = ReadExact(stream, body.data(), msg_len, deadline);
    if (!s.ok()) return s.code()==absl::StatusCode::kDeadlineExceeded ? absl::DataLossError("timeout mid-frame") : s;
  }

  if (*compression == kCompressionLz4) {
    std::string decoded;
    if (!Lz4DecodeSyncthingBody(body.data(), body.size(), kMaxDecompressed,
                                &decoded)) {
      return absl::InvalidArgumentError("LZ4 decode failed");
    }
    payload->swap(decoded);
    return absl::OkStatus();
  }
  return absl::InvalidArgumentError("unknown message compression");
}

absl::Status SendHello(ByteStream& stream, const Hello& hello,
                       absl::Time deadline) {
  ProtoWriter w;
  EncodeHello(&w, hello);
  if (w.size() > kMaxHelloLen) {
    return absl::InternalError("hello too large");
  }
  std::vector<std::uint8_t> buf;
  buf.reserve(6 + w.size());
  AppendU32(&buf, kHelloMagic);
  AppendU16(&buf, static_cast<std::uint16_t>(w.size()));
  buf.insert(buf.end(), w.data().begin(), w.data().end());
  return stream.Write(std::span<const std::uint8_t>(buf), deadline);
}

absl::Status ReceiveHello(ByteStream& stream, Hello* out,
                          absl::Time deadline) {
  std::uint8_t magic_buf[4];
  absl::Status s = ReadExact(stream, magic_buf, 4, deadline);
  if (!s.ok()) return s;
  std::uint32_t magic = (static_cast<std::uint32_t>(magic_buf[0]) << 24) |
                        (static_cast<std::uint32_t>(magic_buf[1]) << 16) |
                        (static_cast<std::uint32_t>(magic_buf[2]) << 8) |
                        static_cast<std::uint32_t>(magic_buf[3]);
  if (magic != kHelloMagic) {
    // Older versions used other magics; treat everything else as unknown.
    static const char kHex[] = "0123456789ABCDEF";
    std::string hex = "0x";
    for (int shift = 28; shift >= 0; shift -= 4) {
      hex.push_back(kHex[(magic >> shift) & 0xF]);
    }
    return absl::InvalidArgumentError("unknown hello magic: " + hex);
  }
  std::uint8_t two[2];
  s = ReadExact(stream, two, 2, deadline);
  if (!s.ok()) return s;
  std::uint16_t size = 0;
  ReadU16BE(two, &size);
  if (size > kMaxHelloLen) {
    return absl::InvalidArgumentError("hello message too big");
  }
  std::string buf(size, '\0');
  if (size > 0) {
    s = ReadExact(stream, reinterpret_cast<std::uint8_t*>(&buf[0]), size,
                  deadline);
    if (!s.ok()) return s;
  }
  ProtoReader r(buf);
  if (!DecodeHello(&r, out)) {
    return absl::InvalidArgumentError("bad hello message");
  }
  return absl::OkStatus();
}

}  // namespace bep

