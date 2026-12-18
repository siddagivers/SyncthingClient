// Minimal proto3 wire-format codec for the Syncthing BEP protocol.
//
// Implements just enough of the protobuf binary format (https://protobuf.dev
// /programming-guides/encoding.html) for the messages in bep/1.0:
//   - varint fields (int32/int64/uint32/uint64/bool/enums), wire type 0
//   - length-delimited fields (string/bytes/embedded messages), wire type 2
//   - fixed32/fixed64, wire types 5/1 (not used by bep, kept for skipping)
//
// proto3 semantics: scalar fields equal to their default (0 / empty) are not
// serialized; readers treat a missing field as the default. Unknown fields
// are skipped, never fatal.
#ifndef SYMBIAN_SYNC_CLIENT_PROTO_PROTOBUF_H_
#define SYMBIAN_SYNC_CLIENT_PROTO_PROTOBUF_H_

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace bep {

// ---- Writer ---------------------------------------------------------------

class ProtoWriter {
 public:
  // Varint-encoded fields (wire type 0). Values are taken as uint64; pass
  // negative int64s already sign-extended (the cast does that).
  void VarintField(int field, std::uint64_t value) {
    if (value == 0) return;  // proto3 default: omit
    PutTag(field, 0);
    PutVarint(value);
  }
  // Always emit, even when zero (used where an explicit zero matters).
  void VarintFieldAlways(int field, std::uint64_t value) {
    PutTag(field, 0);
    PutVarint(value);
  }

  // Length-delimited fields (wire type 2). Empty values are omitted, matching
  // proto3 canonical encoding.
  void BytesField(int field, std::string_view value) {
    if (value.empty()) return;
    PutTag(field, 2);
    PutVarint(value.size());
    buf_.insert(buf_.end(), value.begin(), value.end());
  }
  void BytesFieldAlways(int field, std::string_view value) {
    PutTag(field, 2);
    PutVarint(value.size());
    buf_.insert(buf_.end(), value.begin(), value.end());
  }

  void Fixed32Field(int field, std::uint32_t value) {
    PutTag(field, 5);
    for (int i = 0; i < 4; ++i) {
      buf_.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
    }
  }
  void Fixed64Field(int field, std::uint64_t value) {
    PutTag(field, 1);
    for (int i = 0; i < 8; ++i) {
      buf_.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
    }
  }

  const std::vector<std::uint8_t>& data() const { return buf_; }
  std::size_t size() const { return buf_.size(); }
  void Clear() { buf_.clear(); }

 private:
  void PutTag(int field, int wire_type) {
    PutVarint((static_cast<std::uint64_t>(field) << 3) |
              static_cast<std::uint64_t>(wire_type));
  }
  static void PutVarintInto(std::vector<std::uint8_t>& out,
                            std::uint64_t value) {
    while (value >= 0x80) {
      out.push_back(static_cast<std::uint8_t>(value) | 0x80);
      value >>= 7;
    }
    out.push_back(static_cast<std::uint8_t>(value));
  }
  void PutVarint(std::uint64_t value) { PutVarintInto(buf_, value); }

  std::vector<std::uint8_t> buf_;
};

// ---- Reader ---------------------------------------------------------------

enum WireType {
  kWireVarint = 0,
  kWireFixed64 = 1,
  kWireBytes = 2,
  kWireFixed32 = 5,
};

class ProtoReader {
 public:
  ProtoReader(const std::string& data)
      : p_(reinterpret_cast<const std::uint8_t*>(data.data())),
        end_(p_ + data.size()),
        ok_(true) {}
  ProtoReader(const std::uint8_t* data, std::size_t size)
      : p_(data), end_(data + size), ok_(true) {}

  bool ok() const { return ok_; }
  bool Done() const { return !ok_ || p_ >= end_; }
  std::size_t remaining() const {
    return ok_ ? static_cast<std::size_t>(end_ - p_) : 0;
  }

  // Reads the next tag. Returns false at clean end of input or on error.
  bool ReadTag(int* field, int* wire_type) {
    std::uint64_t tag = 0;
    if (!ReadVarint(&tag)) return false;
    if ((tag >> 3)==0 || (tag >> 3)>0x1fffffff) { ok_=false; return false; }
    *field = static_cast<int>(tag >> 3);
    *wire_type = static_cast<int>(tag & 7);
    return *field > 0;
  }

  bool ReadVarint(std::uint64_t* out) {
    std::uint64_t result = 0;
    int shift = 0;
    for (;;) {
      if (p_ >= end_ || shift > 63) {
        ok_ = false;
        return false;
      }
      std::uint8_t byte = *p_++;
      if (shift==63 && byte>1) { ok_=false; return false; }
      result |= static_cast<std::uint64_t>(byte & 0x7F) << shift;
      if ((byte & 0x80) == 0) break;
      shift += 7;
    }
    *out = result;
    return true;
  }

  // Reads a length-delimited field into `out` (copy) or a view (zero-copy).
  bool ReadBytes(std::string* out) {
    std::uint64_t len = 0;
    if (!ReadVarint(&len) || len > static_cast<std::uint64_t>(end_ - p_)) {
      ok_ = false;
      return false;
    }
    out->assign(reinterpret_cast<const char*>(p_),
                static_cast<std::size_t>(len));
    p_ += static_cast<std::size_t>(len);
    return true;
  }
  bool ReadBytesView(std::string_view* out) {
    std::uint64_t len = 0;
    if (!ReadVarint(&len) || len > static_cast<std::uint64_t>(end_ - p_)) {
      ok_ = false;
      return false;
    }
    *out = std::string_view(reinterpret_cast<const char*>(p_),
                            static_cast<std::size_t>(len));
    p_ += static_cast<std::size_t>(len);
    return true;
  }

  bool SkipField(int wire_type) {
    switch (wire_type) {
      case kWireVarint: {
        std::uint64_t dummy = 0;
        return ReadVarint(&dummy);
      }
      case kWireFixed64:
        if (end_ - p_ < 8) {
          ok_ = false;
          return false;
        }
        p_ += 8;
        return true;
      case kWireBytes: {
        std::string dummy;
        return ReadBytes(&dummy);
      }
      case kWireFixed32:
        if (end_ - p_ < 4) {
          ok_ = false;
          return false;
        }
        p_ += 4;
        return true;
      default:
        // Groups (3/4) are deprecated and never emitted by bep.
        ok_ = false;
        return false;
    }
  }

 private:
  const std::uint8_t* p_;
  const std::uint8_t* end_;
  bool ok_;
};

}  // namespace bep

#endif  // SYMBIAN_SYNC_CLIENT_PROTO_PROTOBUF_H_

