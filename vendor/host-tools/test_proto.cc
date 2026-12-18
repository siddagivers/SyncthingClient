// Unit tests for the BEP protocol primitives, run on the host:
//   - SHA-256 against FIPS 180-4 known vectors
//   - device ID against values verified with the real `syncthing device-id`
//   - protobuf writer/reader round-trips
//   - LZ4 block decoder against hand-built blocks (format verified against
//     pierrec/lz4 block.go)
//   - BEP framing round-trip through an in-memory stream
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "proto/bep.h"
#include "proto/deviceid.h"
#include "proto/discovery.h"
#include "proto/lz4block.h"
#include "proto/protobuf.h"
#include "proto/sha256.h"
#include "proto/stream.h"

using namespace bep;

// Reference values from the Python implementation (verified against the real
// syncthing v2.2.0 `device-id` binary). These are the device IDs of the
// SHA-256 digests of "abc" and "" (i.e. DeviceIdString(digest), no re-hash).
static constexpr const char* KnownDeviceIdForAbc =
    "XJ4BNP4-PAHH6UO-QKBIDPF-3LRCEOI-YAGYNDS-YLXVHFZ-UCD7WD4-QACWWQW";
static constexpr const char* KnownDeviceIdForEmpty =
    "4OYMIQU-Y7QOBJR-GX36TEJ-S35ZEQD-T24QPEM-SNZGTFB-ESWMRW6-CSXBKQD";

static int g_failures = 0;

#define CHECK(cond)                                                          \
  do {                                                                       \
    if (!(cond)) {                                                           \
      std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);            \
      ++g_failures;                                                          \
    }                                                                        \
  } while (0)

#define CHECK_EQ(a, b)                                                       \
  do {                                                                       \
    auto va = (a);                                                           \
    auto vb = (b);                                                           \
    if (!(va == vb)) {                                                       \
      std::printf("FAIL %s:%d: %s != %s\n", __FILE__, __LINE__, #a, #b);     \
      ++g_failures;                                                          \
    }                                                                        \
  } while (0)

// ---- In-memory stream for framing tests ------------------------------------

class MemStream : public ByteStream {
 public:
  absl::StatusOr<std::size_t> Read(std::span<std::uint8_t> out,
                                   absl::Time) override {
    if (in_pos_ >= in_.size()) {
      return absl::Status(absl::StatusCode::kUnavailable, "eof");
    }
    std::size_t n = std::min(out.size(), in_.size() - in_pos_);
    memcpy(out.data(), in_.data() + in_pos_, n);
    in_pos_ += n;
    return n;
  }
  absl::Status Write(std::span<const std::uint8_t> data, absl::Time) override {
    out_.insert(out_.end(), data.begin(), data.end());
    return absl::OkStatus();
  }
  // Splits the written data back into the read side.
  void Flip() {
    in_ = out_;
    out_.clear();
    in_pos_ = 0;
  }
  std::vector<std::uint8_t> in_, out_;
  std::size_t in_pos_ = 0;
};

// ---- Tests -------------------------------------------------------------------

static void TestSha256() {
  std::uint8_t digest[32];
  char hex[65];

  Sha256String("", digest);
  Sha256ToHex(digest, hex);
  CHECK_EQ(std::string(hex),
           std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));

  Sha256String("abc", digest);
  Sha256ToHex(digest, hex);
  CHECK_EQ(std::string(hex),
           std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

  // 1 MiB of 'a' - exercises the multi-block path; verified via independent
  // chunked updates below (streaming must equal one-shot).
  std::string big(1 << 20, 'a');
  Sha256String(big, digest);
  Sha256 ctx;
  std::uint8_t d2[32];
  for (std::size_t i = 0; i < big.size(); i += 777) {
    ctx.Update(reinterpret_cast<const std::uint8_t*>(big.data() + i),
               std::min<std::size_t>(777, big.size() - i));
  }
  ctx.Final(d2);
  CHECK(memcmp(digest, d2, 32) == 0);
  (void)hex;
}

static void TestDeviceId() {
  // Known-answer test: device ID for SHA-256("abc") as computed by the
  // Python reference implementation (deviceid.py), which was verified
  // byte-exact against the real `syncthing device-id` binary.
  std::uint8_t digest[32];
  Sha256String("abc", digest);
  std::string id = DeviceIdString(digest);
  std::printf("device id for sha256('abc'): %s\n", id.c_str());
  // 52 base32 chars + 4 Luhn chars = 56, in 8 groups of 7 with 7 hyphens.
  CHECK_EQ(id.size(), 63u);
  CHECK_EQ(id, std::string(KnownDeviceIdForAbc));
  CHECK_EQ(ParseDeviceId(id), std::string(reinterpret_cast<const char*>(digest), 32));
  CHECK(ParseDeviceId(id.substr(0, 15)).empty());
  CHECK(ParseDeviceId("").empty());
  for (size_t i=0; i<id.size(); ++i) {
    auto bad=id;
    bad[i]=(id[i]=='A'?'B':'A');
    CHECK(ParseDeviceId(bad).empty());
  }
  for (unsigned i=0; i<256; ++i) {
    std::uint8_t bytes[32];
    std::memset(bytes, i, 32);
    CHECK_EQ(ParseDeviceId(DeviceIdString(bytes)), std::string(reinterpret_cast<const char*>(bytes),32));
  }

  Sha256String("", digest);
  CHECK_EQ(DeviceIdString(digest), std::string(KnownDeviceIdForEmpty));
}

static void TestProtobuf() {
  ProtoWriter w;
  w.VarintField(1, 42);
  w.BytesField(2, "hello");
  w.VarintField(3, 0);    // omitted (proto3 default)
  w.VarintField(5, -1);   // int64 -1 -> sign-extended 10-byte varint
  w.BytesField(6, "");    // omitted
  const std::vector<std::uint8_t>& data = w.data();

  ProtoReader r(data.data(), data.size());
  int field = 0, wire = 0;
  std::uint64_t v = 0;
  std::string s;

  CHECK(r.ReadTag(&field, &wire));
  CHECK_EQ(field, 1);
  CHECK_EQ(wire, kWireVarint);
  CHECK(r.ReadVarint(&v));
  CHECK_EQ(v, 42u);

  CHECK(r.ReadTag(&field, &wire));
  CHECK_EQ(field, 2);
  CHECK_EQ(wire, kWireBytes);
  CHECK(r.ReadBytes(&s));
  CHECK_EQ(s, std::string("hello"));

  CHECK(r.ReadTag(&field, &wire));
  CHECK_EQ(field, 5);
  CHECK(r.ReadVarint(&v));
  CHECK_EQ(v, 0xFFFFFFFFFFFFFFFFull);  // -1 sign-extended

  CHECK(r.Done());
  CHECK(r.ok());
}

static void TestLz4() {
  std::string out;

  // Block 1: literals only: "AAAA" -> token 0x40 + "AAAA"
  {
    std::uint8_t block[] = {0x40, 'A', 'A', 'A', 'A'};
    std::string buf(16, '\0');
    std::size_t n = 0;
    CHECK(Lz4DecodeBlock(block, sizeof(block),
                         reinterpret_cast<std::uint8_t*>(&buf[0]), 16, &n));
    CHECK_EQ(n, 4u);
    CHECK_EQ(buf.substr(0, n), std::string("AAAA"));
  }

  // Block 2: literals "ABCDEF" + match offset 6, length 4 (nibble 0 -> 4)
  {
    std::uint8_t block[] = {0x60, 'A', 'B', 'C', 'D', 'E', 'F', 0x06, 0x00};
    std::string buf(32, '\0');
    std::size_t n = 0;
    CHECK(Lz4DecodeBlock(block, sizeof(block),
                         reinterpret_cast<std::uint8_t*>(&buf[0]), 32, &n));
    CHECK_EQ(n, 10u);
    CHECK_EQ(buf.substr(0, n), std::string("ABCDEFABCD"));
  }

  // Block 3: RLE run with overlapping match: "XYZ" + offset 1, length 18
  // (nibble 14 -> 18)
  {
    std::uint8_t block[] = {0x30 | 14, 'X', 'Y', 'Z', 0x01, 0x00};
    std::string buf(64, '\0');
    std::size_t n = 0;
    CHECK(Lz4DecodeBlock(block, sizeof(block),
                         reinterpret_cast<std::uint8_t*>(&buf[0]), 64, &n));
    CHECK_EQ(n, 21u);
    CHECK_EQ(buf.substr(0, n), std::string("XYZ") + std::string(18, 'Z'));
  }

  // Block 4: one sequence with both escapes: literal length 20 (nibble 15 +
  // escape 0x05) and match length 21 (nibble 15 + escape 0x02 -> 15+2+4),
  // offset 1 (RLE of the last literal 't').
  {
    std::vector<std::uint8_t> block = {0xFF, 0x05};
    for (int i = 0; i < 20; ++i) block.push_back(static_cast<std::uint8_t>('a' + i));
    block.insert(block.end(), {0x01, 0x00, 0x02});
    std::string buf(128, '\0');
    std::size_t n = 0;
    CHECK(Lz4DecodeBlock(block.data(), block.size(),
                         reinterpret_cast<std::uint8_t*>(&buf[0]), 128, &n));
    std::string expected;
    for (int i = 0; i < 20; ++i) expected.push_back(static_cast<char>('a' + i));
    expected += std::string(21, 't');  // last literal 't' repeated 21x
    CHECK_EQ(n, expected.size());
    CHECK_EQ(buf.substr(0, n), expected);
  }

  // Block 5: multi-byte escape (literal length 300: nibble 15, escapes 0xFF
  // + 0x8C -> 15 + 255 + 140 = 410? careful: sum of escape bytes = litLen-15.
  // 300-15 = 285 = 0xFF + 0x2A -> escapes FF 2A.
  {
    std::vector<std::uint8_t> block = {0xF0, 0xFF, 0x1E};  // 15+255+30 = 300
    for (int i = 0; i < 300; ++i) {
      block.push_back(static_cast<std::uint8_t>(i & 0xFF));
    }
    std::string buf(512, '\0');
    std::size_t n = 0;
    CHECK(Lz4DecodeBlock(block.data(), block.size(),
                         reinterpret_cast<std::uint8_t*>(&buf[0]), 512, &n));
    CHECK_EQ(n, 300u);
    for (std::size_t i = 0; i < 300; ++i) {
      CHECK_EQ(static_cast<int>(static_cast<std::uint8_t>(buf[i])), i & 0xFF);
    }
  }

  // Syncthing body wrapper: [4B BE size][block]
  {
    std::string body;
    std::uint8_t raw[] = {0x40, 'A', 'A', 'A', 'A'};
    std::vector<std::uint8_t> wrapped = {0x00, 0x00, 0x00, 0x04};
    wrapped.insert(wrapped.end(), raw, raw + sizeof(raw));
    CHECK(Lz4DecodeSyncthingBody(wrapped.data(), wrapped.size(), 1 << 20,
                                 &out));
    CHECK_EQ(out, std::string("AAAA"));
  }

  // Corrupt inputs must fail, not crash.
  {
    std::uint8_t bad1[] = {0x60, 'A'};  // match without offset bytes
    std::string buf(16, '\0');
    std::size_t n = 0;
    CHECK(!Lz4DecodeBlock(bad1, sizeof(bad1),
                          reinterpret_cast<std::uint8_t*>(&buf[0]), 16, &n));
    std::uint8_t bad2[] = {0x10, 'A', 0x09, 0x00};  // offset > output
    CHECK(!Lz4DecodeBlock(bad2, sizeof(bad2),
                          reinterpret_cast<std::uint8_t*>(&buf[0]), 16, &n));
    std::uint8_t bad3[] = {0x20, 'A', 'B', 'C', 'D'};  // 2 literals promised...
    // 0x20 -> litLen 2, then only 3 bytes remain but 2 are literals -> ok,
    // then si==src_size -> done. This one actually succeeds; use a truly
    // truncated escape instead:
    std::uint8_t bad4[] = {0xF0};  // escape promised, no bytes follow
    CHECK(!Lz4DecodeBlock(bad4, sizeof(bad4),
                          reinterpret_cast<std::uint8_t*>(&buf[0]), 16, &n));
    (void)bad3;
  }
}

static void TestFraming() {
  MemStream stream;

  // Hello round-trip.
  Hello h;
  h.device_name = "TestPhone";
  h.client_name = "syncthing";
  h.client_version = "2.2.0";
  h.num_connections = 3;
  h.timestamp = 1700000000123456789LL;
  absl::Status s = SendHello(stream, h, absl::InfiniteFuture());
  CHECK(s.ok());
  stream.Flip();
  Hello h2;
  s = ReceiveHello(stream, &h2, absl::InfiniteFuture());
  CHECK(s.ok());
  CHECK_EQ(h2.device_name, std::string("TestPhone"));
  CHECK_EQ(h2.client_name, std::string("syncthing"));
  CHECK_EQ(h2.client_version, std::string("2.2.0"));
  CHECK_EQ(h2.num_connections, 3);
  CHECK_EQ(h2.timestamp, 1700000000123456789LL);

  // Message round-trip: Index with one file and two blocks.
  Index idx;
  idx.folder = "testfolder";
  FileInfo f;
  f.name = "dir/file.txt";
  f.size = 3000000;
  f.modified_s = 1700000000;
  f.block_size = 1048576;
  f.sequence = 1;
  Counter c;
  c.id = 0x0102030405060708ull;
  c.value = 1700000000;
  f.version.counters.push_back(c);
  BlockInfo b1;
  b1.hash = std::string(32, '\x11');
  b1.offset = 0;
  b1.size = 1048576;
  BlockInfo b2;
  b2.hash = std::string(32, '\x22');
  b2.offset = 1048576;
  b2.size = 1048576;
  BlockInfo b3;
  b3.hash = std::string(32, '\x33');
  b3.offset = 2097152;
  b3.size = 902848;
  f.blocks = {b1, b2, b3};
  idx.files.push_back(f);
  idx.last_sequence = 1;

  ProtoWriter w;
  EncodeIndex(&w, idx);
  s = SendMessage(stream, kMsgIndex, w.data(), absl::InfiniteFuture());
  CHECK(s.ok());
  stream.Flip();

  int type = 0, compression = 0;
  std::string payload;
  s = ReceiveMessage(stream, &type, &compression, &payload,
                     absl::InfiniteFuture());
  CHECK(s.ok());
  CHECK_EQ(type, kMsgIndex);
  CHECK_EQ(compression, kCompressionNone);
  ProtoReader r(payload);
  Index decoded;
  CHECK(DecodeIndex(&r, &decoded));
  CHECK_EQ(decoded.folder, std::string("testfolder"));
  CHECK_EQ(decoded.files.size(), 1u);
  CHECK_EQ(decoded.files[0].name, std::string("dir/file.txt"));
  CHECK_EQ(decoded.files[0].size, 3000000);
  CHECK_EQ(decoded.files[0].blocks.size(), 3u);
  CHECK_EQ(decoded.files[0].blocks[2].size, 902848);
  CHECK_EQ(decoded.files[0].version.counters.size(), 1u);
  CHECK_EQ(decoded.files[0].version.counters[0].id, 0x0102030405060708ull);
  CHECK(decoded.files[0].blocks[0].hash == std::string(32, '\x11'));
  CHECK_EQ(decoded.last_sequence, 1);

  // Request round-trip.
  Request req;
  req.id = 7;
  req.folder = "testfolder";
  req.name = "dir/file.txt";
  req.offset = 1048576;
  req.size = 1048576;
  req.hash = std::string(32, '\x22');
  ProtoWriter rw;
  EncodeRequest(&rw, req);
  s = SendMessage(stream, kMsgRequest, rw.data(), absl::InfiniteFuture());
  CHECK(s.ok());
  stream.Flip();
  s = ReceiveMessage(stream, &type, &compression, &payload,
                     absl::InfiniteFuture());
  CHECK(s.ok());
  ProtoReader rr(payload);
  Request dreq;
  CHECK(DecodeRequest(&rr, &dreq));
  CHECK_EQ(dreq.id, 7);
  CHECK_EQ(dreq.name, std::string("dir/file.txt"));
  CHECK_EQ(dreq.offset, 1048576);
  CHECK_EQ(dreq.size, 1048576);
  CHECK_EQ(dreq.hash, std::string(32, '\x22'));

  // Response with data round-trip.
  Response resp;
  resp.id = 7;
  resp.data = std::string(5000, '\xAB');
  resp.code = kErrorNoError;
  ProtoWriter pw;
  EncodeResponse(&pw, resp);
  s = SendMessage(stream, kMsgResponse, pw.data(), absl::InfiniteFuture());
  CHECK(s.ok());
  stream.Flip();
  s = ReceiveMessage(stream, &type, &compression, &payload,
                     absl::InfiniteFuture());
  CHECK(s.ok());
  ProtoReader pr(payload);
  Response dresp;
  CHECK(DecodeResponse(&pr, &dresp));
  CHECK_EQ(dresp.id, 7);
  CHECK_EQ(dresp.data.size(), 5000u);
  CHECK_EQ(dresp.code, 0);

  // LZ4-compressed message: wrap an encoded payload as Syncthing would.
  {
    MemStream cs;
    // Build the raw Index payload again.
    ProtoWriter cw;
    EncodeIndex(&cw, idx);
    // Compress: we have no encoder; instead verify ReceiveMessage handles a
    // hand-built LZ4 body: literals-only block of the payload, prefixed with
    // its size. Payload > 15 literals -> literal escape path gets exercised.
    std::vector<std::uint8_t> body;
    std::uint32_t n = static_cast<std::uint32_t>(cw.size());
    body.push_back(n >> 24);
    body.push_back(n >> 16);
    body.push_back(n >> 8);
    body.push_back(n);
    body.push_back(0xF0);  // literal escape
    std::uint32_t rest = n - 15;
    while (rest >= 0xFF) {
      body.push_back(0xFF);
      rest -= 0xFF;
    }
    body.push_back(static_cast<std::uint8_t>(rest));
    body.insert(body.end(), cw.data().begin(), cw.data().end());

    // Frame it manually with compression=LZ4.
    ProtoWriter hw;
    hw.VarintField(1, kMsgIndex);
    hw.VarintField(2, kCompressionLz4);
    std::vector<std::uint8_t> frame;
    AppendU16(&frame, static_cast<std::uint16_t>(hw.size()));
    frame.insert(frame.end(), hw.data().begin(), hw.data().end());
    AppendU32(&frame, static_cast<std::uint32_t>(body.size()));
    frame.insert(frame.end(), body.begin(), body.end());
    absl::Status ws = cs.Write(std::span<const std::uint8_t>(frame),
                               absl::InfiniteFuture());
    CHECK(ws.ok());
    cs.Flip();
    int t2 = 0, c2 = 0;
    std::string p2;
    absl::Status rs = ReceiveMessage(cs, &t2, &c2, &p2, absl::InfiniteFuture());
    CHECK(rs.ok());
    CHECK_EQ(t2, kMsgIndex);
    CHECK_EQ(c2, kCompressionLz4);
    ProtoReader r2(p2);
    Index i2;
    CHECK(DecodeIndex(&r2, &i2));
    CHECK_EQ(i2.files.size(), 1u);
    CHECK_EQ(i2.files[0].blocks.size(), 3u);
  }
}

// ---- Local discovery announcement ------------------------------------------

static void TestDiscovery() {
  // Golden packet: magic + Announce{id=<32 bytes 0x01..0x20>,
  // addresses=["tcp://192.168.1.42:22000"], instance_id=0x0102030405060708}.
  // Byte layout hand-derived from discoproto/local.proto and the writer
  // rules in protobuf.h; cross-checked end-to-end against the real
  // Syncthing receiver in the integration test.
  std::uint8_t id[32];
  for (int i = 0; i < 32; ++i) id[i] = static_cast<std::uint8_t>(i + 1);
  std::vector<std::uint8_t> pkt = BuildDiscoveryAnnounce(
      id, {"tcp://192.168.1.42:22000"},
      static_cast<std::int64_t>(0x0102030405060708LL));

  // Magic 0x2EA7D90B big-endian.
  CHECK(pkt.size() > 4);
  CHECK_EQ(static_cast<int>(pkt[0]), 0x2E);
  CHECK_EQ(static_cast<int>(pkt[1]), 0xA7);
  CHECK_EQ(static_cast<int>(pkt[2]), 0xD9);
  CHECK_EQ(static_cast<int>(pkt[3]), 0x0B);

  // Keep the body string alive: ProtoReader stores pointers into it.
  const std::string body(reinterpret_cast<const char*>(pkt.data()) + 4,
                         pkt.size() - 4);
  ProtoReader r(body);
  CHECK(r.ok());
  // Field 1 (id): tag 0x0A, len 32, payload.
  int field = 0, wire = 0;
  CHECK(r.ReadTag(&field, &wire));
  CHECK_EQ(field, 1);
  CHECK_EQ(wire, kWireBytes);
  std::string val;
  CHECK(r.ReadBytes(&val));
  CHECK_EQ(val.size(), 32u);
  CHECK_EQ(static_cast<int>(static_cast<unsigned char>(val[0])), 1);
  CHECK_EQ(static_cast<int>(static_cast<unsigned char>(val[31])), 32);
  // Field 2 (addresses): tag 0x12.
  CHECK(r.ReadTag(&field, &wire));
  CHECK_EQ(field, 2);
  CHECK_EQ(wire, kWireBytes);
  CHECK(r.ReadBytes(&val));
  CHECK_EQ(val, std::string("tcp://192.168.1.42:22000"));
  // Field 3 (instance_id): tag 0x18, varint.
  CHECK(r.ReadTag(&field, &wire));
  CHECK_EQ(field, 3);
  CHECK_EQ(wire, kWireVarint);
  std::uint64_t instance = 0;
  CHECK(r.ReadVarint(&instance));
  CHECK_EQ(instance, 0x0102030405060708ULL);
  CHECK(r.Done());

  // Zero instance ID is omitted (proto3 default), matching Go's proto.Marshal.
  std::vector<std::uint8_t> pkt0 =
      BuildDiscoveryAnnounce(id, {"tcp://10.0.0.5:22000"}, 0);
  const std::string body0(reinterpret_cast<const char*>(pkt0.data()) + 4,
                          pkt0.size() - 4);
  ProtoReader r0(body0);
  bool saw_instance = false;
  while (!r0.Done()) {
    int f = 0, w = 0;
    if (!r0.ReadTag(&f, &w)) break;
    if (f == 3) saw_instance = true;
    if (!r0.SkipField(w)) break;
  }
  CHECK(!saw_instance);

  // Multiple addresses appear as repeated field-2 entries, in order.
  std::vector<std::uint8_t> pkt2 = BuildDiscoveryAnnounce(
      id, {"tcp://10.0.0.5:22000", "tcp://10.0.0.6:22000"}, 7);
  const std::string body2(reinterpret_cast<const char*>(pkt2.data()) + 4,
                          pkt2.size() - 4);
  ProtoReader r2(body2);
  int addr_count = 0;
  std::string last;
  while (!r2.Done()) {
    int f = 0, w = 0;
    if (!r2.ReadTag(&f, &w)) break;
    std::string v;
    if (f == 2 && w == kWireBytes && r2.ReadBytes(&v)) {
      ++addr_count;
      last = v;
    } else if (!r2.SkipField(w)) {
      break;
    }
  }
  CHECK_EQ(addr_count, 2);
  CHECK_EQ(last, std::string("tcp://10.0.0.6:22000"));
}

int main() {
  TestSha256();
  TestDeviceId();
  TestProtobuf();
  TestLz4();
  TestFraming();
  TestDiscovery();
  if (g_failures == 0) {
    std::printf("ALL TESTS PASSED\n");
    return 0;
  }
  std::printf("%d FAILURES\n", g_failures);
  return 1;
}
