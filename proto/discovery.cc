// Syncthing local discovery announcement builder — see discovery.h.
#include "proto/discovery.h"

#include "proto/protobuf.h"

namespace bep {

std::vector<std::uint8_t> BuildDiscoveryAnnounce(
    const std::uint8_t device_id[32],
    const std::vector<std::string>& addresses, std::int64_t instance_id) {
  ProtoWriter announce;
  // Field 1: raw 32-byte device ID (always present, even if somehow zeroed).
  announce.BytesFieldAlways(
      1, std::string_view(reinterpret_cast<const char*>(device_id), 32));
  // Field 2: repeated dialable addresses. proto3 emits every entry of a
  // repeated field, including empty ones; we never pass empty addresses.
  for (const std::string& address : addresses) {
    announce.BytesFieldAlways(2, address);
  }
  // Field 3: random instance ID (proto3 omits zero, matching VarintField).
  announce.VarintField(3, static_cast<std::uint64_t>(instance_id));

  std::vector<std::uint8_t> packet;
  packet.reserve(4 + announce.size());
  // Magic, big-endian (binary.BigEndian.PutUint32 in local.go).
  packet.push_back(static_cast<std::uint8_t>(kDiscoveryMagic >> 24));
  packet.push_back(static_cast<std::uint8_t>(kDiscoveryMagic >> 16));
  packet.push_back(static_cast<std::uint8_t>(kDiscoveryMagic >> 8));
  packet.push_back(static_cast<std::uint8_t>(kDiscoveryMagic));
  packet.insert(packet.end(), announce.data().begin(), announce.data().end());
  return packet;
}

}  // namespace bep