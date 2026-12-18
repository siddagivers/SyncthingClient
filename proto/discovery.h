// Syncthing local discovery announcement builder (platform-independent).
//
// Wire format (matches Syncthing lib/discover/local.go, discovery v4):
//
//   [4 bytes]  magic 0x2EA7D90B, big-endian
//   [protobuf] discoproto.Announce:
//                bytes            id          = 1   (32 raw device-ID bytes)
//                repeated string  addresses   = 2   (e.g. "tcp://1.2.3.4:22000")
//                int64            instance_id = 3   (random int63, stable per run)
//
// Sent as a UDP broadcast to port 21025 every 30 s. Receivers (desktop
// Syncthing) parse the magic, unmarshal the Announce and register the
// device with the announced addresses; an empty/omitted host in an address
// is replaced by the packet's source address.
#ifndef SYMBIAN_SYNC_CLIENT_PROTO_DISCOVERY_H_
#define SYMBIAN_SYNC_CLIENT_PROTO_DISCOVERY_H_

#include <cstdint>
#include <string>
#include <vector>

namespace bep {

// Local discovery wire magic (uint32, big-endian on the wire). Same constant
// Syncthing uses in lib/discover/local.go (Magic).
constexpr std::uint32_t kDiscoveryMagic = 0x2EA7D90B;

// UDP ports Syncthing's local discovery listens on for broadcasts.
// Syncthing v2.x defaults to 21027 (lib/config/optionsconfiguration.go,
// LocalAnnPort); v1.x and earlier used 21025. Announce on both so any
// desktop version discovers the phone; the wire format is identical.
constexpr std::uint16_t kDiscoveryPorts[] = {21027, 21025};

// Builds one complete local discovery packet (magic + marshalled Announce).
// `device_id` is the 32 raw device-ID bytes (SHA-256 of the device cert DER).
// `addresses` are dialable URIs, typically a single "tcp://<ip>:<port>".
// `instance_id` must be a random non-negative int63, stable for the lifetime
// of the process: receivers treat a changed instance ID as "device restarted"
// and refresh their cache entry.
std::vector<std::uint8_t> BuildDiscoveryAnnounce(
    const std::uint8_t device_id[32],
    const std::vector<std::string>& addresses, std::int64_t instance_id);

}  // namespace bep

#endif  // SYMBIAN_SYNC_CLIENT_PROTO_DISCOVERY_H_