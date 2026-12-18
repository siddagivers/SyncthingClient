// Host-side local discovery beacon for testing: sends the exact packet the
// Symbian app sends (proto/discovery.cc) to a chosen destination, so the
// wire format can be verified against the real Syncthing receiver
// (lib/discover/local.go listens on UDP 21025).
//
// Usage: disco_beacon <phone.der> <address-uri> [dest-ip] [interval-sec] [count]
//   phone.der      DER certificate whose SHA-256 is the announced device ID
//   address-uri    e.g. tcp://192.168.1.42:22000  (or tcp://:22000 to let the
//                  receiver substitute the packet source address)
//   dest-ip        default 255.255.255.255 (use 127.0.0.1 for loopback tests)
//   interval-sec   default 0 = send once and exit
//   count          default 1
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "proto/deviceid.h"
#include "proto/discovery.h"
#include "proto/sha256.h"

int main(int argc, char** argv) {
  if (argc < 3) {
    std::fprintf(stderr,
                 "usage: %s <phone.der> <address-uri> [dest-ip] "
                 "[interval-sec] [count]\n",
                 argv[0]);
    return 2;
  }
  std::ifstream f(argv[1], std::ios::binary);
  if (!f) {
    std::fprintf(stderr, "cannot open %s\n", argv[1]);
    return 2;
  }
  std::vector<unsigned char> der((std::istreambuf_iterator<char>(f)),
                                 std::istreambuf_iterator<char>());
  unsigned char digest[32];
  bep::Sha256Bytes(der.data(), der.size(), digest);

  const std::string address = argv[2];
  const std::string dest = argc > 3 ? argv[3] : "255.255.255.255";
  const int interval = argc > 4 ? std::atoi(argv[4]) : 0;
  const int count = argc > 5 ? std::atoi(argv[5]) : 1;

  int fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (fd < 0) {
    std::perror("socket");
    return 1;
  }
  int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));

  sockaddr_in dst {};
  dst.sin_family = AF_INET;
  if (::inet_pton(AF_INET, dest.c_str(), &dst.sin_addr) != 1) {
    std::fprintf(stderr, "bad dest %s\n", dest.c_str());
    return 2;
  }

  // Instance ID: random per run, like Syncthing's rand.Int63().
  std::srand(static_cast<unsigned>(std::time(nullptr)) ^
             static_cast<unsigned>(getpid()));
  const long long instance =
      (static_cast<long long>(std::rand()) << 47) ^
      (static_cast<long long>(std::rand()) << 31) ^
      (static_cast<long long>(std::rand()) << 15) ^
      static_cast<long long>(std::rand());
  const long long instance_id = instance & ((1LL << 62) - 1);

  const std::vector<unsigned char> packet =
      bep::BuildDiscoveryAnnounce(digest, {address}, instance_id);
  std::printf("announcing device %s as %s -> %s (ports %u/%u, %zu bytes, instance %lld)\n",
              bep::DeviceIdString(digest).c_str(), address.c_str(),
              dest.c_str(), bep::kDiscoveryPorts[0], bep::kDiscoveryPorts[1],
              packet.size(), instance_id);

  for (int i = 0; i < count; ++i) {
    for (std::uint16_t port : bep::kDiscoveryPorts) {
      dst.sin_port = htons(port);
      const ssize_t sent = ::sendto(fd, packet.data(), packet.size(), 0,
                                    reinterpret_cast<sockaddr*>(&dst),
                                    sizeof(dst));
      if (sent < 0) {
        std::perror("sendto");
        return 1;
      }
      std::printf("sent %zd bytes to port %u\n", sent, port);
    }
    if (interval > 0 && i + 1 < count) ::sleep(static_cast<unsigned>(interval));
  }
  ::close(fd);
  return 0;
}