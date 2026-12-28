#ifndef SYMBIAN_SYNC_PAIR_SETTINGS_H_
#define SYMBIAN_SYNC_PAIR_SETTINGS_H_

#include <cstdint>
#include <string>
#include <string_view>

#include "absl/status/statusor.h"
#include "proto/deviceid.h"

namespace direct {

inline constexpr char kPrivateDir[] = "C:\\private\\e6c777be\\";

inline bool ParseNumber(const std::string& s, unsigned max, unsigned* result) {
  if (s.empty()) return false;
  unsigned n = 0;
  for (char c : s) {
    if (c < '0' || c > '9' || n > (max - static_cast<unsigned>(c-'0'))/10) return false;
    n = n*10 + c-'0';
  }
  *result = n;
  return true;
}
inline bool ParseIp(const std::string& ip, uint32_t* result) {
  uint32_t value=0;
  size_t start=0;
  for (int i=0;i<4;++i) {
    size_t end=ip.find('.', start);
    if ((i==3)!=(end==std::string::npos)) return false;
    unsigned n=0;
    if (!ParseNumber(ip.substr(start,end==std::string::npos?end:end-start),255,&n)) return false;
    value=(value<<8)|n;
    if (i<3) start=end+1;
  }
  if (value==0 || (value>>24)==127 || (value>>24)>=224) return false;
  *result=value;
  return true;
}

struct PairSettings {
  std::string host, port = "22000", folder, peer;

  bool AddressOk() const {
    uint32_t address;
    unsigned n;
    return host.size() <= 15 && ParseIp(host, &address) && (address >> 24) &&
           ParseNumber(port, 65535, &n) && n > 0;
  }
  bool FolderOk() const {
    return !folder.empty() && folder.size() <= 64 &&
      folder.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                               "0123456789-_.") == std::string::npos;
  }
  absl::StatusOr<std::string> Encode(const std::string& local) const {
    if (!AddressOk()) return absl::InvalidArgumentError("Check IP and port");
    if (!FolderOk()) return absl::InvalidArgumentError("Check folder ID");
    if (bep::ParseDeviceId(peer).empty()) return absl::InvalidArgumentError("Invalid Device ID");
    if (local == peer || bep::ParseDeviceId(local).empty())
      return absl::InvalidArgumentError("Use the OTHER device ID");
    return "server=" + host + "\nport=" + port + "\niap=0\nfolder=" +
           folder + "\npeer_id=" + peer + "\n";
  }
};
}  // namespace direct
#endif
