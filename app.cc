// Native Syncthing BEP client for Symbian Anna/Belle ARMv6. Direct mode uses
// the explicit WLAN/TCP/TLS client and unique certificate configuration.
// Legacy inbound test code is retained for reference but is not started when
// configuration is missing/invalid. See README for the setup steps.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <absl/base/nullability.h>
#include <absl/status/status.h>
#include <absl/time/time.h>
#include <symbian/api/connectivity/tcp_client.h>
#include <symbian/api/connectivity/tcp_listener.h>
#include <symbian/api/connectivity/tls_stream.h>
#include <symbian/api/storage/storage.h>
#include <symbian/concurrency/event_executor.h>
#include <symbian/concurrency/worker_executor.h>
#include <symbian/native_status.h>
#include <w32std.h>

// Native E32 sockets for the local discovery UDP beacon. Open C's Symbian
// build defines SO_BROADCAST as -1 ("not supported"), so its libc.dll sendto()
// path can reject broadcasts even with NetworkServices. The SDK's own
// BroadcastProbe uses this native esock path instead.
#include <e32base.h>
#include <es_sock.h>
#include <in_sock.h>
#include <f32file.h>

// Open C remains useful for portable local-address detection.
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "embedded/identity.h"
#include "direct_client.h"
#include "proto/deviceid.h"
#include "proto/discovery.h"
#include "proto/session.h"
#include "proto/sha256.h"

namespace connectivity = symbian::api::connectivity;

namespace {

// ---- Configuration ----------------------------------------------------------

constexpr std::uint16_t kListenPort = 22000;
// Folder served to Syncthing. Must match the folder ID configured there.
constexpr const char* kFolderId = "symbiantest";
// Served directory on the phone (File Server path, UTF-16).
const std::u16string kShareRoot = u"C:\\SyncthingShare\\";

constexpr int kMaxStatusLines = 160;

// Listener state shared between the listener fiber and the UI thread:
// 0 = not started yet, 1 = listening, 2 = bind failed. The UI status line
// reflects this so a failed bind is never hidden behind "Active".
std::atomic<int> g_listener_state{0};

// Latest local IP seen by the discovery beacon. Shown in the UI header so a
// screenshot alone reveals whether the phone still has a Wi-Fi address.
std::mutex g_ip_mu;
std::string g_current_ip;
std::string CurrentIpSnapshot() {
  std::lock_guard<std::mutex> lock(g_ip_mu);
  return g_current_ip;
}

// ---- Thread-safe status queue (worker -> UI) ----------------------------------

class StatusQueue {
 public:
  void Push(std::string line) {
    std::lock_guard<std::mutex> lock(mu_);
    if (lines_.size() >= static_cast<std::size_t>(kMaxStatusLines)) {
      lines_.pop_front();
      ++dropped_;
    }
    lines_.push_back(std::move(line));
  }

  // UI thread: takes all pending lines.
  std::vector<std::string> Drain() {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::string> out;
    out.reserve(lines_.size());
    for (auto& line : lines_) out.push_back(std::move(line));
    lines_.clear();
    if (dropped_ != 0) {
      out.insert(out.begin(),
                 "(... " + std::to_string(dropped_) + " earlier lines dropped)");
      dropped_ = 0;
    }
    return out;
  }

 private:
  std::mutex mu_;
  std::deque<std::string> lines_;
  int dropped_ = 0;
};

// ---- Status sink adapter (session -> queue) ------------------------------------

class QueueSink : public bep::StatusSink {
 public:
  explicit QueueSink(StatusQueue* queue) : queue_(queue) {}
  void OnLine(std::string_view line) override { queue_->Push(std::string(line)); }

 private:
  StatusQueue* queue_;
};

// ---- Folder source over the Symbian File Server --------------------------------

class SymbianFolderSource : public bep::FolderSource {
 public:
  explicit SymbianFolderSource(std::u16string root) : root_(std::move(root)) {}
  ~SymbianFolderSource() override { AbortReceive(); }
  absl::Status Scan(std::vector<Entry>* out) override {
    auto s=symbian::api::storage::CreateDirectories(root_);if(!s.ok())return s;
    return ScanDir(root_,"",out);
  }
  absl::StatusOr<std::vector<std::uint8_t>> ReadBlock(const std::string& name,std::uint64_t offset,std::uint32_t size) override {
    auto path=ToPath(name);if(!path.ok())return path.status();
    auto file=symbian::api::storage::ReadOnlyFile::Open(*path);if(!file.ok())return file.status();
    auto total=file->Size();if(!total.ok())return total.status();
    if(offset>*total||size>*total-offset)return absl::DataLossError("file shortened");
    std::vector<std::uint8_t> buf(size);
    for(size_t done=0;done<buf.size();){
      auto len=std::min<size_t>(32768,buf.size()-done);
      auto r=file->ReadAt(offset+done,std::span<std::byte>(reinterpret_cast<std::byte*>(buf.data()+done),len));
      if(!r.ok())return r.status();if(!*r||*r>len)return absl::DataLossError("short file read");done+=*r;
    }
    return buf;
  }
  bool CanReceive() const override { return true; }
  absl::Status LoadState(bep::Index* out) override {
    auto f=symbian::api::storage::ReadOnlyFile::Open(root_+u".symbian-sync-state");
    if(!f.ok()){if(f.status().code()==absl::StatusCode::kNotFound)return absl::OkStatus();return f.status();}
    auto n=f->Size();if(!n.ok())return n.status();if(*n>8*1024*1024)return absl::ResourceExhaustedError("sync state too large");
    std::string data(static_cast<size_t>(*n),'\0');
    for(size_t done=0;done<data.size();){auto len=std::min<size_t>(32768,data.size()-done);auto r=f->ReadAt(done,std::span<std::byte>(reinterpret_cast<std::byte*>(data.data()+done),len));if(!r.ok())return r.status();if(!*r||*r>len)return absl::DataLossError("short state read");done+=*r;}
    bep::ProtoReader reader(data);if(!bep::DecodeIndex(&reader,out))return absl::DataLossError("invalid sync state");return absl::OkStatus();
  }
  absl::Status SaveState(const bep::Index& idx) override {
    bep::ProtoWriter w;bep::EncodeIndex(&w,idx);if(w.size()>8*1024*1024)return absl::ResourceExhaustedError("sync state too large");
    auto tmp=root_+u".symbian-sync-state.tmp",dest=root_+u".symbian-sync-state";
    {auto f=symbian::api::storage::WritableFile::Open(tmp,symbian::api::storage::WriteMode::kReplaceExisting);if(!f.ok())return f.status();
      for(size_t done=0;done<w.size();){auto len=std::min<size_t>(32768,w.size()-done);auto s=f->WriteAt(done,std::span<const std::byte>(reinterpret_cast<const std::byte*>(w.data().data()+done),len));if(!s.ok())return s;done+=len;}auto s=f->Flush();if(!s.ok())return s;}
    return Rename(tmp,dest,true);
  }
  absl::Status BeginReceive(const bep::FileInfo& f) override {
    if(incoming_)return absl::FailedPreconditionError("download already active");
    auto dest=ToPath(f.name);if(!dest.ok())return dest.status();
    auto dir=dest->substr(0,dest->find_last_of(u'\\')+1);auto s=symbian::api::storage::CreateDirectories(dir);if(!s.ok())return s;
    temp_=root_+u".symbian-sync-part";
    auto file=symbian::api::storage::WritableFile::Open(temp_,symbian::api::storage::WriteMode::kReplaceExisting);if(!file.ok()){temp_.clear();return file.status();}
    incoming_.emplace(std::move(*file));return absl::OkStatus();
  }
  absl::Status WriteReceive(std::uint64_t offset,std::string_view data) override {
    if(!incoming_)return absl::FailedPreconditionError("no active download");
    for(size_t done=0;done<data.size();){auto n=std::min<size_t>(32768,data.size()-done);auto s=incoming_->WriteAt(offset+done,std::span<const std::byte>(reinterpret_cast<const std::byte*>(data.data()+done),n));if(!s.ok())return s;done+=n;}return absl::OkStatus();
  }
  absl::Status CommitReceive(const bep::FileInfo& f,const bep::FileInfo* expected) override {
    if(!incoming_)return absl::FailedPreconditionError("no active download");
    auto s=incoming_->Flush();incoming_.reset();if(!s.ok())return s;
    auto dest=ToPath(f.name);if(!dest.ok())return dest.status();
    // Refuse to overwrite an unindexed file or a changed local file.
    bool replace=false;
    if(expected){
      auto old=symbian::api::storage::ReadOnlyFile::Open(*dest);if(!old.ok())return old.status();auto n=old->Size();if(!n.ok())return n.status();if(*n!=static_cast<std::uint64_t>(expected->size))return absl::FailedPreconditionError("local file changed during receive");
      for(auto& block:expected->blocks){if(!block.size)continue;auto bytes=ReadBlock(f.name,block.offset,block.size);if(!bytes.ok())return bytes.status();std::uint8_t digest[32];bep::Sha256Bytes(bytes->data(),bytes->size(),digest);if(block.hash!=std::string(reinterpret_cast<const char*>(digest),32))return absl::FailedPreconditionError("local file changed during receive");}
      replace=true;
    }
    s=Rename(temp_,*dest,replace);if(s.ok())temp_.clear();return s;
  }
  void AbortReceive() override {
    incoming_.reset();if(temp_.empty())return;
    RFs fs;if(fs.Connect()==KErrNone){(void)fs.Delete(Des(temp_));fs.Close();}temp_.clear();
  }
 private:
  static TPtrC Des(std::u16string_view p){return TPtrC(reinterpret_cast<const TUint16*>(p.data()),static_cast<TInt>(p.size()));}
  static absl::Status Rename(const std::u16string& src,const std::u16string& dst,bool replace){
    RFs fs;TInt e=fs.Connect();if(e==KErrNone){e=replace?fs.Replace(Des(src),Des(dst)):fs.Rename(Des(src),Des(dst));if(replace&&e==KErrNotFound)e=fs.Rename(Des(src),Des(dst));fs.Close();}
    if(e!=KErrNone)return absl::FailedPreconditionError("file rename failed: "+std::to_string(e));return absl::OkStatus();
  }
  // Convert canonical UTF-8 rather than destructively substituting '?'.
  absl::StatusOr<std::u16string> ToPath(const std::string& name) const {
    std::u16string path=root_;
    for(size_t i=0;i<name.size();){unsigned c=static_cast<unsigned char>(name[i++]);unsigned cp=c;int more=0;
      if(c>=0xC2&&c<=0xDF){cp=c&31;more=1;}else if(c>=0xE0&&c<=0xEF){cp=c&15;more=2;}else if(c>=0xF0&&c<=0xF4){cp=c&7;more=3;}else if(c>=128)return absl::InvalidArgumentError("bad UTF-8 name");
      for(int j=0;j<more;j++){if(i>=name.size())return absl::InvalidArgumentError("bad UTF-8 name");unsigned b=static_cast<unsigned char>(name[i++]);if((b&0xC0)!=0x80)return absl::InvalidArgumentError("bad UTF-8 name");cp=(cp<<6)|(b&63);}
      if((more==1&&cp<128)||(more==2&&cp<2048)||(more==3&&cp<65536)||cp>0x10FFFF||(cp>=0xD800&&cp<=0xDFFF))return absl::InvalidArgumentError("bad UTF-8 name");
      if(cp<=0xFFFF)path.push_back(cp=='/'?u'\\':static_cast<char16_t>(cp));else {cp-=0x10000;path.push_back(static_cast<char16_t>(0xD800+(cp>>10)));path.push_back(static_cast<char16_t>(0xDC00+(cp&1023)));}
    }
    if(path.size()>256)return absl::InvalidArgumentError("Symbian file path too long");return path;
  }
  static std::string FromUtf16(const std::u16string& in){
    std::string out;for(size_t i=0;i<in.size();++i){unsigned cp=in[i];if(cp>=0xD800&&cp<=0xDBFF&&i+1<in.size()&&in[i+1]>=0xDC00&&in[i+1]<=0xDFFF){cp=0x10000+((cp-0xD800)<<10)+(in[++i]-0xDC00);}else if(cp>=0xD800&&cp<=0xDFFF)return {};
      if(cp<128)out.push_back(static_cast<char>(cp));else if(cp<2048){out.push_back(static_cast<char>(0xC0|(cp>>6)));out.push_back(static_cast<char>(0x80|(cp&63)));}else if(cp<65536){out.push_back(static_cast<char>(0xE0|(cp>>12)));out.push_back(static_cast<char>(0x80|((cp>>6)&63)));out.push_back(static_cast<char>(0x80|(cp&63)));}else{out.push_back(static_cast<char>(0xF0|(cp>>18)));out.push_back(static_cast<char>(0x80|((cp>>12)&63)));out.push_back(static_cast<char>(0x80|((cp>>6)&63)));out.push_back(static_cast<char>(0x80|(cp&63)));}}
    return out;
  }
  absl::Status ScanDir(const std::u16string& dir,const std::string& prefix,std::vector<Entry>* out){
    auto reader=symbian::api::storage::DirectoryReader::Open(dir);if(!reader.ok())return reader.status();
    RFs fs;TInt connect=fs.Connect();if(connect!=KErrNone)return absl::UnavailableError("File Server connect failed");
    struct Close {RFs& fs;~Close(){fs.Close();}} close{fs};
    for(;;){auto next=reader->Next();if(!next.ok())return next.status();if(!*next)break;const auto& entry=**next;
      std::string name=FromUtf16(entry.name);if(name.empty()||name[0]=='.')continue;
      Entry e;e.name=prefix+name;e.is_directory=entry.is_directory;e.size=entry.size_bytes.value_or(0);
      auto fullname=dir+entry.name;TEntry native;if(fs.Entry(Des(fullname),native)==KErrNone){TTime epoch(TDateTime(1970,EJanuary,0,0,0,0,0));e.modified_s=native.iModified.MicroSecondsFrom(epoch).Int64()/1000000;}
      out->push_back(e);if(entry.is_directory){auto s=ScanDir(fullname+u"\\",prefix+name+"/",out);if(!s.ok())return s;}
    }
    return absl::OkStatus();
  }
  std::u16string root_,temp_;
  std::optional<symbian::api::storage::WritableFile> incoming_;
};

// ---- Identity helpers ----------------------------------------------------------

std::uint64_t VersionCounterId(const std::uint8_t digest[32]) {
  std::uint64_t id = 0;
  for (int i = 0; i < 8; ++i) id = (id << 8) | digest[i];
  return id;
}

// ---- Local discovery beacon (Syncthing local discovery v4) ----------------------
//
// Broadcasts magic + Announce{device id, tcp://<ip>:22000, instance id} on
// UDP port 21025 every 30 s so desktop Syncthing discovers this phone on
// the LAN automatically. Mirrors Syncthing lib/discover/local.go: same wire
// format, same 30 s interval, 255.255.255.255 as the general broadcast
// fallback (lib/beacon/broadcast.go). The socket is created lazily and the
// local IP is re-detected on every send, so the beacon keeps working when
// the network comes up after the app started.
//
// If no local IP can be detected, the announcement carries an unspecified
// host ("tcp://:22000"); Syncthing's registerDevice() then substitutes the
// announcement packet's source address, which is the phone's LAN IP.

constexpr absl::Duration kBeaconInterval = absl::Seconds(30);

// Shown in the window header so a screenshot alone proves which build is
// installed on the phone. Keep in sync with [package] version in symbian.toml.
constexpr char kBuildTag[] = "v0.5.1";
// Process-lifetime configuration/state: workers can be completing a native RPC on Exit.
direct::Config* g_direct=nullptr;
std::string g_config_error;
std::atomic<bool> g_stop{false};

class DiscoveryBeacon {
 public:
  DiscoveryBeacon(StatusQueue* queue, const std::uint8_t digest[32])
      : queue_(queue) {
    // Own the bytes: this object outlives main's locals on the leaked-beacon
    // shutdown path.
    std::memcpy(digest_copy_, digest, sizeof(digest_copy_));
    // Instance ID: random-looking int63, stable for this process run.
    // Receivers treat a changed instance ID as "device restarted" and
    // refresh their cache entry, exactly like Syncthing's rand.Int63().
    std::uint64_t seed = VersionCounterId(digest_copy_);
    seed ^= static_cast<std::uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    seed = seed * 0x9E3779B97F4A7C15ULL + 0xBB67AE8584CAA73ULL;
    seed ^= seed >> 29;
    seed *= 0xBF58476D1CE4E5B9ULL;
    seed ^= seed >> 32;
    instance_id_ = static_cast<std::int64_t>(seed & ((1ULL << 62) - 1));
  }

  ~DiscoveryBeacon() = default;

  DiscoveryBeacon(const DiscoveryBeacon&) = delete;
  DiscoveryBeacon& operator=(const DiscoveryBeacon&) = delete;

  // Sends one announcement if the interval elapsed; called from the
  // dedicated beacon worker, where the native SendTo rendezvous is safe.
  void MaybeAnnounce(absl::Time now) {
    if (now < next_announce_) return;
    next_announce_ = now + kBeaconInterval;
    Announce();
  }

 private:
  // Detects the local IPv4 of the active network. Method 1 ("route"): UDP
  // "connect" to a public address (sends no packets); getsockname() then
  // reports the interface the routing table would pick. Method 2
  // ("hostname"): resolve the device hostname, which Symbian maps to the
  // current IAP address — works even when there is no default route.
  // *method reports which one succeeded; an empty result means no interface
  // has a usable address yet.
  // True for addresses that are useless as a LAN-reachable announce address:
  // unspecified (0.0.0.0) or loopback (127.0.0.0/8). On Symbian the hostname
  // method resolves the device's own name to 127.0.0.1 via the internal hosts
  // file, and the route probe can also pick the loopback interface, so these
  // must be rejected or the beacon announces tcp://127.0.0.1:22000, which no
  // other device can reach (the exact failure seen on the N8: Wi-Fi had a real
  // 192.168.1.71 but the app reported 127.0.0.1).
  static bool IsUsableIpv4(in_addr addr) {
    const std::uint32_t host = ::ntohl(addr.s_addr);  // host byte order
    if (host == 0) return false;                                // 0.0.0.0
    if ((host & 0xFF000000u) == 0x7F000000u) return false;      // 127.0.0.0/8
    return true;
  }

  // One route probe: UDP "connect" (sends nothing) to a target, then ask the
  // stack which local address it would source from. Returns false on any
  // failure; on success *out holds the usable local IPv4 in host order.
  static bool ProbeRoute(const char* target, std::string* out) {
    int fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) return false;
    sockaddr_in probe {};
    probe.sin_family = AF_INET;
    probe.sin_port = htons(53);
    bool ok = false;
    if (::inet_pton(AF_INET, target, &probe.sin_addr) == 1 &&
        ::connect(fd, reinterpret_cast<sockaddr*>(&probe), sizeof(probe)) == 0) {
      sockaddr_in local {};
      socklen_t len = sizeof(local);
      if (::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &len) == 0 &&
          IsUsableIpv4(local.sin_addr)) {
        char buf[64];
        if (::inet_ntop(AF_INET, &local.sin_addr, buf, sizeof(buf)) != nullptr) {
          *out = buf;
          ok = true;
        }
      }
    }
    ::close(fd);
    return ok;
  }

  std::string DetectLocalIp(std::string* method) {
    // Preferred: native esock. On this N8/Anna the Open C libc bridge cannot
    // see the WLAN interface, so the native stack (the same one the beacon's
    // SendTo uses) is the only reliable source of the real local IP.
    std::string ip;
    if (NativeLocalIp(&ip)) {
      *method = "esock";
      return ip;
    }
    // Fallbacks: Open C route probes. The first usable one wins. 8.8.8.8 works
    // when a default route exists; the broadcast address and a private-range
    // target exercise the link-local route even without a gateway/default
    // route, which is common on ad-hoc or isolated Wi-Fi.
    static const char* kTargets[] = {"8.8.8.8", "255.255.255.255",
                                     "192.168.255.255", "10.255.255.255"};
    for (const char* target : kTargets) {
      if (ProbeRoute(target, &ip)) {
        *method = "route";
        return ip;
      }
    }
    // Hostname fallback, but only accept a non-loopback result: on Symbian the
    // device name usually maps to 127.0.0.1, which is unusable.
    char hostname[128] = {};
    if (::gethostname(hostname, sizeof(hostname)) == 0) {
      if (const struct hostent* he = ::gethostbyname(hostname)) {
        if (he->h_addrtype == AF_INET && he->h_addr_list[0] != nullptr) {
          in_addr candidate {};
          std::memcpy(&candidate, he->h_addr_list[0], sizeof(candidate));
          if (IsUsableIpv4(candidate)) {
            char buf[64];
            if (::inet_ntop(AF_INET, &candidate, buf, sizeof(buf)) != nullptr) {
              *method = "hostname";
              return std::string(buf);
            }
          }
        }
      }
    }
    return std::string();
  }

  // Converts a dotted IPv4 string to the format Symbian's TInetAddr expects:
  // an INET_ADDR(a,b,c,d) value with the FIRST octet as the most significant
  // byte. inet_pton returns network byte order, so little-endian ARM needs a
  // ntohl() — without it 192.168.1.255 silently becomes 255.1.168.192.
  static TUint32 Ipv4Address(const std::string& address) {
    in_addr value {};
    if (::inet_pton(AF_INET, address.c_str(), &value) != 1) return 0;
    return static_cast<TUint32>(::ntohl(value.s_addr));
  }

  // Native E32 error codes, short enough for the phone screen.
  static const char* SymbianErrorName(TInt error) {
    switch (error) {
      case KErrNone: return "ok";
      case KErrCancel: return "cancel";
      case KErrGeneral: return "general";
      case KErrNotSupported: return "not-supported";
      case KErrBadHandle: return "bad-handle";
      case KErrPermissionDenied: return "permission";
      case KErrNotFound: return "not-found";
      case KErrInUse: return "in-use";
      case KErrAlreadyExists: return "exists";
      case KErrTimedOut: return "timed-out";
      default: return "other";
    }
  }

  // Open C errno values that matter on the broadcast fallback path.
  static const char* ErrnoName(int err) {
    switch (err) {
      case 0: return "none";
      case EPERM: return "eperm";
      case EACCES: return "eacces";
      case EINVAL: return "einval";
      case ENETDOWN: return "enetdown";
      case ENETUNREACH: return "enetunreach";
      case EHOSTUNREACH: return "ehostunreach";
      default: return "errno?";
    }
  }

  void PushStatus(const char* format, ...) {
    char buf[192];
    va_list args;
    va_start(args, format);
    std::vsnprintf(buf, sizeof(buf), format, args);
    va_end(args);
    queue_->Push(buf);
  }

  struct Target {
    TUint32 value;
    std::string text;
  };

  enum SendResult { kSendOk, kSendError, kSendParked };

  // Ensures the native esock UDP socket is usable. Unlike the Open C libc
  // bridge (whose Symbian build defines SO_BROADCAST as -1, "not supported",
  // and answers broadcast sendto with EACCES), this mirrors the SDK's own
  // BroadcastProbe: plain datagram socket, no options, no bind, no IAP.
  bool NativeReady() {
    if (native_dead_) return false;
    if (native_open_) return true;
    if (!timer_open_) {
      TInt err=timer_.CreateLocal();
      if(err!=KErrNone){PushStatus("Beacon timer failed: %d",err);return false;}
      timer_open_=true;
    }
    const TInt connect_result = server_.Connect();
    if (connect_result != KErrNone) {
      // Transient (server busy / memory); keep the native path and retry.
      PushStatus("Beacon: esock connect failed (%d %s)", connect_result,
                 SymbianErrorName(connect_result));
      return false;
    }
    const TInt open_result = socket_.Open(server_, KAfInet, KSockDatagram,
                                          KProtocolInetUdp);
    if (open_result != KErrNone) {
      server_.Close();
      PushStatus("Beacon: UDP open failed (%d %s)", open_result,
                 SymbianErrorName(open_result));
      native_dead_ = true;  // protocol refusal is permanent; use fallback
      return false;
    }
    native_open_ = true;
    return true;
  }

  // Detects the local IPv4 through the NATIVE esock stack. The Open C libc
  // bridge on this N8/Anna cannot see the WLAN interface (route probes return
  // loopback or fail, hostname resolves to 127.0.0.1), so the real address is
  // read from a native socket instead: connect() a UDP socket to a public
  // address (sends no packets) and ask the stack for the local name. A
  // SEPARATE temporary socket is used so the beacon's own SendTo socket is
  // never left connected to a fixed peer (which would reject broadcasts).
  bool NativeLocalIp(std::string* out) {
    if (!NativeReady()) return false;  // ensures server_ is connected
    RSocket probe;
    const TInt open_result =
        probe.Open(server_, KAfInet, KSockDatagram, KProtocolInetUdp);
    if (open_result != KErrNone) return false;
    // INET_ADDR(a,b,c,d) puts the first octet in the most significant byte.
    // Try a public target first (default route), then the limited broadcast
    // (link route) in case there is no default route.
    static const TUint32 kTargets[] = {INET_ADDR(8, 8, 8, 8),
                                       KInetAddrBroadcast};
    std::string result;
    for (const TUint32 target : kTargets) {
      TInetAddr peer(target, 53);
      TRequestStatus status;
      status = KRequestPending;
      probe.Connect(peer, status);
      User::WaitForRequest(status);
      if (status.Int() != KErrNone) continue;
      TSockAddr local(KAfInet);
      probe.LocalName(local);
      const TInetAddr local_inet(local);
      const TUint32 a = local_inet.Address();
      if (a != 0 && ((a & 0xFF000000u) != 0x7F000000u)) {
        char ipbuf[32];
        std::snprintf(ipbuf, sizeof(ipbuf), "%lu.%lu.%lu.%lu",
                      (a >> 24) & 0xFF, (a >> 16) & 0xFF, (a >> 8) & 0xFF,
                      a & 0xFF);
        result = ipbuf;
        break;
      }
    }
    probe.Close();
    if (result.empty()) return false;
    *out = result;
    return true;
  }

  // One native SendTo with deadlines that always rescue us, even when the
  // esock forwarder (EKA2L1) never answers a send or a cancellation. On
  // kSendParked the pending request is deliberately left running: its
  // completion can only ever write into member storage, which lives as long
  // as the process (see RunBeaconLoop).
  SendResult SendOnceNative(const Target& target, std::uint16_t port,
                            const std::vector<std::uint8_t>& packet,
                            TInt* error) {
    // A parked native request must never retain stack or temporary buffers.
    destination_ = TInetAddr(target.value, port);
    packet_ = packet;
    data_.Set(packet_.data(),static_cast<TInt>(packet_.size()));
    send_status_ = KRequestPending;
    timer_status_ = KRequestPending;
    timer_.After(timer_status_, kSendDeadlineMicros);
    socket_.SendTo(data_, destination_, 0, send_status_);
    User::WaitForRequest(send_status_, timer_status_);
    if (send_status_ == KRequestPending) {
      // Deadline fired first: try to cancel the parked send.
      socket_.CancelSend();
      timer_status_ = KRequestPending;
      timer_.After(timer_status_, kCancelDeadlineMicros);
      User::WaitForRequest(send_status_, timer_status_);
      if (send_status_ == KRequestPending) {
        *error = KErrTimedOut;
        return kSendParked;  // abandonment; storage stays valid
      }
      timer_.Cancel();  // drain the second timer request
      User::WaitForRequest(timer_status_);
      *error = send_status_.Int();
      return kSendError;  // normally KErrCancel
    }
    timer_.Cancel();  // drain the still-pending first timer request
    User::WaitForRequest(timer_status_);
    *error = send_status_.Int();
    return *error == KErrNone ? kSendOk : kSendError;
  }

  // Legacy path: Open C Berkeley sockets. Proven to deliver on EKA2L1; on
  // Symbian Anna hardware the libc bridge rejects broadcast sendto with
  // EACCES, but it fails immediately (never blocks), so it is safe as a
  // fallback for stacks that do support SO_BROADCAST.
  bool SendViaOpenC(const std::vector<std::uint8_t>& packet,
                    const std::vector<Target>& targets, std::size_t* sent_len) {
    const int fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) {
      last_libc_errno_ = errno;
      return false;
    }
    const int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    sockaddr_in bind_any {};
    bind_any.sin_family = AF_INET;
    bind_any.sin_addr.s_addr = INADDR_ANY;
    bind_any.sin_port = 0;
    ::bind(fd, reinterpret_cast<sockaddr*>(&bind_any), sizeof(bind_any));
    bool any_sent = false;
    for (const Target& target : targets) {
      sockaddr_in dst {};
      dst.sin_family = AF_INET;
      dst.sin_addr.s_addr = static_cast<in_addr_t>(::htonl(target.value));
      for (std::uint16_t port : bep::kDiscoveryPorts) {
        dst.sin_port = htons(port);
        const ssize_t sent =
            ::sendto(fd, packet.data(), packet.size(), 0,
                     reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
        if (sent < 0) {
          last_libc_errno_ = errno;
          continue;
        }
        any_sent = true;
        *sent_len = static_cast<std::size_t>(sent);
      }
    }
    ::close(fd);
    return any_sent;
  }

  void Announce() {
    std::string method;
    const std::string ip = DetectLocalIp(&method);

    // Wi-Fi health diagnostics: the beacon re-detects the local IP on every
    // send, so any drop/reconnect shows up as an IP change or loss.
    if (ip != last_ip_) {
      if (last_ip_.empty()) {
        if (ip.empty()) {
          PushStatus("Wi-Fi: no IP yet (WLAN off?)");
        } else {
          PushStatus("Wi-Fi: IP %s (%s)", ip.c_str(), method.c_str());
        }
      } else if (ip.empty()) {
        PushStatus("Wi-Fi: IP LOST (was %s)", last_ip_.c_str());
      } else {
        PushStatus("Wi-Fi: IP changed %s -> %s", last_ip_.c_str(),
                   ip.c_str());
      }
      {
        std::lock_guard<std::mutex> lock(g_ip_mu);
        g_current_ip = ip;
      }
      last_ip_ = ip;
    }

    const std::string address =
        "tcp://" + ip + ":" + std::to_string(kListenPort);
    std::vector<std::uint8_t> packet =
        bep::BuildDiscoveryAnnounce(digest_copy_, {address}, instance_id_);

    // Targets: the limited broadcast always; the subnet-directed broadcast
    // when the local IP is known. Syncthing's receiver replaces empty or
    // unspecified announced addresses with the packet source, so an empty
    // local-IP probe does not prevent registration.
    std::vector<Target> targets = {{KInetAddrBroadcast, "255.255.255.255"}};
    const std::size_t last_dot = ip.find_last_of('.');
    if (last_dot != std::string::npos && last_dot + 1 < ip.size()) {
      const std::string subnet = ip.substr(0, last_dot) + ".255";
      const TUint32 value = Ipv4Address(subnet);
      if (value != 0 && value != KInetAddrBroadcast)
        targets.push_back({value, subnet});
    }

    bool any_sent = false;
    std::size_t last_len = 0;
    const char* via = "esock";

    if (NativeReady()) {
      for (const Target& target : targets) {
        for (std::uint16_t port : bep::kDiscoveryPorts) {
          TInt error = KErrGeneral;
          const SendResult result = SendOnceNative(target, port, packet, &error);
          if (result == kSendOk) {
            any_sent = true;
            last_len = packet.size();
            break;
          }
          if (result == kSendParked) {
            native_dead_ = true;
            if (!parked_reported_) {
              parked_reported_ = true;
              PushStatus("Beacon: native RPC parked (emulator?); using libc");
            }
            break;
          }
          last_native_error_ = error;
          char where[48];
          std::snprintf(where, sizeof(where), "%s:%u", target.text.c_str(),
                        static_cast<unsigned>(port));
          last_target_ = where;
        }
        if (any_sent || native_dead_) break;
      }
    }

    if (!any_sent) {
      via = "libc";
      any_sent = SendViaOpenC(packet, targets, &last_len);
    }

    char buf[192];
    if (any_sent) {
      std::snprintf(buf, sizeof(buf), "Beacon: announced %s (%zu B, %s, via %s)",
                    address.c_str(), last_len, method.c_str(), via);
      queue_->Push(buf);
    } else {
      // Keep each failure line short so it wraps cleanly on the N8 screen.
      std::snprintf(buf, sizeof(buf), "Beacon failed: esock %d %s",
                    last_native_error_,
                    SymbianErrorName(last_native_error_));
      queue_->Push(buf);
      std::snprintf(buf, sizeof(buf), "  target %s; libc %d %s; IP %s",
                    last_target_.c_str(), last_libc_errno_,
                    ErrnoName(last_libc_errno_),
                    ip.empty() ? "NONE" : ip.c_str());
      queue_->Push(buf);
    }
  }

  static constexpr TInt kSendDeadlineMicros = 10 * 1000 * 1000;   // 10 s
  static constexpr TInt kCancelDeadlineMicros = 5 * 1000 * 1000;  // 5 s

  StatusQueue* queue_;
  std::uint8_t digest_copy_[32] {};
  std::int64_t instance_id_ = 0;
  absl::Time next_announce_ = absl::FromUnixMillis(0);
  // Native path state. Deliberately never closed and the owning object is
  // never destroyed: a parked emulator RPC may complete long after Announce
  // returned, and its completion must only ever write to member storage.
  bool native_open_ = false;
  bool native_dead_ = false;
  bool parked_reported_ = false;
  TInt last_native_error_ = KErrNone;
  int last_libc_errno_ = 0;
  std::string last_target_;
  std::string last_ip_;
  RSocketServ server_;
  RSocket socket_;
  RTimer timer_;
  bool timer_open_ = false;
  TInetAddr destination_;
  std::vector<std::uint8_t> packet_;
  TPtrC8 data_;
  TRequestStatus send_status_;
  TRequestStatus timer_status_;
};

// ---- Network worker -------------------------------------------------------------

void PushLine(StatusQueue* queue, std::string line) { queue->Push(std::move(line)); }

// Adapts the SDK TLS stream (symbian::net::ByteStream) to the protocol
// layer's abstract bep::ByteStream; the signatures already match, so this
// is a pure pass-through.
class TlsStreamAdapter : public bep::ByteStream {
 public:
  explicit TlsStreamAdapter(connectivity::TlsStream& stream)
      : stream_(stream) {}
  absl::StatusOr<std::size_t> Read(std::span<std::uint8_t> out,
                                   absl::Time deadline) override {
    return stream_.Read(out.first(std::min<size_t>(out.size(),32768)), deadline);
  }
  absl::Status Write(std::span<const std::uint8_t> data,
                     absl::Time deadline) override {
    // The SDK TLS Write accepts at most 32 KiB per call; block responses
    // can be far larger. TLS is a byte stream, so chunk transparently.
    // The emulator's esock bridge has a sustained throughput ceiling and
    // answers overruns with KErrGeneral, so pace under it (4 KiB / 30 ms);
    // real hardware has no such ceiling and this only slows test transfers.
    constexpr std::size_t kChunk = 4 * 1024;
    std::size_t off = 0;
    while (off < data.size()) {
      const std::size_t n =
          (data.size() - off < kChunk) ? (data.size() - off) : kChunk;
      absl::Status s = stream_.Write(data.subspan(off, n), deadline);
      if (!s.ok()) {
        return s;
      }
      off += n;
      User::After(30 * 1000);
    }
    return absl::OkStatus();
  }

 private:
  connectivity::TlsStream& stream_;
};

void HandleConnection(connectivity::TcpClient client, StatusQueue* queue,
                      const std::uint8_t digest[32]) {
  using namespace connectivity;
  auto tls = TlsStream::Create(embedded::kPhoneCertPem, embedded::kPhoneKeyPem,
                               embedded::kPeerCertPem, TlsVersion::kTls13);
  if (!tls.ok()) {
    PushLine(queue, "TLS setup failed: " + std::string(tls.status().message()));
    client.Close();
    return;
  }
  TlsStream& stream = *tls;
  absl::Status alpn_status = stream.SetAlpnProtocol("bep/1.0");
  if (!alpn_status.ok()) {
    // The SDK's TLS ALPN whitelist only carries HTTP identifiers ("http/1.1",
    // "h2"); Syncthing, like any Go crypto/tls peer, tolerates a server that
    // negotiates no ALPN at all (the client never checks the selected
    // protocol for BEP), so keep going without ALPN instead of failing.
    PushLine(queue, "ALPN not negotiated (SDK whitelist); continuing");
  }
  absl::Status accepted =
      stream.Accept(std::move(client), absl::Now() + absl::Minutes(2));
  if (!accepted.ok()) {
    PushLine(queue, "TLS handshake failed: " + std::string(accepted.message()));
    return;
  }
  PushLine(queue, "TLS up: " + std::string(stream.negotiated_version()) +
                      " alpn=" + std::string(stream.negotiated_protocol()));
  PushLine(queue, "Peer certificate verified against embedded device cert");

  QueueSink sink(queue);
  SymbianFolderSource source(kShareRoot);
  // The TlsStream API does not expose the negotiated peer certificate, and
  // the server pins the peer to kPeerCertPem, so the peer's device ID is
  // SHA-256 of the pinned peer DER (Syncthing requires both device IDs in
  // every folder of our ClusterConfig).
  std::uint8_t peer_digest[32];
  bep::Sha256Bytes(embedded::kPeerDer, embedded::kPeerDerLen, peer_digest);
  bep::SessionConfig config;
  config.folder_id = kFolderId;
  config.device_name = "SymbianSync";
  config.client_name = "syncthing-symbian";
  config.client_version = "0.1.0";
  config.version_counter_id = VersionCounterId(digest);
  config.local_device_id.assign(reinterpret_cast<const char*>(digest), 32);
  config.peer_device_id.assign(reinterpret_cast<const char*>(peer_digest), 32);

  TlsStreamAdapter tls_stream(stream);
  bep::Session session(tls_stream, sink, source, config);
  absl::Status s = session.Run();
  const bep::SessionStats& stats = session.stats();
  char buf[192];
  std::snprintf(buf, sizeof(buf),
                "Session ended (%s): reqs=%d served=%lldB msgs=%d",
                s.code() == absl::StatusCode::kOk
                    ? "ok"
                    : std::string(s.message()).c_str(),
                stats.requests_served,
                static_cast<long long>(stats.bytes_served),
                stats.messages_received);
  PushLine(queue, buf);
  stream.Close();
}

void RunListener(StatusQueue* queue, const std::atomic<bool>& stop,
                 const std::uint8_t digest[32]) {
  using namespace connectivity;
  PushLine(queue, "Binding TCP :" + std::to_string(kListenPort) + " ...");
  absl::StatusOr<TcpListener> listener =
      TcpListener::ListenIpv4({0, 0, 0, 0}, kListenPort);
  if (!listener.ok()) {
    g_listener_state.store(2);
    PushLine(queue, "Listen failed: " + std::string(listener.status().message()));
    PushLine(queue, "(port busy? close the other app instance,"
                    " or reboot the phone)");
    return;
  }
  g_listener_state.store(1);
  PushLine(queue, "Listening. Waiting for Syncthing to connect...");
  while (!stop.load()) {
    // Long deadline so the guest's accept RPC stays pending: EKA2L1's host
    // forwarder only hands a connection to the guest while an accept is in
    // flight, and short deadlines create cancel/reissue gaps that make
    // inbound delivery flaky. Stop latency is bounded by the Accept poll.
    absl::StatusOr<TcpClient> client =
        listener->Accept(absl::Now() + absl::Seconds(60));
    if (!client.ok()) {
      // Deadline expiry is the normal polling path; log real errors once.
      if (client.status().code() != absl::StatusCode::kDeadlineExceeded) {
        PushLine(queue, "Accept error: " +
                            std::string(client.status().message()));
      }
      continue;
    }
    PushLine(queue, "--- incoming connection ---");
    HandleConnection(std::move(*client), queue, digest);
  }
  PushLine(queue, "Listener stopped");
}

// Runs the local discovery beacon on its OWN worker thread.
//
// Why not the listener fiber: some emulators (EKA2L1 0.1.0) never complete
// the esock "send to" RPC (opcode 0x29 falls through to the unimplemented
// default, which logs and never answers). A blocked RPC parks the calling
// thread forever; Symbian threads are the scheduling unit, so a beacon on
// the listener fiber would freeze the whole app. Real Symbian OS answers
// sendto immediately, so on hardware this thread simply ticks every 5 s.
void RunBeaconLoop(StatusQueue* queue, const std::atomic<bool>& stop,
                   const std::uint8_t digest[32]) {
  // Deliberately leaked (static): if the emulator's esock forwarder leaves a
  // send parked forever, its completion must never target destroyed stack.
  static DiscoveryBeacon beacon(queue, digest);
  while (!stop.load()) {
    beacon.MaybeAnnounce(absl::Now());
    User::After(5 * 1000 * 1000);  // 5 s in microseconds
  }
}

// ---- UI (based on the SDK smoke-app window pattern) ------------------------------

int FooterHeight(TSize size) {
  return size.iHeight >= 480 ? 64 : 32;
}

void Text(CWindowGc* absl_nonnull gc, std::string_view text, int x, int y) {
  // This build uses ASCII text; convert to UTF-16 at the drawing API.
  TUint16 units[256];
  int length = 0;
  while (length < 256 && static_cast<std::size_t>(length) < text.size()) {
    units[length] = static_cast<unsigned char>(text[length]);
    ++length;
  }
  gc->DrawText(TPtrC16(units, length), TPoint(x, y));
}

// Measured pixel width of an ASCII substring with the given font.
TInt TextWidthPx(CFont* absl_nonnull font, std::string_view text) {
  TUint16 units[256];
  TInt length = 0;
  while (length < 256 && static_cast<std::size_t>(length) < text.size()) {
    units[length] = static_cast<unsigned char>(text[length]);
    ++length;
  }
  return font->TextWidthInPixels(TPtrC16(units, length));
}

// Greedy word-aware wrap into out, so no log line is ever clipped at the
// window edge (the N8 screen is only 640 px wide; long status lines such as
// the listen-failure hint used to run off the right edge).
void WrapText(CFont* absl_nonnull font, std::string_view text, int max_width,
              std::vector<std::string>& out) {
  std::size_t start = 0;
  while (start < text.size()) {
    // Largest prefix of text[start..] that fits max_width.
    std::size_t end = start + 1;
    while (end < text.size() &&
           TextWidthPx(font, text.substr(start, end - start + 1)) <=
               max_width) {
      ++end;
    }
    if (end < text.size()) {
      // Prefer a word boundary: back up to the last space inside the chunk.
      std::size_t space = std::string::npos;
      for (std::size_t i = end - 1; i > start; --i) {
        if (text[i - 1] == ' ') {
          space = i;
          break;
        }
      }
      if (space != std::string::npos && space > start) end = space;
    }
    out.emplace_back(text.substr(start, end - start));
    start = end;
    while (start < text.size() && text[start] == ' ') ++start;
  }
  if (out.empty()) out.emplace_back();
}

void Draw(CWindowGc* absl_nonnull gc, CFont* absl_nonnull font, TSize size,
          const std::vector<std::string>& lines, const std::string& device_id,
          bool focused) {
  gc->SetPenStyle(CGraphicsContext::ENullPen);
  gc->SetBrushStyle(CGraphicsContext::ESolidBrush);
  gc->SetBrushColor(TRgb(0x001c2430));
  gc->DrawRect(TRect(0, 0, size.iWidth, size.iHeight));
  gc->UseFont(font);
  gc->SetPenColor(TRgb(0x00ffffff));
  gc->SetPenStyle(CGraphicsContext::ESolidPen);
  const bool compact = size.iHeight < 480;
  const int footer = FooterHeight(size);
  const int id_step = compact ? 20 : 26;

  // Split the 60-character hyphenated device ID into short lines at hyphen
  // boundaries so nothing is clipped on narrow screens (the old single-line
  // rendering overflowed the right edge of the N8 display).
  std::vector<std::string> id_lines;
  {
    std::string line;
    for (char c : device_id) {
      line.push_back(c);
      if (c == '-' && line.size() >= 14) {
        id_lines.push_back(line);
        line.clear();
      }
    }
    if (!line.empty()) id_lines.push_back(line);
  }

  // Header: title + device ID label + wrapped ID lines + folder + status +
  // local IP, then a scrolling log area. Header height depends on the ID
  // line count.
  const int header = (compact ? 52 : 82) +
                     static_cast<int>(id_lines.size()) * id_step +
                     (compact ? 64 : 82);
  const int first_line = header + 8;
  const int available = size.iHeight - footer - first_line;
  const int spacing = available / 8 < 24 ? available / 8 : 24;
  const int line_height = spacing < 11 ? 11 : spacing;
  const int capacity = std::max(0, available / line_height + 1);
  // Wrap log lines at the measured window width (16 px margin each side) so
  // nothing is ever clipped at the right edge of the screen.
  std::vector<std::string> wrapped;
  wrapped.reserve(lines.size() * 2);
  for (const std::string& line : lines) {
    WrapText(font, line, size.iWidth - 32, wrapped);
  }
  const int count = static_cast<int>(wrapped.size());
  const int start = count > capacity ? count - capacity : 0;

  Text(gc, std::string("Syncthing Client  ") + kBuildTag, 16,
       compact ? 14 : 24);
  Text(gc, "Device ID (add to Syncthing):", 16, compact ? 34 : 54);
  int y = compact ? 52 : 82;
  for (const std::string& id_line : id_lines) {
    Text(gc, id_line, 16, y);
    y += id_step;
  }
  Text(gc, std::string("Folder: ") + (g_direct ? g_direct->folder : kFolderId), 16, y);
  y += id_step;
  const int lstate = g_listener_state.load();
  std::string status;
  if (!g_config_error.empty()) {
    status = "CONFIG ERROR - see log";
  } else if (g_direct) {
    status = lstate == 3 ? "BEP connected" : lstate == 2 ? "Connection failed - retrying" : lstate == 1 ? "TCP/TLS connecting" : "Starting WLAN";
  } else if (lstate == 2) {
    status = "LISTENER FAILED - port busy?";
  } else if (lstate == 0) {
    status = "Starting listener...";
  } else {
    status = focused ? "Active - waiting for connection"
                     : "Paused (screen off?)";
  }
  Text(gc, status, 16, y);
  y += id_step;
  const std::string ip = CurrentIpSnapshot();
  Text(gc, !g_config_error.empty() ? "WLAN: not started" : g_direct ? "Server: " + g_direct->host + ":" + std::to_string(g_direct->port) : ip.empty() ? "IP: none - Wi-Fi down?" : "IP: " + ip, 16, y);
  for (int i = start; i < count; ++i) {
    Text(gc, wrapped[static_cast<std::size_t>(i)], 16,
         first_line + (i - start) * line_height);
  }
  gc->SetBrushColor(TRgb(0x00406080));
  gc->DrawRect(TRect(0, size.iHeight - footer, size.iWidth, size.iHeight));
  Text(gc, "Clear", 20, size.iHeight - (compact ? 10 : 24));
  Text(gc, "Exit", size.iWidth - 76, size.iHeight - (compact ? 10 : 24));
  gc->DiscardFont();
}

TInt RunWindow(RWsSession* absl_nonnull session,
               CWsScreenDevice* absl_nonnull screen,
               CWindowGc* absl_nonnull gc, StatusQueue* queue,
               const std::uint8_t digest[32]) {
  const TSize size = screen->SizeInPixels();
  if (size.iWidth < 176 || size.iHeight < 208) {
    return KErrNotSupported;
  }
  CFont* absl_nullable font = nullptr;
  _LIT(KTypeface, "");
  const TFontSpec specification(KTypeface, size.iHeight >= 480 ? 160 : 110);
  TInt result =
      screen->GetNearestFontToDesignHeightInTwips(font, specification);
  if (result != KErrNone) {
    return result;
  }
  RWindowGroup group(*session);
  result = group.Construct(1, ETrue);
  if (result != KErrNone) {
    screen->ReleaseFont(font);
    return result;
  }
  RWindow window(*session);
  result = window.Construct(group, 2);
  if (result != KErrNone) {
    group.Close();
    screen->ReleaseFont(font);
    return result;
  }

  std::string device_id = g_config_error.empty()?bep::DeviceIdString(digest):"Not configured";
  std::vector<std::string> lines;
  // Static lifetime is essential: Close() is not a join, and the native
  // emulator can park a request indefinitely. Process exit reclaims handles.
  auto* worker = new symbian::concurrency::WorkerExecutor();
  auto* beacon_worker = new symbian::concurrency::WorkerExecutor();
  if (!g_config_error.empty()) {
    queue->Push(g_config_error);
  } else if (g_direct) {
    queue->Push("Direct WLAN mode (no broadcast needed)");
    (void)worker->PostFiber([queue]() {
      QueueSink sink(queue);
      SymbianFolderSource source(kShareRoot);
      direct::Run(*g_direct, source, sink, g_stop, g_listener_state);
    }, 256 * 1024);
  } else {
    queue->Push("Demo mode: add C:\\SyncthingConfig\\settings.txt for direct connection");
    (void)worker->PostFiber([queue,digest]() {RunListener(queue,g_stop,digest);},256*1024);
    (void)beacon_worker->PostFiber([queue,digest]() {RunBeaconLoop(queue,g_stop,digest);},128*1024);
  }

  symbian::concurrency::EventExecutor executor;
  absl::Status dispatch_status;
  int due = 0;
  unsigned int generation = 0;
  const absl::Status opened = executor.Open();
  if (!opened.ok()) {
    g_stop.store(true);
    worker->Close();
    window.Close();
    group.Close();
    screen->ReleaseFont(font);
    return symbian::NativeErrorFromStatus(opened);
  }
  auto cancel_tasks = [&] {
    ++generation;
    due = 0;
  };
  auto schedule_poll = [&] {
    auto task = executor.ScheduleAfter(absl::Milliseconds(1000));
    task.OnReady([&, scheduled_generation = generation](const auto& completion) {
      if (completion.ok()) {
        const absl::Status queued = executor.DispatchToEvent([&,
                                                              scheduled_generation] {
          if (scheduled_generation == generation) {
            ++due;
          }
        });
        if (!queued.ok()) {
          dispatch_status = queued;
        }
      } else if (completion.status().code() != absl::StatusCode::kCancelled) {
        dispatch_status = completion.status();
      }
    });
  };
  schedule_poll();

  bool running = true;
  bool focused = true;
  group.SetOrdinalPosition(0);
  window.SetExtent(TPoint(0, 0), size);
  window.SetVisible(ETrue);
  window.Activate();
  TRequestStatus events;
  TRequestStatus redraws;
  session->EventReady(&events);
  session->RedrawReady(&redraws);
  window.Invalidate();
  session->Flush();

  while (running) {
    const absl::Status dispatched = executor.DispatchReady();
    if (!dispatched.ok() || !dispatch_status.ok()) {
      result = symbian::NativeErrorFromStatus(dispatched.ok() ? dispatch_status
                                                              : dispatched);
      break;
    }
    const int polls = std::exchange(due, 0);
    for (int i = 0; i < polls; ++i) {
      std::vector<std::string> fresh = queue->Drain();
      if (!fresh.empty()) {
        for (auto& line : fresh) {
          if (lines.size() >= static_cast<std::size_t>(kMaxStatusLines)) {
            lines.erase(lines.begin());
          }
          lines.push_back(std::move(line));
        }
        window.Invalidate();
      }
    }
    if (polls > 0) {
      // Schedule the next poll even when no new log lines were received.
      window.Invalidate();
      schedule_poll();
    }
    if (events == KRequestPending && redraws == KRequestPending && polls == 0) {
      executor.Park();
    }
    if (events != KRequestPending) {
      if (events.Int() != KErrNone) {
        result = events.Int();
        break;
      }
      TWsEvent event;
      session->GetEvent(event);
      switch (event.Type()) {
        case EEventFocusLost:
          focused = false;
          window.Invalidate();
          break;
        case EEventFocusGained:
          focused = true;
          window.Invalidate();
          break;
        case EEventWindowClose:
          running = false;
          break;
        case EEventKey:
          if (event.Key()->iCode == EKeyEscape ||
              event.Key()->iCode == EKeyDevice1) {
            running = false;
          } else if (event.Key()->iCode == EKeyBackspace ||
                     event.Key()->iCode == EKeyDevice0) {
            cancel_tasks();
            lines.clear();
            window.Invalidate();
            schedule_poll();
          } else if (focused && (event.Key()->iCode == EKeyEnter ||
                                 event.Key()->iCode == EKeyDevice3)) {
            window.Invalidate();
          }
          break;
        case EEventPointer:
          if (focused && event.Handle() == 2 &&
              event.Pointer()->iType == TPointerEvent::EButton1Down) {
            const TPoint position = event.Pointer()->iPosition;
            if (position.iY >= size.iHeight - FooterHeight(size)) {
              if (position.iX >= size.iWidth / 2) {
                running = false;
              } else {
                cancel_tasks();
                lines.clear();
                window.Invalidate();
                schedule_poll();
              }
            }
          }
          break;
        default:
          break;
      }
      if (running) {
        session->EventReady(&events);
      }
    }
    if (redraws != KRequestPending) {
      if (redraws.Int() != KErrNone) {
        result = redraws.Int();
        break;
      }
      TWsRedrawEvent redraw;
      session->GetRedraw(redraw);
      if (redraw.Handle() == 2) {
        window.BeginRedraw(redraw.Rect());
        gc->Activate(window);
        Draw(gc, font, size, lines, device_id, focused);
        gc->Deactivate();
        window.EndRedraw();
      }
      if (running) {
        session->RedrawReady(&redraws);
      }
    }
    session->Flush();
  }

  session->EventReadyCancel();
  session->RedrawReadyCancel();
  if (events == KRequestPending) {
    User::WaitForRequest(events);
  }
  if (redraws == KRequestPending) {
    User::WaitForRequest(redraws);
  }
  cancel_tasks();
  executor.Close();
  g_stop.store(true);
  beacon_worker->Close();  // no join: a parked beacon fiber must not block exit
  worker->Close();  // no blocking join; process exit closes native requests
  window.Close();
  group.Close();
  session->Flush();
  screen->ReleaseFont(font);
  return result;
}

}  // namespace

int main() {
  // Compute our device ID from the embedded certificate DER once. Static
  // because the leaked beacon worker may still touch it after RunWindow
  // returns (EKA2L1 parks UDP sends; see RunBeaconLoop).
  static std::uint8_t digest[32];
  auto config=direct::LoadConfig();
  if (config.ok()) {
    g_direct=new direct::Config(std::move(*config));
    std::memcpy(digest,g_direct->local_id.data(),32);
  } else {
    g_config_error=config.status().code()==absl::StatusCode::kNotFound ? "Setup: copy C:\\SyncthingConfig\\settings.txt and certificates" : "Configuration: "+std::string(config.status().message());
    bep::Sha256Bytes(embedded::kPhoneDer, embedded::kPhoneDerLen, digest);
  }

  RWsSession session;
  TInt result = session.Connect();
  if (result != KErrNone) {
    return result;
  }
  {
    CWsScreenDevice screen(session);
    result = screen.Construct();
    if (result == KErrNone) {
      CWindowGc gc(&screen);
      result = gc.Construct();
      if (result == KErrNone) {
        // Static: the leaked beacon worker may still Push() after
        // RunWindow returns on the emulator.
        static StatusQueue queue;
        result = RunWindow(&session, &screen, &gc, &queue, digest);
      }
    }
  }
  session.Close();
  return result;
}
