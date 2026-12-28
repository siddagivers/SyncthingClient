#include "direct_client.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <memory>
#include <array>
#include <chrono>
#include <e32base.h>
#include <f32file.h>
#include <es_sock.h>
#include <in_sock.h>
#include <native/commdbconnpref.h>
#include <symbian/api/storage/storage.h>
#include <symbian/native_status.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/pk.h>
#include <mbedtls/psa_util.h>
#include <mbedtls/error.h>
#include <mbedtls/base64.h>
#include <mbedtls/net_sockets.h>
#include <psa/crypto.h>
#include "config_files.h"
#include "share_storage.h"
#include "crypto_startup.h"
#include "phone_identity.h"
#include "proto/sha256.h"
#include "proto/deviceid.h"

namespace direct {
namespace {
using namespace symbian::api::storage;
constexpr size_t kConfigMax = 32 * 1024;

absl::StatusOr<std::string> ReadSmall(std::u16string_view path) {
  auto file = ReadOnlyFile::Open(path);
  if (!file.ok()) {
    // SDK 0.3.0 maps a missing directory (-12) to Internal, unlike a missing
    // file (-1). Both mean settings may still be at the legacy location.
    const int error = symbian::NativeErrorFromStatus(file.status());
    if (error == KErrNotFound || error == KErrPathNotFound) {
      return absl::NotFoundError(file.status().message());
    }
    return file.status();
  }
  auto size = file->Size();
  if (!size.ok()) return size.status();
  if (*size == 0 || *size > kConfigMax) return absl::InvalidArgumentError("bad config file size");
  std::string out(static_cast<size_t>(*size), '\0');
  auto n = file->ReadAt(0, std::span<std::byte>(reinterpret_cast<std::byte*>(out.data()),out.size()));
  if (!n.ok()) return n.status();
  if (*n != out.size()) return absl::DataLossError("short config read");
  return out;
}

std::string TlsError(const char* operation, int err) {
  // The Belle SDK may provide only the stub version of mbedtls_strerror.
  char text[160] = {};
  mbedtls_strerror(err, text, sizeof(text));
  std::string message(operation);
  if (err == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE) {
    message += ": PC sent a fatal alert. Check PC logs";
  } else if (text[0]) {
    message += ": ";
    message += text;
  }
  return message + " (" + std::to_string(err) + ")";
}
std::string CertId(const mbedtls_x509_crt& crt) {
  std::uint8_t digest[32];
  bep::Sha256Bytes(crt.raw.p, crt.raw.len, digest);
  return std::string(reinterpret_cast<const char*>(digest), 32);
}
absl::StatusOr<std::string> ParseCert(const std::string& pem) {
  // Decode the public certificate to derive the ID without invoking PSA or
  // entropy on the UI thread; full X.509 validation is on the TLS worker.
  const std::string begin="-----BEGIN CERTIFICATE-----",end="-----END CERTIFICATE-----";
  auto p=pem.find(begin),q=pem.find(end);
  if(p==std::string::npos||q==std::string::npos||q<p+begin.size()||pem.find(begin,p+begin.size())!=std::string::npos)return absl::InvalidArgumentError("expected one PEM certificate");
  std::string compact;
  for(size_t i=p+begin.size();i<q;++i)if(pem[i]!='\r'&&pem[i]!='\n'&&pem[i]!=' '&&pem[i]!='\t')compact+=pem[i];
  std::vector<unsigned char> der(compact.size());size_t len=0;
  if(mbedtls_base64_decode(der.data(),der.size(),&len,reinterpret_cast<const unsigned char*>(compact.data()),compact.size())!=0||!len)return absl::InvalidArgumentError("invalid certificate PEM encoding");
  std::uint8_t digest[32];bep::Sha256Bytes(der.data(),len,digest);return std::string(reinterpret_cast<const char*>(digest),32);
}

void Delay(const std::atomic<bool>& stop, int seconds) {
  for (int i=0; i<seconds*4 && !stop.load(); ++i) User::After(250000);
}

// Own the WLAN connection independently of the TCP socket. An active
// RConnection reference keeps the selected IAP available while the app runs.
// Closing our handle does not Stop() other applications' WLAN sessions.
class Wlan {
 public:
  ~Wlan() { connection.Close(); server.Close(); }
  TInt Open(const Config& cfg, bep::StatusSink& sink) {
    TInt e=server.Connect(); if(e!=KErrNone) return e;
    e=connection.Open(server); if(e!=KErrNone) return e;
    TCommDbConnPref prefs;
    prefs.SetDirection(ECommDbConnectionDirectionOutgoing);
    prefs.SetBearerSet(ECommDbBearerWLAN);
    if (cfg.iap) {
      prefs.SetIapId(cfg.iap);
      prefs.SetDialogPreference(ECommDbDialogPrefDoNotPrompt);
    } else {
      prefs.SetDialogPreference(ECommDbDialogPrefPrompt);
    }
    sink.OnLine(cfg.iap ? "WLAN: opening IAP "+std::to_string(cfg.iap) : "WLAN: select your Wi-Fi access point");
    e=connection.Start(prefs);
    if(e==KErrNone) sink.OnLine("WLAN: connection active");
    return e;
  }
  RSocketServ server;
  RConnection connection;
};

// Deadline-aware native socket. All requests, descriptors and cancellations
// stay on the owning worker. No Open C socket bridge or broadcast is needed.
class Socket {
 public:
  explicit Socket(const std::atomic<bool>& stop):stop_(stop){}
  ~Socket(){socket_.Close();timer_.Close();}
  TInt Open(Wlan& wlan, const Config& cfg, bep::StatusSink& sink) {
    TInt e=timer_.CreateLocal(); if(e!=KErrNone) return e;
    e=socket_.Open(wlan.server, KAfInet, KSockStream, KProtocolInetTcp,wlan.connection);
    if(e!=KErrNone) return e;
    std::uint32_t address=0;
    if(!ParseIp(cfg.host,&address)) return KErrArgument;
    TInetAddr dest(address,cfg.port);
    TRequestStatus req;
    socket_.Connect(dest,req);
    e=Wait(req,absl::Now()+absl::Seconds(15),[&]{socket_.CancelConnect();});
    if(e!=KErrNone) return e;
    TSockAddr raw(KAfInet);
    socket_.LocalName(raw);
    TUint32 a=TInetAddr(raw).Address();
    char buf[64]; std::snprintf(buf,sizeof(buf),"TCP connected; local IP %lu.%lu.%lu.%lu",(a>>24)&255,(a>>16)&255,(a>>8)&255,a&255);
    sink.OnLine(buf);
    sink.OnLine("TCP: socket options");
    (void)socket_.SetOpt(KSoTcpKeepAlive,KSolInetTcp,1);
    (void)socket_.SetOpt(KSoTcpNoDelay,KSolInetTcp,1);
    return KErrNone;
  }
  TInt Send(const unsigned char* bytes, size_t count) {
    if(stop_.load()) return KErrCancel;
    TPtrC8 data(bytes,static_cast<TInt>(count));
    TRequestStatus req;
    socket_.Write(data,req);
    return Wait(req,deadline,[&]{socket_.CancelWrite();});
  }
  TInt Recv(unsigned char* bytes, size_t count, size_t* read) {
    if(stop_.load()) return KErrCancel;
    TPtr8 data(bytes,0,static_cast<TInt>(count));
    TSockXfrLength len;
    TRequestStatus req;
    socket_.RecvOneOrMore(data,0,req,len);
    TInt e=Wait(req,deadline,[&]{socket_.CancelRecv();});
    if(e==KErrNone) *read=static_cast<size_t>(data.Length());
    return e;
  }
  absl::Time deadline;
  TInt last_error=0;
 private:
  template<class Cancel> TInt Wait(TRequestStatus& req, absl::Time until, Cancel cancel) {
    // Poll stop on a single outstanding native request, without canceling
    // and recreating the socket read every second.
    while(req==KRequestPending && !stop_.load() && absl::Now()<until){
      TRequestStatus tick;
      auto micros=absl::ToInt64Microseconds(until-absl::Now());
      timer_.After(tick,static_cast<TInt>(std::max<std::int64_t>(1,std::min<std::int64_t>(micros,1000000))));
      User::WaitForRequest(req,tick);
      if(tick==KRequestPending){timer_.Cancel(); User::WaitForRequest(tick);}
    }
    if(req!=KRequestPending) return req.Int();
    cancel(); User::WaitForRequest(req);
    // Completion can race the timer. A completed read has already consumed
    // these bytes, so never report a timeout and drop them.
    if (req.Int() != KErrCancel) return req.Int();
    return stop_.load() ? KErrCancel : KErrTimedOut;
  }
  RSocket socket_;
  RTimer timer_;
  const std::atomic<bool>& stop_;
};

class TlsClient : public bep::ByteStream {
 public:
  TlsClient(Socket& socket, bep::StatusSink& sink):socket_(socket),sink_(sink) {
    mbedtls_ssl_init(&ssl_); mbedtls_ssl_config_init(&conf_);
    mbedtls_x509_crt_init(&local_); mbedtls_x509_crt_init(&peer_);
    mbedtls_pk_init(&key_);
  }
  ~TlsClient(){
    mbedtls_ssl_free(&ssl_); mbedtls_ssl_config_free(&conf_);
    mbedtls_pk_free(&key_); mbedtls_x509_crt_free(&peer_); mbedtls_x509_crt_free(&local_);
  }
  // Do the device-only work before opening TCP. A slow local initialization
  // should not use up the peer's TLS handshake timeout.
  absl::Status Prepare(const Config& cfg) {
    if (cfg.peer_id.size()!=32)
      return absl::UnauthenticatedError("missing PC Device ID");
    sink_.OnLine("TLS: phone certificate");
    int r=mbedtls_x509_crt_parse(&local_,reinterpret_cast<const unsigned char*>(cfg.phone_cert.c_str()),cfg.phone_cert.size()+1);
    if(r) return Error("phone certificate",r);
    if (!cfg.peer_cert.empty()) {
      sink_.OnLine("TLS: PC certificate");
      r=mbedtls_x509_crt_parse(&peer_,reinterpret_cast<const unsigned char*>(cfg.peer_cert.c_str()),cfg.peer_cert.size()+1);
      if(r) return Error("peer certificate",r);
    }
    sink_.OnLine("TLS: phone key");
    r=mbedtls_pk_parse_key(&key_,reinterpret_cast<const unsigned char*>(cfg.phone_key.c_str()),cfg.phone_key.size()+1,nullptr,0,
                           mbedtls_psa_get_random,MBEDTLS_PSA_RANDOM_STATE);
    if(r) return Error("phone private key",r);
    sink_.OnLine("TLS: configure session");
    r=mbedtls_ssl_config_defaults(&conf_,MBEDTLS_SSL_IS_CLIENT,MBEDTLS_SSL_TRANSPORT_STREAM,MBEDTLS_SSL_PRESET_DEFAULT);
    if(r) return Error("TLS config",r);
    mbedtls_ssl_conf_rng(&conf_,mbedtls_psa_get_random,MBEDTLS_PSA_RANDOM_STATE);
    mbedtls_ssl_conf_min_tls_version(&conf_,MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&conf_,MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_authmode(&conf_,MBEDTLS_SSL_VERIFY_REQUIRED);
    // With peer_id the initialized trust list is empty. Verify() authorizes
    // only the matching leaf. The TLS verifier requires a non-null CA list.
    mbedtls_ssl_conf_ca_chain(&conf_,&peer_,nullptr);
    // Syncthing authenticates the exact device certificate (Device ID), not
    // a DNS hostname. Keep expiry and other verification flags enabled.
    pin_ = cfg.peer_id;
    mbedtls_ssl_conf_verify(&conf_,Verify,this);
    r=mbedtls_ssl_conf_own_cert(&conf_,&local_,&key_);
    if(r) return Error("client identity",r);
    static const char* alpn[]={"bep/1.0",nullptr};
    r=mbedtls_ssl_conf_alpn_protocols(&conf_,alpn);
    if(r) return Error("BEP ALPN",r);
    r=mbedtls_ssl_setup(&ssl_,&conf_);
    if(r) return Error("TLS setup",r);
    // Mbed TLS 3.6.3+ requires an explicit hostname policy. BEP uses
    // the configured SHA-256 leaf pin, independent of IP or DNS. Verify
    // remains mandatory and rejects any leaf other than the pinned one.
    r=mbedtls_ssl_set_hostname(&ssl_,nullptr);
    if(r) return Error("TLS peer identity setup",r);
    mbedtls_ssl_set_bio(&ssl_,this,Send,Recv,nullptr);
    return absl::OkStatus();
  }

  absl::Status Handshake() {
    sink_.OnLine("TLS: start handshake");
    socket_.deadline=absl::Now()+absl::Seconds(40);
    int r;
    do {
      r = mbedtls_ssl_handshake(&ssl_);
      if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) break;
      if (absl::Now() >= socket_.deadline)
        return absl::DeadlineExceededError("TLS handshake timeout (40s)");
    } while (true);
    if (mismatch_) return absl::UnauthenticatedError("TLS: PC Device ID mismatch");
    if (date_error_) return absl::UnauthenticatedError("TLS: check phone date and PC certificate dates");
    if(r) return Error("TLS handshake",r);
    if(mbedtls_ssl_get_verify_result(&ssl_)!=0 || !verified_) return absl::UnauthenticatedError("peer certificate not verified");
    const char* negotiated=mbedtls_ssl_get_alpn_protocol(&ssl_);
    if(!negotiated || std::strcmp(negotiated,"bep/1.0")!=0) return absl::FailedPreconditionError("peer did not negotiate bep/1.0");
    sink_.OnLine(std::string("TLS verified: ")+mbedtls_ssl_get_version(&ssl_)+" bep/1.0");
    return absl::OkStatus();
  }
  absl::StatusOr<size_t> Read(std::span<std::uint8_t> out,absl::Time deadline) override {
    socket_.deadline=deadline;
    int r;
    do{r=mbedtls_ssl_read(&ssl_,out.data(),std::min<size_t>(out.size(),16384));}while((r==MBEDTLS_ERR_SSL_WANT_READ||r==MBEDTLS_ERR_SSL_WANT_WRITE)&&absl::Now()<deadline);
    if(r>0) return static_cast<size_t>(r);
    if(r==MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return size_t{0};
    if(r==MBEDTLS_ERR_SSL_WANT_READ || r==MBEDTLS_ERR_SSL_WANT_WRITE)
      return absl::DeadlineExceededError("TLS read deadline");
    return Error("TLS read",r);
  }
  absl::Status Write(std::span<const std::uint8_t> data,absl::Time deadline) override {
    socket_.deadline=deadline;
    while(!data.empty()){
      int r=mbedtls_ssl_write(&ssl_,data.data(),std::min<size_t>(data.size(),4096));
      if(r==MBEDTLS_ERR_SSL_WANT_READ||r==MBEDTLS_ERR_SSL_WANT_WRITE){if(absl::Now()>=deadline)return absl::DeadlineExceededError("TLS write timeout");continue;}
      if(r<=0)return Error("TLS write",r);
      data=data.subspan(static_cast<size_t>(r));
    }
    return absl::OkStatus();
  }
 private:
  static int Verify(void* ctx,mbedtls_x509_crt* cert,int depth,std::uint32_t* flags){
    auto* self=static_cast<TlsClient*>(ctx);
    if (depth != 0 || CertId(*cert) != self->pin_) {
      self->mismatch_ = true;
      *flags |= MBEDTLS_X509_BADCERT_NOT_TRUSTED;
      return MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
    }
    *flags &= ~MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    self->date_error_ = (*flags & (MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE)) != 0;
    self->verified_=(*flags==0);
    return 0;
  }
  static int Send(void* ctx,const unsigned char* data,size_t n){
    auto* self = static_cast<TlsClient*>(ctx);
    auto* s = &self->socket_;
    s->last_error=s->Send(data,n);
    if (s->last_error==KErrNone) {
      if (!self->sent_ && n) {
        self->sent_=true;
        self->sink_.OnLine("TLS: first send OK");
      }
      return static_cast<int>(n);
    }
    return s->last_error==KErrTimedOut?MBEDTLS_ERR_SSL_TIMEOUT:MBEDTLS_ERR_NET_SEND_FAILED;
  }
  static int Recv(void* ctx,unsigned char* data,size_t n){
    auto* self = static_cast<TlsClient*>(ctx);
    auto* s = &self->socket_;
    size_t got=0;s->last_error=s->Recv(data,n,&got);
    if(s->last_error==KErrNone) {
      if (!self->received_ && got) {
        self->received_=true;
        self->sink_.OnLine("TLS: PC replied");
      }
      return static_cast<int>(got);
    }
    // A scheduled BEP ping/rescan is a resumable read boundary, not a
    // fatal TLS error. An interrupted BEP frame still closes the session.
    return s->last_error==KErrTimedOut ? MBEDTLS_ERR_SSL_WANT_READ
                                       : MBEDTLS_ERR_NET_RECV_FAILED;
  }
  absl::Status Error(const char* stage,int r){
    auto message = TlsError(stage,r);
    if (socket_.last_error != 0) message += " socket=" + std::to_string(socket_.last_error);
    return absl::UnavailableError(message);
  }
  Socket& socket_;
  bep::StatusSink& sink_;
  bool sent_=false, received_=false, date_error_=false;
  mbedtls_ssl_context ssl_;mbedtls_ssl_config conf_;mbedtls_x509_crt local_,peer_;mbedtls_pk_context key_;
  std::string pin_;bool verified_=false, mismatch_=false;
};
} // namespace

absl::StatusOr<std::string> LoadSharePath(std::string_view config_dir) {
  const auto preference = WidePath(config_dir) + u"share-path.txt";
  auto path = ReadSmall(preference);
  if (path.ok()) {
    while (!path->empty() && (path->back() == '\r' || path->back() == '\n')) path->pop_back();
    return SharePath(*path);
  }
  if (!absl::IsNotFound(path.status())) return StorageError(path.status(), preference);
  // Preserve a previously synced C: folder. Earlier versions that never
  // got as far as saving an index should start on mass memory.
  auto old = symbian::api::storage::ReadOnlyFile::Open(WidePath(kOldShare) + u".symbian-sync-state");
  if (old.ok()) return std::string(kOldShare);
  const int e = symbian::NativeErrorFromStatus(old.status());
  if (e != KErrNotFound && e != KErrPathNotFound) return StorageError(old.status(), WidePath(kOldShare));
  return std::string(kDefaultShare);
}

namespace {
std::u16string PrivatePath(const char16_t* name) {
  return WidePath(kPrivateDir) + name;
}

// Only explicitly edited settings can replace a file. The identity is
// create-only, even on an interrupted first run or a second app instance.
absl::Status WritePrivate(const char16_t* name, const std::string& data, bool edit = false) {
  auto ready = EnsureShare(WidePath(kPrivateDir));
  if (!ready.ok()) return ready;
  const auto dest = PrivatePath(name);
  const auto temp = dest + u"." + WidePath(std::to_string(User::FastCounter())) + u".tmp";
  {
    auto file = WritableFile::Open(temp, WriteMode::kCreateNew);
    if (!file.ok()) return file.status();
    auto status = file->WriteAt(0, std::as_bytes(std::span(data.data(), data.size())));
    if (!status.ok()) return status;
    status = file->Flush();
    if (!status.ok()) return status;
  }
  auto des = [](const std::u16string& path) {
    return TPtrC(reinterpret_cast<const TUint16*>(path.data()), static_cast<TInt>(path.size()));
  };
  RFs fs;
  TInt rc = fs.Connect();
  if (rc == KErrNone) {
    if (edit && std::u16string_view(name) == u"settings.txt")
      rc = fs.Replace(des(temp), des(dest));
    else
      rc = fs.Rename(des(temp), des(dest));
    if (rc != KErrNone) (void)fs.Delete(des(temp));
    fs.Close();
  }
  return symbian::StatusFromNativeError(rc, "Save phone setup");
}
}  // namespace

absl::StatusOr<std::string> PreparePhone(bep::StatusSink& sink) {
  std::unique_ptr<CTrapCleanup> cleanup(CTrapCleanup::New());
  if (!cleanup) return absl::ResourceExhaustedError("Setup memory unavailable");
  auto started = StartCrypto(sink);
  if (!started.ok()) return started;
  auto stored = ReadSmall(PrivatePath(u"identity.pem"));
  if (absl::IsNotFound(stored.status())) {
    sink.OnLine("Creating device identity");
    auto fresh = GenerateIdentity();
    if (!fresh.ok()) return fresh.status();
    auto check = CheckIdentity(*fresh);
    if (!check.ok()) return check.status();
    auto saved = WritePrivate(u"identity.pem", fresh->Encode());
    if (!saved.ok()) return saved;
    stored = ReadSmall(PrivatePath(u"identity.pem"));
  }
  if (!stored.ok()) return stored.status();
  auto keys = Identity::Decode(*stored);
  if (!keys.ok()) return keys.status();
  return CheckIdentity(*keys);
}

absl::Status SavePairing(const PairSettings& settings, const std::string& local, bool edit) {
  auto text = settings.Encode(local);
  if (!text.ok()) return text.status();
  auto stored = ReadSmall(PrivatePath(u"identity.pem"));
  if (!stored.ok()) return stored.status();
  auto keys = Identity::Decode(*stored);
  if (!keys.ok()) return keys.status();
  auto id = ParseCert(keys->certificate);
  if (!id.ok() || *id != bep::ParseDeviceId(local))
    return absl::FailedPreconditionError("Phone identity changed");
  return WritePrivate(u"settings.txt", *text, edit);
}

absl::StatusOr<Config> LoadConfig(bool* first_run) {
  *first_run = false;
  ConfigFiles files(ReadSmall);
  auto settings = files.ReadSettings();
  const bool on_phone = absl::IsNotFound(settings.status());
  if (on_phone) {
    settings = ReadSmall(PrivatePath(u"settings.txt"));
    if (absl::IsNotFound(settings.status())) {
      // Do not silently give an existing installation a different Device ID.
      for (auto dir : {u"C:\\Data\\SyncthingConfig\\", u"C:\\SyncthingConfig\\"}) {
        for (auto name : {u"phone.key", u"phone.crt"}) {
          auto loose = ReadSmall(std::u16string(dir) + name);
          if (!absl::IsNotFound(loose.status()))
            return absl::FailedPreconditionError("Existing phone files. Restore settings.txt");
        }
      }
      *first_run = true;
    }
  }
  if (!settings.ok()) return settings.status();
  // Accept a UTF-8 BOM from Windows text editors.
  if(settings->starts_with("\xEF\xBB\xBF"))settings->erase(0,3);
  Config c;
  c.directory = on_phone ? kPrivateDir : files.directory();
  for(size_t p=0;p<settings->size();){
    size_t end=settings->find('\n',p);if(end==std::string::npos)end=settings->size();
    std::string line=settings->substr(p,end-p);if(!line.empty()&&line.back()=='\r')line.pop_back();p=end+1;
    if(line.empty()||line[0]=='#')continue;
    size_t eq=line.find('=');if(eq==std::string::npos)return absl::InvalidArgumentError("settings: expected key=value");
    std::string key=line.substr(0,eq),value=line.substr(eq+1);unsigned n=0;
    if(key=="server")c.host=value;
    else if(key=="folder")c.folder=value;
    else if(key=="peer_id") {
      if (!c.peer_id.empty()) return absl::InvalidArgumentError("duplicate peer_id");
      c.peer_id=bep::ParseDeviceId(value);
      if (c.peer_id.empty()) return absl::InvalidArgumentError("invalid peer_id: copy full PC Device ID");
    }
    else if(key=="port"&&ParseNumber(value,65535,&n)&&n>0)c.port=static_cast<std::uint16_t>(n);
    else if(key=="iap"&&ParseNumber(value,std::numeric_limits<unsigned>::max(),&n))c.iap=n;
    else return absl::InvalidArgumentError("invalid settings key/value: "+key);
  }
  std::uint32_t address=0;
  if(!ParseIp(c.host,&address)||c.folder.empty()||c.folder.size()>128||c.folder.find_first_of("\r\n\t")!=std::string::npos)return absl::InvalidArgumentError("settings: valid server IPv4 and folder required");
  if (on_phone) {
    if (c.peer_id.empty()) return absl::InvalidArgumentError("Missing paired device ID");
    auto stored = ReadSmall(PrivatePath(u"identity.pem"));
    if (!stored.ok()) return stored.status();
    auto keys = Identity::Decode(*stored);
    if (!keys.ok()) return keys.status();
    c.phone_cert = std::move(keys->certificate);
    c.phone_key = std::move(keys->key);
  } else {
    auto cert = files.Read(u"phone.crt");
    if (!cert.ok()) return cert.status();
    auto key = files.Read(u"phone.key");
    if (!key.ok()) return key.status();
    c.phone_cert = std::move(*cert);
    c.phone_key = std::move(*key);
  }
  auto local_id=ParseCert(c.phone_cert);if(!local_id.ok())return local_id.status();
  c.local_id=std::move(*local_id);
  // Only legacy configurations without a peer_id may use peer.crt.
  if (c.peer_id.empty()) {
    auto peer = files.Read(u"peer.crt");
    if (!peer.ok()) return absl::FailedPreconditionError(
        "Set peer_id in settings.txt or supply " + c.directory + "peer.crt");
    c.peer_cert=std::move(*peer);
    auto peer_id=ParseCert(c.peer_cert);if(!peer_id.ok())return peer_id.status();
    c.peer_id=std::move(*peer_id);
  }
  if(c.local_id==c.peer_id)return absl::InvalidArgumentError("phone and peer certificates must differ");
  return c;
}

void Run(const Config& cfg,bep::FolderSource& folder,bep::StatusSink& sink,const std::atomic<bool>& stop,std::atomic<Phase>& state){
  state.store(Phase::kCrypto);
  std::unique_ptr<CTrapCleanup> cleanup(CTrapCleanup::New());
  if(!cleanup){state.store(Phase::kStartupFailed);sink.OnLine("Native cleanup stack unavailable");return;}
  const auto crypto = StartCrypto(sink);
  if (!crypto.ok()) {
    state.store(Phase::kStartupFailed);
    sink.OnLine(crypto.message());
    return;
  }
  while(!stop.load()){
    state.store(Phase::kWlan);Wlan wlan;TInt e=wlan.Open(cfg,sink);
    if(e!=KErrNone){state.store(Phase::kRetrying);sink.OnLine("WLAN Start failed: "+std::to_string(e));Delay(stop,15);continue;}
    int failures=0;
    while(!stop.load()&&failures<3){
      state.store(Phase::kConnecting);
      sink.OnLine("TLS: prepare");
      Socket socket(stop);
      TlsClient tls(socket,sink);
      auto s=tls.Prepare(cfg);
      if(!s.ok()){++failures;state.store(Phase::kRetrying);sink.OnLine(std::string(s.message()));Delay(stop,10);continue;}
      if(stop.load()) break;
      sink.OnLine("TCP connecting "+cfg.host+":"+std::to_string(cfg.port));
      e=socket.Open(wlan,cfg,sink);
      if(e!=KErrNone){++failures;state.store(Phase::kRetrying);sink.OnLine("TCP connect failed: "+std::to_string(e));Delay(stop,5*failures);continue;}
      s=tls.Handshake();
      if(!s.ok()){++failures;state.store(Phase::kRetrying);sink.OnLine(std::string(s.message()));Delay(stop,10);continue;}
      state.store(Phase::kSyncing);failures=0;
      bep::SessionConfig session;
      session.folder_id=cfg.folder;session.device_name="SymbianSync";session.client_name="syncthing-symbian";session.client_version="0.5.7";
      session.local_device_id=cfg.local_id;session.peer_device_id=cfg.peer_id;
      for(int i=0;i<8;++i)session.version_counter_id=(session.version_counter_id<<8)|static_cast<unsigned char>(cfg.local_id[i]);
      bep::Session protocol(tls,sink,folder,session);
      s=protocol.Run();sink.OnLine(s.ok()?"BEP session closed":"BEP error: "+std::string(s.message()));
      state.store(s.ok()?Phase::kConnecting:Phase::kRetrying);Delay(stop,5);
    }
    if(!stop.load()){sink.OnLine("WLAN re-open after connection failures");Delay(stop,10);}
  }
}
} // namespace direct
